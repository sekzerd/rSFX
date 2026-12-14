//! Minimal x64 PE loader: maps an EXE image from memory and jumps to its entry
//! point without writing the executable to disk.
//!
//! Handles what a normal loader does for an EXE:
//!   * allocate an image at its preferred base (or anywhere + apply base relocations)
//!   * copy headers and sections, zero-fill the remainder of each section
//!   * resolve the import table (and delay-load imports)
//!   * set up the TLS directory (TlsAlloc slot, template copy, TLS callbacks)
//!   * apply per-section page protections
//!   * replace the process command line in the PEB with the entry's argv
//!   * call the entry point
//!
//! Limitations: x64 EXE only (no DLLs, no 32-bit images), no exception-table
//! registration (.pdata is not added to the function table, so C++ exceptions
//! thrown across the mapped image are not guaranteed to unwind), no manifest
//! or resource-based module identity (GetModuleHandle(NULL) is still the stub).

use std::ffi::c_void;
use std::ptr;

use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
use windows_sys::Win32::System::Memory::{
    VirtualAlloc, VirtualProtect, MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

const IMAGE_REL_BASED_HIGH: u16 = 1;
const IMAGE_REL_BASED_LOW: u16 = 2;
const IMAGE_REL_BASED_HIGHLOW: u16 = 3;
const IMAGE_REL_BASED_DIR64: u16 = 10;
const DLL_PROCESS_ATTACH: u32 = 1;

// ---------------------------------------------------------------------------
// Command-line hook.
//
// Windows 11's GetCommandLineW no longer reflects changes made to
// PEB->ProcessParameters->CommandLine (it returns a value captured earlier),
// so rewriting the PEB alone does not give the payload its own argv.  The
// loader therefore redirects the payload's IAT entries for GetCommandLineW /
// GetCommandLineA to these shims, which hand out the command line built from
// the embedded config.
// ---------------------------------------------------------------------------

static mut PAYLOAD_CMDLINE_W: *const u16 = ptr::null();
static mut PAYLOAD_CMDLINE_A: *const u8 = ptr::null();

unsafe extern "system" fn shim_get_command_line_w() -> *const u16 {
    PAYLOAD_CMDLINE_W
}

unsafe extern "system" fn shim_get_command_line_a() -> *const u8 {
    PAYLOAD_CMDLINE_A
}

unsafe fn set_payload_cmdline(cmdline: &str) {
    let mut w: Vec<u16> = cmdline.encode_utf16().collect();
    w.push(0);
    let w_box = w.into_boxed_slice();
    let w_ptr = w_box.as_ptr();
    std::mem::forget(w_box);
    PAYLOAD_CMDLINE_W = w_ptr;

    let mut a: Vec<u8> = cmdline
        .chars()
        .map(|c| if c.is_ascii() { c as u8 } else { b'?' })
        .collect();
    a.push(0);
    let a_box = a.into_boxed_slice();
    let a_ptr = a_box.as_ptr();
    std::mem::forget(a_box);
    PAYLOAD_CMDLINE_A = a_ptr;
}

// ---------------------------------------------------------------------------
// Static TLS support for the memory-mapped payload.
//
// The Windows loader only initialises static TLS (`__declspec(thread)` /
// Rust `thread_local!` with const init) for modules that are part of the
// process at startup.  A dynamically allocated index from TlsAlloc() is not
// backed by the TEB's `ThreadLocalStoragePointer` vector (its capacity is the
// number of loader-registered modules), so reading it on a new thread yields
// out-of-bounds garbage and Rust's std runtime aborts on thread::spawn.
//
// Fix: the payload shares the stub's own loader-registered TLS index (read
// from the stub's TLS directory at run time).  The stub carries a large dummy
// thread_local (TLS_HEADROOM) so its per-thread TLS block is comfortably
// larger than any normal payload's TLS template.  We copy the payload's TLS
// template to the start of that block on the main thread and, through our own
// TLS callback (registered at link time in .CRT$XLB), on every thread the
// payload creates later.  The stub no longer uses its own std state once the
// payload has started, so sharing the block with the payload is safe.
// ---------------------------------------------------------------------------

#[repr(C)]
struct RuntimeTlsState {
    active: bool,
    index: u32,
    block_size: usize,
    zero_fill: usize,
    template_ptr: usize,
    callbacks_ptr: usize,
    module_base: usize,
}

static mut RUNTIME_TLS: RuntimeTlsState = RuntimeTlsState {
    active: false,
    index: 0,
    block_size: 0,
    zero_fill: 0,
    template_ptr: 0,
    callbacks_ptr: 0,
    module_base: 0,
};

unsafe fn tls_vector() -> *mut *mut u8 {
    let p: *mut *mut u8;
    core::arch::asm!("mov {}, gs:[0x58]", out(reg) p, options(nostack, preserves_flags));
    p
}

/// Copies the payload's TLS template into the current thread's TLS block for
/// the shared index (zeroing the whole payload TLS area first so no stub TLS
/// leftovers remain).
unsafe fn install_payload_tls_current_thread() {
    let st = &raw const RUNTIME_TLS;
    if !(*st).active {
        return;
    }
    let vec = tls_vector();
    let block = *vec.add((*st).index as usize);
    if block.is_null() {
        return;
    }
    let need = (*st).block_size + (*st).zero_fill;
    ptr::write_bytes(block, 0, need);
    if (*st).block_size > 0 && (*st).template_ptr != 0 {
        ptr::copy_nonoverlapping((*st).template_ptr as *const u8, block, (*st).block_size);
    }
}

unsafe fn call_payload_tls_callbacks(reason: u32) {
    let st = &raw const RUNTIME_TLS;
    if !(*st).active || (*st).callbacks_ptr == 0 {
        return;
    }
    let mut p = (*st).callbacks_ptr as *const u64;
    for _ in 0..4096 {
        let f = *p;
        if f == 0 {
            break;
        }
        let cb: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) =
            std::mem::transmute::<usize, unsafe extern "system" fn(*mut c_void, u32, *mut c_void)>(f as usize);
        cb((*st).module_base as *mut c_void, reason, ptr::null_mut());
        p = p.add(1);
    }
}

/// Loader-invoked TLS callback (registered via `.CRT$XLB`).  Runs for every
/// thread of the process; on thread attach we set up the payload's TLS and
/// forward the event to the payload's own TLS callbacks.
///
/// IMPORTANT: this must stay raw (no Rust std): on DLL_THREAD_DETACH the
/// CRT/Rust thread-local destructors of the stub may already have run, so
/// touching stub-side `std` state here (even `env::var_os` / `eprintln!`)
/// aborts the process.
unsafe extern "system" fn runtime_tls_callback(
    _module: *mut c_void,
    reason: u32,
    _reserved: *mut c_void,
) {
    const DLL_THREAD_ATTACH: u32 = 2;
    const DLL_THREAD_DETACH: u32 = 3;
    if !(*&raw const RUNTIME_TLS).active {
        return;
    }
    match reason {
        DLL_THREAD_ATTACH => {
            install_payload_tls_current_thread();
            call_payload_tls_callbacks(DLL_THREAD_ATTACH);
        }
        DLL_THREAD_DETACH => {
            call_payload_tls_callbacks(DLL_THREAD_DETACH);
        }
        _ => {}
    }
}

#[used]
#[link_section = ".CRT$XLB"]
static RUNTIME_TLS_CALLBACK: Option<
    unsafe extern "system" fn(*mut c_void, u32, *mut c_void),
> = Some(runtime_tls_callback);

/// Reads the stub's own loader-registered TLS index and TLS block size from
/// its PE headers in memory.
unsafe fn stub_tls_info() -> Result<(u32, usize), String> {
    let hmod = windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(ptr::null());
    if hmod.is_null() {
        return Err("cannot get the stub module handle".to_string());
    }
    let base = hmod as *const u8;
    let e_lfanew = (base.add(0x3c) as *const u32).read_unaligned() as usize;
    if e_lfanew + 24 > 0x1000 {
        return Err("stub PE header is malformed".to_string());
    }
    let opt = e_lfanew + 24;
    let magic = (base.add(opt) as *const u16).read_unaligned();
    if magic != 0x20b {
        return Err("stub is not a PE32+ image".to_string());
    }
    let num_rva = (base.add(opt + 108) as *const u32).read_unaligned() as usize;
    let dd = opt + 112;
    if num_rva <= 9 {
        return Err("the stub has no TLS directory (TLS_HEADROOM is missing)".to_string());
    }
    let tls_rva = (base.add(dd + 9 * 8) as *const u32).read_unaligned() as usize;
    if tls_rva == 0 {
        return Err("the stub has no TLS directory (TLS_HEADROOM is missing)".to_string());
    }
    let t = base.add(tls_rva);
    let start = (t as *const u64).read_unaligned() as usize;
    let end = (t.add(8) as *const u64).read_unaligned() as usize;
    let addr_index = (t.add(16) as *const u64).read_unaligned() as usize;
    let zero_fill = (t.add(32) as *const u32).read_unaligned() as usize;
    if addr_index == 0 {
        return Err("the stub TLS directory has no AddressOfIndex".to_string());
    }
    let index = (addr_index as *const u32).read_unaligned();
    let size = end.saturating_sub(start) + zero_fill;
    Ok((index, size))
}

fn rd_u16(d: &[u8], o: usize) -> Result<u16, String> {
    d.get(o..o + 2)
        .map(|s| u16::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| "PE image is truncated".to_string())
}
fn rd_u32(d: &[u8], o: usize) -> Result<u32, String> {
    d.get(o..o + 4)
        .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| "PE image is truncated".to_string())
}
fn rd_u64(d: &[u8], o: usize) -> Result<u64, String> {
    d.get(o..o + 8)
        .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| "PE image is truncated".to_string())
}

unsafe fn read_u16(p: *const u8) -> u16 {
    (p as *const u16).read_unaligned()
}
unsafe fn read_u32(p: *const u8) -> u32 {
    (p as *const u32).read_unaligned()
}
unsafe fn read_u64(p: *const u8) -> u64 {
    (p as *const u64).read_unaligned()
}

/// Reads a NUL-terminated ANSI string located at `base + rva`, bounded by
/// `size_of_image`.
unsafe fn cstr_at(base: *const u8, rva: usize, size: usize) -> Result<String, String> {
    if rva >= size {
        return Err("PE name RVA points outside the image".to_string());
    }
    let start = base.add(rva);
    let max = (size - rva).min(4096);
    let mut len = 0usize;
    while len < max && *start.add(len) != 0 {
        len += 1;
    }
    if len == max {
        return Err("PE name is not NUL-terminated".to_string());
    }
    let slice = std::slice::from_raw_parts(start, len);
    Ok(String::from_utf8_lossy(slice).into_owned())
}

struct Section {
    va: usize,
    size: usize,
    characteristics: u32,
}

pub fn run_from_memory(image: &[u8], cmdline: &str) -> Result<i32, String> {
    unsafe {
        // keep TLS_HEADROOM (from main.rs) alive in the stub's TLS block
        let _ = crate::TLS_HEADROOM.with(|c| std::hint::black_box(c.get() as usize));
        run_inner(image, cmdline)
    }
}

unsafe fn run_inner(image: &[u8], cmdline: &str) -> Result<i32, String> {
    set_payload_cmdline(cmdline);
    // ---------------------------------------------------------------- headers
    if image.len() < 0x40 || &image[0..2] != b"MZ" {
        return Err("entry is not a PE executable".to_string());
    }
    let e_lfanew = rd_u32(image, 0x3c)? as usize;
    if e_lfanew.checked_add(24).map_or(true, |e| e > image.len())
        || &image[e_lfanew..e_lfanew + 4] != b"PE\0\0"
    {
        return Err("entry has no PE signature".to_string());
    }
    let coff = e_lfanew + 4;
    let machine = rd_u16(image, coff)?;
    if machine != 0x8664 {
        return Err(format!(
            "unsupported PE machine 0x{machine:04x}: runtime mode supports x64 EXEs only"
        ));
    }
    let num_sections = rd_u16(image, coff + 2)? as usize;
    let opt_size = rd_u16(image, coff + 16)? as usize;
    let characteristics = rd_u16(image, coff + 18)?;
    if characteristics & 0x2000 != 0 {
        return Err("entry is a DLL; runtime mode expects an EXE".to_string());
    }
    if characteristics & 0x0002 == 0 {
        return Err("entry is not marked as an executable image".to_string());
    }
    let opt = coff + 20;
    if opt + opt_size > image.len() {
        return Err("PE optional header is truncated".to_string());
    }
    if rd_u16(image, opt)? != 0x20b {
        return Err("unsupported PE optional header: only PE32+ (x64) is supported".to_string());
    }
    let entry_rva = rd_u32(image, opt + 16)? as usize;
    let image_base = rd_u64(image, opt + 24)?;
    let size_of_image = rd_u32(image, opt + 56)? as usize;
    let size_of_headers = rd_u32(image, opt + 60)? as usize;
    let num_rva = rd_u32(image, opt + 108)? as usize;
    let dd = opt + 112;
    let opt_end = (opt + opt_size).min(image.len());
    let data_dir = |idx: usize| -> (usize, usize) {
        let off = dd + idx * 8;
        if idx < num_rva && off + 8 <= opt_end {
            (
                rd_u32(image, off).unwrap_or(0) as usize,
                rd_u32(image, off + 4).unwrap_or(0) as usize,
            )
        } else {
            (0, 0)
        }
    };

    if size_of_image == 0 || size_of_image < size_of_headers {
        return Err("PE SizeOfImage is invalid".to_string());
    }
    if entry_rva == 0 || entry_rva >= size_of_image {
        return Err("PE entry point RVA is invalid".to_string());
    }

    // Sections table (validated before we allocate anything).
    let sec_table = opt + opt_size;
    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let sh = sec_table + i * 40;
        if sh + 40 > image.len() {
            return Err("PE section table is truncated".to_string());
        }
        let virtual_size = rd_u32(image, sh + 8)? as usize;
        let virtual_address = rd_u32(image, sh + 12)? as usize;
        let raw_size = rd_u32(image, sh + 16)? as usize;
        let raw_ptr = rd_u32(image, sh + 20)? as usize;
        let sec_chars = rd_u32(image, sh + 36)?;
        let copy_len = if virtual_size == 0 {
            raw_size
        } else {
            raw_size.min(virtual_size)
        };
        if copy_len > 0 {
            if raw_ptr.checked_add(copy_len).map_or(true, |e| e > image.len()) {
                return Err("PE section raw data is truncated".to_string());
            }
            if virtual_address
                .checked_add(copy_len.max(virtual_size))
                .map_or(true, |e| e > size_of_image)
            {
                return Err("PE section lies outside SizeOfImage".to_string());
            }
        }
        sections.push((
            virtual_address,
            virtual_size,
            copy_len,
            raw_ptr,
            sec_chars,
        ));
    }

    // -------------------------------------------------------------- allocate
    let mut base = VirtualAlloc(
        image_base as *const c_void,
        size_of_image,
        MEM_RESERVE | MEM_COMMIT,
        PAGE_READWRITE,
    );
    if base.is_null() {
        base = VirtualAlloc(
            ptr::null(),
            size_of_image,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        );
    }
    if base.is_null() {
        return Err("VirtualAlloc failed to allocate memory for the entry image".to_string());
    }
    let base_bytes = base as *mut u8;
    let delta = (base as usize).wrapping_sub(image_base as usize);

    // headers (bounded by SizeOfImage and the file buffer)
    let header_copy = size_of_headers.min(image.len()).min(size_of_image);
    ptr::copy_nonoverlapping(image.as_ptr(), base_bytes, header_copy);

    // sections
    let mut prot_plan: Vec<Section> = Vec::with_capacity(num_sections);
    for (virtual_address, virtual_size, copy_len, raw_ptr, sec_chars) in sections {
        if copy_len > 0 {
            ptr::copy_nonoverlapping(
                image.as_ptr().add(raw_ptr),
                base_bytes.add(virtual_address),
                copy_len,
            );
        }
        if virtual_size > copy_len && virtual_address + virtual_size <= size_of_image {
            ptr::write_bytes(
                base_bytes.add(virtual_address + copy_len),
                0,
                virtual_size - copy_len,
            );
        }
        if virtual_size > 0 {
            prot_plan.push(Section {
                va: virtual_address,
                size: virtual_size,
                characteristics: sec_chars,
            });
        }
    }

    // ------------------------------------------------------------ relocations
    if delta != 0 {
        let (reloc_rva, reloc_size) = data_dir(5);
        if reloc_rva == 0 || reloc_size == 0 {
            return Err(
                "entry image has no base relocations and its preferred base is occupied; \
                 rebuild it with /DYNAMICBASE or use mode=staticfile"
                    .to_string(),
            );
        }
        if reloc_rva + reloc_size > size_of_image {
            return Err("relocation directory lies outside the image".to_string());
        }
        let table = base_bytes.add(reloc_rva);
        let mut off = 0usize;
        while off + 8 <= reloc_size {
            let page_rva = read_u32(table.add(off)) as usize;
            let block_size = read_u32(table.add(off + 4)) as usize;
            if block_size < 8 || off + block_size > reloc_size {
                return Err("malformed base relocation block".to_string());
            }
            let count = (block_size - 8) / 2;
            for j in 0..count {
                let entry = read_u16(table.add(off + 8 + j * 2));
                let typ = entry >> 12;
                let target_off = page_rva + (entry & 0x0fff) as usize;
                match typ {
                    0 => {}
                    IMAGE_REL_BASED_DIR64 => {
                        if target_off + 8 > size_of_image {
                            return Err("relocation target is outside the image".to_string());
                        }
                        let p = base_bytes.add(target_off) as *mut u64;
                        p.write_unaligned(p.read_unaligned().wrapping_add(delta as u64));
                    }
                    IMAGE_REL_BASED_HIGHLOW => {
                        if target_off + 4 > size_of_image {
                            return Err("relocation target is outside the image".to_string());
                        }
                        let p = base_bytes.add(target_off) as *mut u32;
                        p.write_unaligned(p.read_unaligned().wrapping_add(delta as u32));
                    }
                    IMAGE_REL_BASED_HIGH => {
                        if target_off + 2 > size_of_image {
                            return Err("relocation target is outside the image".to_string());
                        }
                        let p = base_bytes.add(target_off) as *mut u16;
                        p.write_unaligned(
                            p.read_unaligned().wrapping_add((delta >> 16) as u16),
                        );
                    }
                    IMAGE_REL_BASED_LOW => {
                        if target_off + 2 > size_of_image {
                            return Err("relocation target is outside the image".to_string());
                        }
                        let p = base_bytes.add(target_off) as *mut u16;
                        p.write_unaligned(p.read_unaligned().wrapping_add(delta as u16));
                    }
                    other => {
                        return Err(format!(
                            "unsupported base relocation type {other}; cannot relocate the entry image"
                        ));
                    }
                }
            }
            off += block_size;
        }
    }

    // ---------------------------------------------------------------- imports
    let mut loaded_modules: Vec<usize> = Vec::new();
    let resolve_thunk =
        |hmod: *mut c_void, base: *const u8, size: usize, val: u64| -> Result<u64, String> {
            if val & 0x8000_0000_0000_0000 != 0 {
                let ordinal = (val & 0xffff) as usize;
                return GetProcAddress(hmod, ordinal as *const u8)
                    .map(|f| f as usize as u64)
                    .ok_or_else(|| format!("cannot resolve imported ordinal #{ordinal}"));
            }
            let rva = val as usize;
            if rva + 2 >= size {
                return Err("import name RVA is outside the image".to_string());
            }
            // skip the 2-byte hint, pass a pointer to the NUL-terminated name
            let name_ptr = base.add(rva + 2);
            let mut nlen = 0usize;
            while nlen < 256 && rva + 2 + nlen < size && *name_ptr.add(nlen) != 0 {
                nlen += 1;
            }
            let name = String::from_utf8_lossy(std::slice::from_raw_parts(name_ptr, nlen));
            match name.as_ref() {
                "GetCommandLineW" => {
                    return Ok(shim_get_command_line_w as *const () as usize as u64)
                }
                "GetCommandLineA" => {
                    return Ok(shim_get_command_line_a as *const () as usize as u64)
                }
                _ => {}
            }
            GetProcAddress(hmod, name_ptr)
                .map(|f| f as usize as u64)
                .ok_or_else(|| format!("cannot resolve imported symbol {name}"))
        };

    let (imp_rva, _) = data_dir(1);
    if imp_rva != 0 {
        if imp_rva + 20 > size_of_image {
            return Err("import directory lies outside the image".to_string());
        }
        let mut desc = base_bytes.add(imp_rva);
        loop {
            if (desc as usize) >= (base_bytes as usize) + size_of_image {
                return Err("import directory is not terminated".to_string());
            }
            let oft = read_u32(desc) as usize;
            let name_rva = read_u32(desc.add(12)) as usize;
            let ft = read_u32(desc.add(16)) as usize;
            if oft == 0 && name_rva == 0 && ft == 0 {
                break;
            }
            if ft == 0 || name_rva == 0 {
                return Err("malformed import descriptor".to_string());
            }
            let dll_name = cstr_at(base_bytes, name_rva, size_of_image)?;
            let dll_c = std::ffi::CString::new(dll_name.as_str())
                .map_err(|_| "imported DLL name contains a NUL byte".to_string())?;
            let hmod = LoadLibraryA(dll_c.as_ptr() as *const u8);
            if hmod.is_null() {
                let err = windows_sys::Win32::Foundation::GetLastError();
                return Err(format!(
                    "cannot load imported DLL {dll_name:?} (name_rva={name_rva:#x}, error {err})"
                ));
            }
            loaded_modules.push(hmod as usize);
            let lookup_rva = if oft != 0 { oft } else { ft };
            let mut i = 0usize;
            loop {
                if lookup_rva + i * 8 + 8 > size_of_image || ft + i * 8 + 8 > size_of_image {
                    return Err("import thunk table runs outside the image".to_string());
                }
                let lk = base_bytes.add(lookup_rva + i * 8);
                let val = read_u64(lk);
                if val == 0 {
                    break;
                }
                let addr = resolve_thunk(hmod, base_bytes, size_of_image, val)
                    .map_err(|e| format!("{e} (DLL {dll_name})"))?;
                (base_bytes.add(ft + i * 8) as *mut u64).write_unaligned(addr);
                i += 1;
            }
            desc = desc.add(20);
        }
    }

    // ---------------------------------------------------------- delay imports
    let (dimp_rva, _) = data_dir(13);
    if dimp_rva != 0 && dimp_rva + 32 <= size_of_image {
        let mut desc = base_bytes.add(dimp_rva);
        loop {
            if (desc as usize) >= (base_bytes as usize) + size_of_image {
                break;
            }
            let attrs = read_u32(desc);
            let name_rva = read_u32(desc.add(4)) as usize;
            let hmod_rva = read_u32(desc.add(8)) as usize;
            let iat_rva = read_u32(desc.add(12)) as usize;
            let int_rva = read_u32(desc.add(16)) as usize;
            if name_rva == 0 && iat_rva == 0 && int_rva == 0 {
                break;
            }
            if attrs & 1 != 0 && name_rva != 0 && iat_rva != 0 {
                let dll_name = cstr_at(base_bytes, name_rva, size_of_image)?;
                let dll_c = std::ffi::CString::new(dll_name.as_str())
                    .map_err(|_| "delay-imported DLL name contains a NUL byte".to_string())?;
                let hmod = LoadLibraryA(dll_c.as_ptr() as *const u8);
                if hmod.is_null() {
                    return Err(format!("cannot load delay-imported DLL {dll_name}"));
                }
                loaded_modules.push(hmod as usize);
                if hmod_rva != 0 && hmod_rva + 8 <= size_of_image {
                    (base_bytes.add(hmod_rva) as *mut u64).write_unaligned(hmod as usize as u64);
                }
                let lookup_rva = if int_rva != 0 { int_rva } else { iat_rva };
                let mut i = 0usize;
                loop {
                    if lookup_rva + i * 8 + 8 > size_of_image || iat_rva + i * 8 + 8 > size_of_image
                    {
                        return Err("delay import thunk table runs outside the image".to_string());
                    }
                    let val = read_u64(base_bytes.add(lookup_rva + i * 8));
                    if val == 0 {
                        break;
                    }
                    let addr = resolve_thunk(hmod, base_bytes, size_of_image, val)
                        .map_err(|e| format!("{e} (delay-imported DLL {dll_name})"))?;
                    (base_bytes.add(iat_rva + i * 8) as *mut u64).write_unaligned(addr);
                    i += 1;
                }
            }
            desc = desc.add(32);
        }
    }

    // -------------------------------------------------------------------- TLS
    let mut tls_callbacks: Vec<unsafe extern "system" fn(u64, u32, u64)> = Vec::new();
    let (tls_rva, _) = data_dir(9);
    if tls_rva != 0 && tls_rva + 40 <= size_of_image {
        let t = base_bytes.add(tls_rva);
        let start = read_u64(t) as usize;
        let end = read_u64(t.add(8)) as usize;
        let addr_index = read_u64(t.add(16)) as usize;
        let addr_callbacks = read_u64(t.add(24)) as usize;
        let zero_fill = read_u32(t.add(32)) as usize;
        let raw_len = end.saturating_sub(start);

        // collect the payload's TLS callbacks (VAs already relocated)
        let mut cb_addrs: Vec<u64> = Vec::new();
        if addr_callbacks != 0 {
            let mut p = addr_callbacks as *const u64;
            for _ in 0..4096 {
                let f = p.read_unaligned();
                if f == 0 {
                    break;
                }
                cb_addrs.push(f);
                p = p.add(1);
            }
        }
        for f in &cb_addrs {
            tls_callbacks.push(std::mem::transmute::<usize, unsafe extern "system" fn(u64, u32, u64)>(*f as usize));
        }

        if addr_index != 0 {
            let (stub_index, stub_block_size) = stub_tls_info()?;
            let need = raw_len + zero_fill;
            if need > stub_block_size {
                return Err(format!(
                    "entry needs {need} bytes of static TLS but the stub only provides {stub_block_size}"
                ));
            }
            RUNTIME_TLS = RuntimeTlsState {
                active: true,
                index: stub_index,
                block_size: raw_len,
                zero_fill,
                template_ptr: if start != 0 { start } else { 0 },
                callbacks_ptr: addr_callbacks,
                module_base: base_bytes as usize,
            };
            (addr_index as *mut u32).write_unaligned(stub_index);
            install_payload_tls_current_thread();
        }
    }

    // ----------------------------------------------------- page protections
    for sec in &prot_plan {
        if sec.va + sec.size > size_of_image {
            continue;
        }
        let exec = sec.characteristics & 0x2000_0000 != 0;
        let read = sec.characteristics & 0x4000_0000 != 0;
        let write = sec.characteristics & 0x8000_0000 != 0;
        let prot = match (exec, read, write) {
            (true, _, true) => PAGE_EXECUTE_READWRITE,
            (true, _, false) => PAGE_EXECUTE_READ,
            (false, _, true) => PAGE_READWRITE,
            (false, true, false) => PAGE_READONLY,
            (false, false, false) => PAGE_NOACCESS,
        };
        let mut old = 0u32;
        VirtualProtect(
            base_bytes.add(sec.va) as *const c_void,
            sec.size,
            prot,
            &mut old,
        );
    }
    {
        let mut old = 0u32;
        VirtualProtect(
            base as *const c_void,
            header_copy,
            PAGE_READONLY,
            &mut old,
        );
        FlushInstructionCache(GetCurrentProcess(), base as *const c_void, size_of_image);
    }

    // ------------------------------------------------ command line + launch
    set_process_command_line(cmdline);

    for cb in &tls_callbacks {
        cb(base as u64, DLL_PROCESS_ATTACH, 0);
    }

    let entry_va = (base_bytes as usize).wrapping_add(entry_rva);
    let entry_fn: unsafe extern "system" fn(u64, u32, u64) -> i32 =
        std::mem::transmute::<usize, unsafe extern "system" fn(u64, u32, u64) -> i32>(entry_va);
    let code = entry_fn(base as u64, DLL_PROCESS_ATTACH, 0);
    // keep loaded modules alive until the process exits
    std::mem::forget(loaded_modules);
    Ok(code)
}

/// Rewrites `PEB->ProcessParameters->CommandLine` with the entry's command
/// line so the payload's CRT sees its own argv instead of the stub's.
#[cfg(target_arch = "x86_64")]
unsafe fn set_process_command_line(cmdline: &str) {
    let peb_addr: usize;
    core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb_addr, options(nostack, preserves_flags));
    let peb = peb_addr as *const u8;
    if peb.is_null() {
        return;
    }
    // PEB->ProcessParameters at 0x20 (x64)
    let params = *(peb.add(0x20) as *const *mut u8);
    if params.is_null() {
        return;
    }
    let wide: Vec<u16> = cmdline.encode_utf16().collect();
    let byte_len = wide.len() * 2;
    if byte_len > u16::MAX as usize {
        return;
    }
    let mut buf: Vec<u16> = Vec::with_capacity(wide.len() + 1);
    buf.extend_from_slice(&wide);
    buf.push(0);
    let ptr = buf.as_ptr();
    std::mem::forget(buf);
    // CommandLine UNICODE_STRING at offset 0x70 in RTL_USER_PROCESS_PARAMETERS (x64)
    *(params.add(0x70) as *mut u16) = byte_len as u16;
    *(params.add(0x72) as *mut u16) = (byte_len + 2) as u16;
    *(params.add(0x78) as *mut *const u16) = ptr;
}

#[cfg(not(target_arch = "x86_64"))]
unsafe fn set_process_command_line(_cmdline: &str) {}
