//! rSFX stub library - the self-extracting / self-launching runtime placed at
//! the front of every package built by rsfx-tool.
//!
//! Package layout: `[this exe][payload blob][trailer]`.
//! The stub reads the trailer from EOF, parses the blob header, decrypts and
//! decompresses the inner archive (which contains config.ini + payload files),
//! then launches the configured entry program either from memory (mode=runtime)
//! or from a temporary extraction directory (mode=staticfile).
//!
//! Two executables are built from this library:
//!   * `rsfx.exe`     - console subsystem; hides its console window by default
//!                      when the console is private (see "Console window" docs)
//!   * `rsfx-gui.exe` - Windows/GUI subsystem (`#![windows_subsystem = "windows"]`);
//!                      Windows never allocates a console for it at all, so no
//!                      black box can ever flash.  Its stdio is attached to the
//!                      parent terminal when launched from one, otherwise bound
//!                      to NUL so println!/eprintln! never fail, and fatal
//!                      errors are shown in a message box.

mod pe;
mod win;

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use rsfx_common::config::{self, Config, LaunchMode};
use rsfx_common::crypto;
use rsfx_common::format::{
    self, is_safe_relative_path, BlobHeader, Trailer, EXIT_ENTRY_FAILED, EXIT_EXTRACT_FAILED,
    EXIT_INVALID_INPUT, EXIT_NO_WORKDIR, EXIT_OK, EXIT_UNPACK_FAILED, TRAILER_SIZE,
};
use rsfx_common::{decompress, Archive, EntryKind};

// A large const-initialised thread_local that never gets read: it inflates the
// stub's loader-managed TLS block so a memory-mapped payload (mode=runtime) can
// reuse the stub's TLS index for its own thread_local variables.  See pe.rs.
thread_local! {
    static TLS_HEADROOM: std::cell::UnsafeCell<[u8; 8192]> =
        const { std::cell::UnsafeCell::new([0u8; 8192]) };
}

const USAGE: &str = "\
rSFX - self-extracting stub

Usage:
  <package>.exe [options] [-- entry args...]

Options:
  -q, --quiet, --silent   print errors only
  --keep                  keep the extraction directory (staticfile mode)
  -p, --password <pw>     decryption password for prompt-mode packages
  --console               keep the console window visible (default: hidden when
                          the package owns its console window, e.g. when started
                          from Explorer; a terminal console is never hidden)
  --no-console            force the console window hidden (overrides console=true)
  -h, --help              show this help
  -v, --version           show the version

Arguments that are not stub options (and everything after --) are forwarded
to the entry program.";

#[derive(Debug)]
struct Options {
    quiet: bool,
    keep: bool,
    password: Option<String>,
    console: Option<bool>,
    forward: Vec<String>,
}

enum Parsed {
    Run(Options),
    Exit(i32),
}

/// Entry point of the console-subsystem stub (`rsfx.exe`).
pub fn run() {
    win::set_console_utf8();
    let opts = match parse_options() {
        Ok(Parsed::Exit(code)) => std::process::exit(code),
        Ok(Parsed::Run(o)) => o,
        Err(message) => {
            report_fatal(&message);
            std::process::exit(EXIT_INVALID_INPUT);
        }
    };
    // By default the stub hides its console window as soon as possible, but
    // only if the console was created for us (double-click / GUI parent). A
    // console shared with cmd.exe / a terminal is the user's and stays visible.
    // The GUI-subsystem stub has no console to begin with, so nothing to do.
    if opts.console != Some(true)
        && !win::gui_mode()
        && win::console_is_private()
        && win::has_console()
    {
        win::hide_console_window();
    }
    let code = match real_main(opts) {
        Ok(c) => c,
        Err(e) => {
            report_fatal(&e.message);
            e.code
        }
    };
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    std::process::exit(code);
}

/// Entry point of the Windows/GUI-subsystem stub (`rsfx-gui.exe`).
///
/// Windows never creates a console for a GUI-subsystem process, so there is no
/// console window to flash or hide.  stdio is attached to the parent terminal
/// when launched from one (so CLI usage and redirected output still work) and
/// otherwise pointed at NUL so Rust's `println!` never panics on an invalid
/// handle.
pub fn run_gui() {
    win::enter_gui_mode();
    run();
}

/// Reports a fatal error where the user can actually see it: stderr when a
/// console/terminal is present, a native message box when hidden (console stub
/// with the window hidden) or when the GUI stub has no console at all.
fn report_fatal(message: &str) {
    let invisible = win::console_hidden() || (win::gui_mode() && !win::has_visible_console());
    if invisible {
        if win::messagebox_enabled() {
            win::message_box_error("rSFX", message);
        } else {
            // automation (RSFX_NO_MESSAGEBOX=1): keep the message on stderr,
            // which is NUL or a redirected pipe/file in that situation.
            eprintln!("rSFX: {message}");
        }
    } else {
        eprintln!("rSFX: {message}");
    }
}

struct Failure {
    code: i32,
    message: String,
}

impl Failure {
    fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

fn real_main(opts: Options) -> Result<i32, Failure> {
    let started = Instant::now();
    let self_path = std::env::current_exe()
        .map_err(|e| Failure::new(EXIT_INVALID_INPUT, format!("cannot locate this executable: {e}")))?;

    let (header, blob_body) = read_package(&self_path)?;

    // Decrypt (if needed) then decompress.
    let compressed: Vec<u8> = if header.is_encrypted() {
        let key = obtain_key(&header, &opts)?;
        crypto::decrypt(&blob_body, &key, &header.nonce)
            .map_err(|e| Failure::new(EXIT_UNPACK_FAILED, e))?
    } else {
        blob_body.to_vec()
    };
    if compressed.len() as u64 != header.compressed_size {
        return Err(Failure::new(
            EXIT_UNPACK_FAILED,
            "payload size does not match the header (corrupted package)".to_string(),
        ));
    }
    if header.plain_size > usize::MAX as u64 {
        return Err(Failure::new(EXIT_EXTRACT_FAILED, "payload is too large".to_string()));
    }
    let raw = decompress(&compressed, header.plain_size as usize)
        .map_err(|e| Failure::new(EXIT_EXTRACT_FAILED, e))?;
    if raw.len() as u64 != header.plain_size {
        return Err(Failure::new(
            EXIT_EXTRACT_FAILED,
            "decompressed payload size does not match the header".to_string(),
        ));
    }
    if crypto::crc32(&raw) != header.checksum {
        return Err(Failure::new(
            EXIT_EXTRACT_FAILED,
            "payload checksum mismatch: the package is corrupted or was modified".to_string(),
        ));
    }
    let archive = Archive::parse(&raw).map_err(|e| Failure::new(EXIT_EXTRACT_FAILED, e))?;
    let mut cfg = config::parse(&archive.config)
        .map_err(|e| Failure::new(EXIT_INVALID_INPUT, format!("embedded config: {e}")))?;
    let entry = cfg.entry.trim().replace('\\', "/");
    if !is_safe_relative_path(&entry) {
        return Err(Failure::new(
            EXIT_INVALID_INPUT,
            format!("refused an entry program outside the payload: {}", cfg.entry),
        ));
    }
    cfg.entry = entry;
    let mode = cfg.mode_or_default();

    // Config `[app] console = true` (or --console) re-shows the window we hid
    // at startup; neither can hide a console shared with the user's terminal.
    // The GUI-subsystem stub has no console at all, so "console wanted" means
    // allocating a fresh console window for the payload.
    let want_console = opts.console.unwrap_or(cfg.console.unwrap_or(false));
    if want_console {
        if win::gui_mode() && !win::has_visible_console() {
            win::alloc_console();
        } else if win::console_hidden() {
            win::show_console_window();
        }
    }

    if !opts.quiet {
        println!("rSFX {} (mode: {})", format::VERSION, mode);
        println!("  entry program: {}", cfg.entry);
    }

    let code = match mode {
        LaunchMode::StaticFile => run_staticfile(&archive, &cfg, &opts)?,
        LaunchMode::Runtime => run_runtime(&archive, &cfg, &opts)?,
    };

    if !opts.quiet {
        let secs = started.elapsed().as_secs_f64();
        println!("  finished in {:.2} s", secs);
    }
    Ok(code)
}

fn parse_options() -> Result<Parsed, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut opts = Options {
        quiet: false,
        keep: false,
        password: None,
        console: None,
        forward: Vec::new(),
    };
    let mut i = 0usize;
    let mut after_separator = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if after_separator {
            opts.forward.push(args[i].clone());
            i += 1;
            continue;
        }
        match arg {
            "--" => after_separator = true,
            "-h" | "--help" | "-?" => {
                println!("{USAGE}");
                return Ok(Parsed::Exit(EXIT_OK));
            }
            "-v" | "--version" => {
                println!("rSFX {}", format::VERSION);
                return Ok(Parsed::Exit(EXIT_OK));
            }
            "-q" | "--quiet" | "--silent" => opts.quiet = true,
            "--keep" => opts.keep = true,
            "--console" | "--show-console" => opts.console = Some(true),
            "--no-console" | "--hide-console" => opts.console = Some(false),
            "-p" | "--password" => {
                i += 1;
                let pw = args
                    .get(i)
                    .ok_or_else(|| format!("{arg} requires a value"))?;
                opts.password = Some(pw.clone());
            }
            _ => {
                if let Some(pw) = arg.strip_prefix("--password=") {
                    opts.password = Some(pw.to_string());
                } else {
                    // everything else is forwarded to the entry program
                    opts.forward.push(args[i].clone());
                }
            }
        }
        i += 1;
    }
    Ok(Parsed::Run(opts))
}

/// Reads the trailer and the payload blob out of our own executable.
fn read_package(self_path: &Path) -> Result<(BlobHeader, Vec<u8>), Failure> {
    let invalid = |m: String| Failure::new(EXIT_INVALID_INPUT, m);
    let mut file = File::open(self_path)
        .map_err(|e| invalid(format!("cannot open {}: {e}", self_path.display())))?;
    let file_len = file
        .metadata()
        .map_err(|e| invalid(format!("cannot measure {}: {e}", self_path.display())))?
        .len();
    if file_len < TRAILER_SIZE as u64 {
        return Err(invalid(
            "this file is not an rSFX package (too small to hold a trailer)".to_string(),
        ));
    }
    let mut trailer_bytes = [0u8; TRAILER_SIZE];
    file.seek(SeekFrom::End(-(TRAILER_SIZE as i64)))
        .and_then(|_| file.read_exact(&mut trailer_bytes))
        .map_err(|e| invalid(format!("cannot read package trailer: {e}")))?;
    let trailer = Trailer::from_bytes(&trailer_bytes).map_err(invalid)?;
    if trailer.version != 1 {
        return Err(invalid(format!(
            "unsupported package trailer version {}",
            trailer.version
        )));
    }
    let expected_end = trailer
        .blob_offset
        .checked_add(trailer.blob_size)
        .ok_or_else(|| invalid("package trailer offsets overflow".to_string()))?;
    if expected_end != file_len - TRAILER_SIZE as u64 {
        return Err(invalid(
            "the package is truncated or its trailer is corrupted".to_string(),
        ));
    }
    if trailer.blob_size < format::BLOB_HEADER_FIXED as u64 {
        return Err(Failure::new(
            EXIT_UNPACK_FAILED,
            "payload blob is too small to hold a header".to_string(),
        ));
    }
    let blob_len = usize::try_from(trailer.blob_size)
        .map_err(|_| Failure::new(EXIT_UNPACK_FAILED, "payload blob is too large".to_string()))?;
    file.seek(SeekFrom::Start(trailer.blob_offset))
        .map_err(|e| Failure::new(EXIT_UNPACK_FAILED, format!("cannot seek in self: {e}")))?;
    let mut blob = vec![0u8; blob_len];
    file.read_exact(&mut blob)
        .map_err(|e| Failure::new(EXIT_UNPACK_FAILED, format!("package is truncated: {e}")))?;
    drop(file);

    let (header, used) =
        BlobHeader::decode(&blob).map_err(|e| Failure::new(EXIT_UNPACK_FAILED, e))?;
    let body = blob[used..].to_vec();
    if body.len() as u64 != header.stored_size {
        return Err(Failure::new(
            EXIT_UNPACK_FAILED,
            "payload body length does not match the header".to_string(),
        ));
    }
    Ok((header, body))
}

fn obtain_key(header: &BlobHeader, opts: &Options) -> Result<[u8; crypto::KEY_LEN], Failure> {
    let wrong_pw = |m: &str| Failure::new(EXIT_INVALID_INPUT, m.to_string());
    if header.has_embedded_password() {
        let password = crypto::unmask_password(&header.embedded_password, &header.salt)
            .map_err(|e| wrong_pw(&e))?;
        let key = crypto::derive_key(&password, &header.salt, header.iterations);
        if !crypto::key_check_matches(&key, &header.key_check) {
            return Err(wrong_pw(
                "embedded password does not match the key verifier (corrupted package?)",
            ));
        }
        return Ok(key);
    }

    // Prompt mode: -p / RSFX_PASSWORD first, then interactive prompt (3 tries).
    let env_pw = std::env::var("RSFX_PASSWORD").ok().filter(|s| !s.is_empty());
    let explicit = opts.password.is_some() || env_pw.is_some();
    let mut known = opts.password.clone().or(env_pw);
    for attempt in 0..3 {
        let password = match known.take() {
            Some(p) => p,
            None => {
                if win::gui_mode() && !win::has_visible_console() {
                    return Err(wrong_pw(
                        "this package requires a password: pass -p <password> or set \
                         RSFX_PASSWORD (the GUI stub has no interactive console prompt)",
                    ));
                }
                if win::console_hidden() {
                    win::show_console_window();
                }
                win::prompt_password().map_err(|e| wrong_pw(&e))?
            }
        };
        let key = crypto::derive_key(&password, &header.salt, header.iterations);
        if crypto::key_check_matches(&key, &header.key_check) {
            return Ok(key);
        }
        if explicit {
            return Err(wrong_pw("wrong password"));
        }
        if attempt < 2 {
            eprintln!("rSFX: wrong password, try again.");
        }
    }
    Err(wrong_pw("wrong password"))
}

// ---------------------------------------------------------------- staticfile

fn create_temp_dir() -> Result<PathBuf, Failure> {
    let base = std::env::temp_dir();
    for _ in 0..64 {
        let mut rnd = [0u8; 4];
        if crypto::random_bytes(&mut rnd).is_err() {
            use std::time::{SystemTime, UNIX_EPOCH};
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0)
                ^ ((std::process::id() as u64) << 17);
            rnd.copy_from_slice(&(nanos as u32).to_le_bytes());
        }
        let candidate = base.join(format!("rSFX-{:08x}", u32::from_le_bytes(rnd)));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(Failure::new(
                    EXIT_NO_WORKDIR,
                    format!("cannot create a temporary directory under {}: {e}", base.display()),
                ));
            }
        }
    }
    Err(Failure::new(
        EXIT_NO_WORKDIR,
        format!(
            "cannot create a unique temporary directory under {}",
            base.display()
        ),
    ))
}

fn extract_archive(archive: &Archive, target: &Path) -> Result<(), String> {
    for entry in &archive.entries {
        if !is_safe_relative_path(&entry.name) {
            return Err(format!("refused unsafe archive entry name: {}", entry.name));
        }
        let rel: PathBuf = entry.name.split('/').collect();
        let dest = target.join(&rel);
        match entry.kind {
            EntryKind::Dir => fs::create_dir_all(&dest)
                .map_err(|e| format!("cannot create directory {}: {e}", dest.display()))?,
            EntryKind::File => {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("cannot create directory {}: {e}", parent.display()))?;
                }
                fs::write(&dest, &entry.data)
                    .map_err(|e| format!("cannot write {}: {e}", dest.display()))?;
            }
        }
    }
    Ok(())
}

fn run_staticfile(archive: &Archive, cfg: &Config, opts: &Options) -> Result<i32, Failure> {
    let temp = create_temp_dir()?;
    if !opts.quiet {
        println!("  extracting to: {}", temp.display());
    }
    if let Err(e) = extract_archive(archive, &temp) {
        return Err(Failure::new(
            EXIT_EXTRACT_FAILED,
            format!(
                "payload extraction failed: {e}; the extraction directory was kept: {}",
                temp.display()
            ),
        ));
    }

    let rel_entry: PathBuf = cfg.entry.split('/').collect();
    let entry_path = temp.join(&rel_entry);
    if !entry_path.is_file() {
        return Err(Failure::new(
            EXIT_ENTRY_FAILED,
            format!(
                "the entry program is missing from the payload: {}; the extraction directory was kept: {}",
                cfg.entry,
                temp.display()
            ),
        ));
    }

    if !opts.quiet {
        println!("  launching: {}", entry_path.display());
    }
    let _ = std::io::stdout().flush();

    let ext = entry_path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let mut extra_raw = cfg.args.trim().to_string();
    for arg in &opts.forward {
        if !extra_raw.is_empty() {
            extra_raw.push(' ');
        }
        extra_raw.push_str(&win::quote_arg(arg));
    }

    let mut cmd;
    if ext == "bat" || ext == "cmd" {
        let comspec = std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".to_string());
        cmd = Command::new(comspec);
        cmd.arg("/c");
        // cmd.exe /c ""C:\path with space\script.bat" args"
        let mut line = format!("\"{}\"", entry_path.display());
        if !extra_raw.is_empty() {
            line.push(' ');
            line.push_str(&extra_raw);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.raw_arg(format!("\"{line}\""));
        }
        #[cfg(not(windows))]
        {
            cmd.arg(&line);
        }
    } else {
        cmd = Command::new(&entry_path);
        if !extra_raw.is_empty() {
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                cmd.raw_arg(&extra_raw);
            }
            #[cfg(not(windows))]
            {
                for a in extra_raw.split_whitespace() {
                    cmd.arg(a);
                }
            }
        }
    }
    cmd.current_dir(&temp);
    // With the GUI-subsystem stub and no console at all (double-clicked and
    // console=false), a console-subsystem child would otherwise get a brand new
    // console window from Windows.  CREATE_NO_WINDOW keeps the default
    // "no black box" promise while GUI payloads are unaffected.  When a console
    // is attached/allocated, the child simply inherits it.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        if win::gui_mode() && !win::has_console() {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
    }

    let status = cmd.status();
    let exit_code: i32;
    match status {
        Ok(st) => {
            let code = st.code().unwrap_or(-1);
            // 3010 = reboot required, 1641 = reboot initiated: success for installers
            if code != 0 && code != 3010 && code != 1641 {
                let crash = if (code as u32) >= 0xC000_0000 { " (crash)" } else { "" };
                return Err(Failure::new(
                    EXIT_ENTRY_FAILED,
                    format!(
                        "{} exited with code {}{}; the extraction directory was kept: {}",
                        cfg.entry,
                        code,
                        crash,
                        temp.display()
                    ),
                ));
            }
            exit_code = code;
        }
        Err(e) => {
            return Err(Failure::new(
                EXIT_ENTRY_FAILED,
                format!(
                    "cannot start the entry program: {e}; the extraction directory was kept: {}",
                    temp.display()
                ),
            ));
        }
    }

    if opts.keep {
        if !opts.quiet {
            println!("  extraction kept at: {}", temp.display());
        }
    } else if let Err(e) = fs::remove_dir_all(&temp) {
        if !opts.quiet {
            eprintln!(
                "rSFX: warning: could not remove {}: {e}",
                temp.display()
            );
        }
    }
    Ok(exit_code)
}

// ------------------------------------------------------------------- runtime

fn run_runtime(archive: &Archive, cfg: &Config, opts: &Options) -> Result<i32, Failure> {
    let entry = archive.find_file(&cfg.entry).ok_or_else(|| {
        Failure::new(
            EXIT_ENTRY_FAILED,
            format!("the entry program is missing from the payload: {}", cfg.entry),
        )
    })?;

    // Command line: argv[0] is the entry name inside the payload, then config
    // args and forwarded args.
    let mut cmdline = win::quote_arg(&cfg.entry);
    if !cfg.args.trim().is_empty() {
        cmdline.push(' ');
        cmdline.push_str(cfg.args.trim());
    }
    for arg in &opts.forward {
        cmdline.push(' ');
        cmdline.push_str(&win::quote_arg(arg));
    }

    if !opts.quiet {
        println!(
            "  mapping entry PE in memory ({} bytes, not written to disk)",
            entry.data.len()
        );
        println!("  command line: {}", cmdline);
    }
    let _ = std::io::stdout().flush();

    let code = pe::run_from_memory(&entry.data, &cmdline)
        .map_err(|e| Failure::new(EXIT_ENTRY_FAILED, format!("runtime loader: {e}")))?;

    // The entry returned instead of calling ExitProcess itself.  The stub's
    // TLS block was handed over to the payload, so do not touch Rust std state
    // any more: terminate with the raw API and the entry's exit code.
    unsafe {
        windows_sys::Win32::System::Threading::ExitProcess(code as u32);
    }
}
