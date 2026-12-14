//! Windows icon (.ico) parsing and PE icon-resource replacement.
//!
//! `--icon` rewrites the RT_ICON / RT_GROUP_ICON resources of the stub PE via
//! the Win32 resource update API before the payload blob is appended.

use std::ffi::c_void;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::System::LibraryLoader::{
    BeginUpdateResourceW, EndUpdateResourceW, UpdateResourceW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{RT_GROUP_ICON, RT_ICON};

const LANG_EN_US: u16 = 0x0409;
const GROUP_ICON_ID: usize = 1;

pub struct IconImage {
    width: u8,
    height: u8,
    color_count: u8,
    reserved: u8,
    planes: u16,
    bit_count: u16,
    data: Vec<u8>,
}

/// Parse a Windows `.ico` file into its individual images.
pub fn parse_ico(data: &[u8]) -> Result<Vec<IconImage>, String> {
    if data.len() < 6 {
        return Err("file is too short to be an ICO".to_string());
    }
    let reserved = u16::from_le_bytes([data[0], data[1]]);
    let kind = u16::from_le_bytes([data[2], data[3]]);
    let count = u16::from_le_bytes([data[4], data[5]]) as usize;
    if reserved != 0 || kind != 1 {
        return Err("not an ICO file (expected type 1 icon header)".to_string());
    }
    if count == 0 {
        return Err("ICO file contains no images".to_string());
    }
    if 6 + count * 16 > data.len() {
        return Err("ICO directory is truncated".to_string());
    }
    let mut images = Vec::with_capacity(count);
    for i in 0..count {
        let off = 6 + i * 16;
        let e = &data[off..off + 16];
        let bytes_in_res = u32::from_le_bytes([e[8], e[9], e[10], e[11]]) as usize;
        let image_offset = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as usize;
        if bytes_in_res == 0 {
            return Err(format!("ICO image {} is empty", i + 1));
        }
        let end = image_offset
            .checked_add(bytes_in_res)
            .ok_or_else(|| format!("ICO image {} has an invalid offset", i + 1))?;
        if end > data.len() {
            return Err(format!("ICO image {} extends past end of file", i + 1));
        }
        images.push(IconImage {
            width: e[0],
            height: e[1],
            color_count: e[2],
            reserved: e[3],
            planes: u16::from_le_bytes([e[4], e[5]]),
            bit_count: u16::from_le_bytes([e[6], e[7]]),
            data: data[image_offset..end].to_vec(),
        });
    }
    Ok(images)
}

/// Replace the icon resources of `stub` and return the modified PE image.
///
/// The stub is copied to a temporary file, `BeginUpdateResourceW` /
/// `UpdateResourceW` / `EndUpdateResourceW` rewrite its resource section
/// (adding `.rsrc` when the PE has none), and the result is read back.
pub fn apply_icon(stub: &[u8], images: &[IconImage]) -> Result<Vec<u8>, String> {
    let tmp = temp_path();
    fs::write(&tmp, stub).map_err(|e| format!("cannot write temporary file {}: {e}", tmp.display()))?;
    let result = update_resources(&tmp, images);
    let out = match &result {
        Ok(()) => fs::read(&tmp).map_err(|e| format!("cannot read back {}: {e}", tmp.display())),
        Err(e) => Err(e.clone()),
    };
    let _ = fs::remove_file(&tmp);
    out
}

fn update_resources(path: &Path, images: &[IconImage]) -> Result<(), String> {
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let handle = BeginUpdateResourceW(wide.as_ptr(), 0);
        if handle.is_null() {
            return Err(format!("BeginUpdateResourceW failed (error {})", GetLastError()));
        }
        let mut failed: Option<String> = None;
        for (i, img) in images.iter().enumerate() {
            let id = (i + 1) as *const u16;
            let ok = UpdateResourceW(
                handle,
                RT_ICON,
                id,
                LANG_EN_US,
                img.data.as_ptr() as *const c_void,
                img.data.len() as u32,
            );
            if ok == 0 {
                failed = Some(format!(
                    "UpdateResourceW(RT_ICON {}) failed (error {})",
                    i + 1,
                    GetLastError()
                ));
                break;
            }
        }
        if failed.is_none() {
            let group = build_group(images);
            let ok = UpdateResourceW(
                handle,
                RT_GROUP_ICON,
                GROUP_ICON_ID as *const u16,
                LANG_EN_US,
                group.as_ptr() as *const c_void,
                group.len() as u32,
            );
            if ok == 0 {
                failed = Some(format!(
                    "UpdateResourceW(RT_GROUP_ICON) failed (error {})",
                    GetLastError()
                ));
            }
        }
        let discard = if failed.is_some() { 1 } else { 0 };
        if EndUpdateResourceW(handle, discard) == 0 && failed.is_none() {
            failed = Some(format!("EndUpdateResourceW failed (error {})", GetLastError()));
        }
        match failed {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// Build an RT_GROUP_ICON (GRPICONDIR + GRPICONDIRENTRY[]) resource.
/// Each entry refers to RT_ICON id `index + 1`.
fn build_group(images: &[IconImage]) -> Vec<u8> {
    let mut g = Vec::with_capacity(6 + images.len() * 14);
    g.extend_from_slice(&0u16.to_le_bytes()); // reserved
    g.extend_from_slice(&1u16.to_le_bytes()); // resource type: icon
    g.extend_from_slice(&(images.len() as u16).to_le_bytes());
    for (i, img) in images.iter().enumerate() {
        g.push(img.width);
        g.push(img.height);
        g.push(img.color_count);
        g.push(img.reserved);
        g.extend_from_slice(&img.planes.to_le_bytes());
        g.extend_from_slice(&img.bit_count.to_le_bytes());
        g.extend_from_slice(&(img.data.len() as u32).to_le_bytes());
        g.extend_from_slice(&(i as u16 + 1).to_le_bytes());
    }
    g
}

fn temp_path() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("rsfx-icon-{}-{nanos}.tmp", std::process::id()))
}
