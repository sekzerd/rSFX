//! Payload archive: `config.ini` text + a flat list of files/directories,
//! serialized to a compact binary buffer and compressed as a single raw
//! DEFLATE stream.
//!
//! Inner layout (all little-endian):
//!
//! ```text
//! magic "RSFXAR01" (8)
//! u32 config_len, config UTF-8 bytes
//! u32 entry_count
//! per entry:
//!   u8  kind (0 = file, 1 = directory)
//!   u16 name_len, UTF-8 name with '/' separators, relative to payload root
//!   if file: u64 size, raw bytes
//! ```

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;

use crate::format::{is_safe_relative_path, ARCHIVE_MAGIC};

const MAX_ENTRIES: usize = 1_000_000;
const MAX_NAME_LEN: usize = 32_767;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub kind: EntryKind,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Archive {
    pub config: String,
    pub entries: Vec<Entry>,
}

impl Archive {
    /// Finds a file entry by name (case-insensitive on ASCII, like Windows),
    /// accepting either '/' or '\' separators.
    pub fn find_file(&self, name: &str) -> Option<&Entry> {
        let wanted = name.replace('\\', "/");
        self.entries.iter().find(|e| {
            e.kind == EntryKind::File && e.name.eq_ignore_ascii_case(&wanted)
        })
    }

    pub fn has_path(&self, name: &str) -> bool {
        let wanted = name.replace('\\', "/");
        self.entries
            .iter()
            .any(|e| e.name.eq_ignore_ascii_case(&wanted))
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&ARCHIVE_MAGIC);
        out.extend_from_slice(&(self.config.len() as u32).to_le_bytes());
        out.extend_from_slice(self.config.as_bytes());
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for entry in &self.entries {
            out.push(match entry.kind {
                EntryKind::File => 0,
                EntryKind::Dir => 1,
            });
            out.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
            out.extend_from_slice(entry.name.as_bytes());
            if entry.kind == EntryKind::File {
                out.extend_from_slice(&(entry.data.len() as u64).to_le_bytes());
                out.extend_from_slice(&entry.data);
            }
        }
        out
    }

    pub fn parse(data: &[u8]) -> Result<Self, String> {
        let mut cur = Cursor::new(data);
        let magic = cur.take(8)?;
        if magic != ARCHIVE_MAGIC {
            return Err("archive magic mismatch (corrupted payload?)".to_string());
        }
        let config_len = cur.u32()? as usize;
        if config_len > 1024 * 1024 {
            return Err("config in archive is unreasonably large".to_string());
        }
        let config = String::from_utf8(cur.take(config_len)?.to_vec())
            .map_err(|_| "config in archive is not valid UTF-8".to_string())?;
        let count = cur.u32()? as usize;
        if count > MAX_ENTRIES {
            return Err("archive has too many entries".to_string());
        }
        let mut entries = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            let kind_byte = cur.take(1)?[0];
            let kind = match kind_byte {
                0 => EntryKind::File,
                1 => EntryKind::Dir,
                other => return Err(format!("unknown archive entry kind {other}")),
            };
            let name_len = cur.u16()? as usize;
            if name_len == 0 || name_len > MAX_NAME_LEN {
                return Err("archive entry name has invalid length".to_string());
            }
            let name = String::from_utf8(cur.take(name_len)?.to_vec())
                .map_err(|_| "archive entry name is not valid UTF-8".to_string())?;
            let data = if kind == EntryKind::File {
                let size = cur.u64()?;
                let size = usize::try_from(size).map_err(|_| "file too large".to_string())?;
                cur.take(size)?.to_vec()
            } else {
                Vec::new()
            };
            entries.push(Entry { name, kind, data });
        }
        Ok(Self { config, entries })
    }
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn take(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "archive offset overflow".to_string())?;
        if end > self.data.len() {
            return Err("archive is truncated".to_string());
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
}

/// Collects `root` (a directory, or a single file) into an [`Archive`].
/// `skip` lists absolute paths that must not be packed (for example the output
/// executable when it is written inside the payload directory).
pub fn build_archive(
    root: &Path,
    config_text: &str,
    skip: &[PathBuf],
) -> Result<Archive, String> {
    let root = root
        .canonicalize()
        .map_err(|e| format!("cannot access payload path {}: {e}", root.display()))?;
    let meta = fs::metadata(&root).map_err(|e| format!("cannot stat {}: {e}", root.display()))?;
    let skip_canon: Vec<PathBuf> = skip
        .iter()
        .filter_map(|p| p.canonicalize().ok().or_else(|| Some(p.clone())))
        .collect();

    let mut entries = Vec::new();
    if meta.is_dir() {
        collect_dir(&root, &root, &skip_canon, &mut entries)?;
    } else if meta.is_file() {
        let name = root
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| "input file has no name".to_string())?;
        let data = fs::read(&root).map_err(|e| format!("cannot read {}: {e}", root.display()))?;
        entries.push(Entry {
            name,
            kind: EntryKind::File,
            data,
        });
    } else {
        return Err(format!(
            "payload input is neither a file nor a directory: {}",
            root.display()
        ));
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(Archive {
        config: config_text.to_string(),
        entries,
    })
}

fn collect_dir(
    root: &Path,
    dir: &Path,
    skip: &[PathBuf],
    out: &mut Vec<Entry>,
) -> Result<(), String> {
    let mut children: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("cannot read directory {}: {e}", dir.display()))?
        .filter_map(|r| r.ok().map(|e| e.path()))
        .collect();
    children.sort();
    for path in children {
        if skip.iter().any(|s| s == &path) {
            continue;
        }
        let md = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if md.file_type().is_symlink() {
            continue; // never follow symlinks/junctions
        }
        let rel = path
            .strip_prefix(root)
            .map_err(|e| format!("internal error: {e}"))?;
        let name = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        if name.is_empty() || name.len() > MAX_NAME_LEN || !is_safe_relative_path(&name) {
            continue;
        }
        if md.is_dir() {
            out.push(Entry {
                name,
                kind: EntryKind::Dir,
                data: Vec::new(),
            });
            collect_dir(root, &path, skip, out)?;
        } else if md.is_file() {
            let data =
                fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            out.push(Entry {
                name,
                kind: EntryKind::File,
                data,
            });
        }
    }
    Ok(())
}

/// Raw DEFLATE compression (best level).
pub fn compress(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(raw)
        .map_err(|e| format!("compression failed: {e}"))?;
    encoder
        .finish()
        .map_err(|e| format!("compression failed: {e}"))
}

/// Raw DEFLATE decompression with a hard output limit (`limit` bytes) so a
/// corrupted/malicious stream cannot exhaust memory.
pub fn decompress(data: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let decoder = DeflateDecoder::new(data);
    let mut out = Vec::new();
    let mut reader = decoder.take(limit as u64 + 1);
    reader
        .read_to_end(&mut out)
        .map_err(|e| format!("decompression failed: {e}"))?;
    if out.len() > limit {
        return Err("decompressed payload exceeds its declared size".to_string());
    }
    Ok(out)
}
