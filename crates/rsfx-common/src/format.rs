//! Binary container definitions: trailer, blob header, exit codes, path safety.

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Footer placed at the very end of a package (40 bytes, little-endian).
pub const TRAILER_MAGIC: [u8; 8] = *b"RSFXTR01";
pub const TRAILER_SIZE: usize = 40;

/// First 8 bytes of the payload blob.
pub const BLOB_MAGIC: [u8; 8] = *b"RSFXBL01";
/// First 8 bytes of the (decompressed) inner archive.
pub const ARCHIVE_MAGIC: [u8; 8] = *b"RSFXAR01";

/// Fixed part of the blob header, before the optional masked password bytes.
pub const BLOB_HEADER_FIXED: usize = 8 + 2 + 2 + 4 + 16 + 12 + 32 + 8 + 8 + 8 + 4 + 2 + 2;

pub const FLAG_ENCRYPTED: u16 = 0x0001;
pub const FLAG_EMBED_PASSWORD: u16 = 0x0002;

/// Exit codes shared by the stub and the packer (same spirit as uSFX).
pub const EXIT_OK: i32 = 0;
/// stub: bad package/config/args; packer: bad command line.
pub const EXIT_INVALID_INPUT: i32 = 1;
/// stub: temp directory could not be created.
pub const EXIT_NO_WORKDIR: i32 = 2;
/// stub: payload stream unreadable/undecryptable; packer: compress/encrypt/write failed.
pub const EXIT_UNPACK_FAILED: i32 = 3;
/// stub: archive could not be extracted/decompressed.
pub const EXIT_EXTRACT_FAILED: i32 = 4;
/// stub: entry program missing, failed to start or returned non-zero.
pub const EXIT_ENTRY_FAILED: i32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trailer {
    pub version: u32,
    pub flags: u32,
    pub blob_offset: u64,
    pub blob_size: u64,
    pub reserved: u64,
}

impl Trailer {
    pub fn to_bytes(&self) -> [u8; TRAILER_SIZE] {
        let mut out = [0u8; TRAILER_SIZE];
        out[0..8].copy_from_slice(&TRAILER_MAGIC);
        out[8..12].copy_from_slice(&self.version.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..24].copy_from_slice(&self.blob_offset.to_le_bytes());
        out[24..32].copy_from_slice(&self.blob_size.to_le_bytes());
        out[32..40].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < TRAILER_SIZE {
            return Err("package trailer is truncated".to_string());
        }
        let b = &bytes[bytes.len() - TRAILER_SIZE..];
        if b[0..8] != TRAILER_MAGIC {
            return Err(
                "this file has no rSFX package trailer - it is not a package built by rsfx-tool"
                    .to_string(),
            );
        }
        Ok(Self {
            version: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            flags: u32::from_le_bytes(b[12..16].try_into().unwrap()),
            blob_offset: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            blob_size: u64::from_le_bytes(b[24..32].try_into().unwrap()),
            reserved: u64::from_le_bytes(b[32..40].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone)]
pub struct BlobHeader {
    pub version: u16,
    pub flags: u16,
    pub iterations: u32,
    pub salt: [u8; 16],
    pub nonce: [u8; 12],
    pub key_check: [u8; 32],
    /// Size of the decompressed inner archive.
    pub plain_size: u64,
    /// Size of the DEFLATE stream before encryption.
    pub compressed_size: u64,
    /// Size of the body that follows the header (ciphertext incl. GCM tag, or
    /// the plain compressed stream when not encrypted).
    pub stored_size: u64,
    /// CRC-32 of the decompressed inner archive (integrity check that also
    /// covers unencrypted packages).
    pub checksum: u32,
    /// Masked password bytes when `FLAG_EMBED_PASSWORD` is set. Not part of
    /// the serialized fixed header (its length is `len`).
    pub embedded_password: Vec<u8>,
}

impl BlobHeader {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BLOB_HEADER_FIXED + self.embedded_password.len());
        out.extend_from_slice(&BLOB_MAGIC);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.iterations.to_le_bytes());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.key_check);
        out.extend_from_slice(&self.plain_size.to_le_bytes());
        out.extend_from_slice(&self.compressed_size.to_le_bytes());
        out.extend_from_slice(&self.stored_size.to_le_bytes());
        out.extend_from_slice(&self.checksum.to_le_bytes());
        out.extend_from_slice(&(self.embedded_password.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.embedded_password);
        out
    }

    /// Returns the header and the number of header bytes consumed.
    pub fn decode(data: &[u8]) -> Result<(Self, usize), String> {
        if data.len() < BLOB_HEADER_FIXED {
            return Err("payload header is truncated".to_string());
        }
        if data[0..8] != BLOB_MAGIC {
            return Err("payload does not start with an rSFX blob header".to_string());
        }
        let version = u16::from_le_bytes(data[8..10].try_into().unwrap());
        if version != 1 {
            return Err(format!("unsupported payload format version {version}"));
        }
        let flags = u16::from_le_bytes(data[10..12].try_into().unwrap());
        let iterations = u32::from_le_bytes(data[12..16].try_into().unwrap());
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&data[16..32]);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&data[32..44]);
        let mut key_check = [0u8; 32];
        key_check.copy_from_slice(&data[44..76]);
        let plain_size = u64::from_le_bytes(data[76..84].try_into().unwrap());
        let compressed_size = u64::from_le_bytes(data[84..92].try_into().unwrap());
        let stored_size = u64::from_le_bytes(data[92..100].try_into().unwrap());
        let checksum = u32::from_le_bytes(data[100..104].try_into().unwrap());
        let pw_len = u16::from_le_bytes(data[104..106].try_into().unwrap()) as usize;
        let total = BLOB_HEADER_FIXED + pw_len;
        if data.len() < total {
            return Err("payload header is truncated (password field)".to_string());
        }
        let embedded_password = data[BLOB_HEADER_FIXED..total].to_vec();
        Ok((
            Self {
                version,
                flags,
                iterations,
                salt,
                nonce,
                key_check,
                plain_size,
                compressed_size,
                stored_size,
                checksum,
                embedded_password,
            },
            total,
        ))
    }

    pub fn is_encrypted(&self) -> bool {
        self.flags & FLAG_ENCRYPTED != 0
    }

    pub fn has_embedded_password(&self) -> bool {
        self.flags & FLAG_EMBED_PASSWORD != 0
    }
}

/// Rejects names that could escape the extraction directory: `..` segments,
/// drive-qualified (`C:\x`) or rooted (`\x`, `/x`, `//srv/x`) names, and
/// empty names.
pub fn is_safe_relative_path(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let bytes = path.as_bytes();
    if bytes[0] == b'/' || bytes[0] == b'\\' {
        return false;
    }
    if bytes.len() > 1 && bytes[1] == b':' {
        return false;
    }
    let last = path.rsplit(['/', '\\']).next().unwrap_or("");
    if last == "." || last == ".." || last.is_empty() {
        return false;
    }
    !path
        .split(['/', '\\'])
        .any(|segment| segment == ".." || segment == ".")
}
