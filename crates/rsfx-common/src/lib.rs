//! Shared definitions for the rSFX packer (rsfx-tool) and the stub (rsfx-stub).
//!
//! Container layout, written by `rsfx-tool` and read by the stub:
//!
//! ```text
//! [ rsfx stub exe ][ payload blob ][ trailer (40 bytes) ]
//! ```
//!
//! * The trailer sits at the very end of the file, so locating it is a single
//!   40-byte read from EOF.  Because the stub only ever reads the last 40
//!   bytes, the trailer magic living in the stub's own `.rdata` can never be
//!   confused with a real package.
//! * The payload blob starts with a plaintext fixed header (magic, cipher,
//!   KDF parameters, salt, nonce and key verifier) followed by the payload
//!   body: a raw DEFLATE stream of the inner archive, optionally encrypted
//!   with AES-256-GCM.
//! * The inner archive holds the original `config.ini` text plus every file
//!   and directory of the payload, so the config is compressed (and encrypted)
//!   together with the payload instead of being appended as plaintext INI.

pub mod archive;
pub mod config;
pub mod crypto;
pub mod format;

pub use archive::{build_archive, compress, decompress, Archive, Entry, EntryKind};
pub use config::{Config, LaunchMode};
pub use format::{
    is_safe_relative_path, BlobHeader, Trailer, BLOB_MAGIC, TRAILER_MAGIC, TRAILER_SIZE,
};
