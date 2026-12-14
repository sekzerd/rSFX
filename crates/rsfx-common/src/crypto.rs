//! Payload confidentiality: AES-256-GCM with a PBKDF2-HMAC-SHA256 key.
//!
//! The master password comes from `[crypto] password` in config.ini.
//! * `prompt = true`  -> the password is *not* stored in the package; the stub
//!   asks for it at run time (or takes `-p` / `RSFX_PASSWORD`).
//! * `prompt = false` -> the stub must be able to decrypt unattended, so the
//!   password is stored in the blob header XOR-masked with a keystream derived
//!   from the per-package salt.  That is obfuscation, not secrecy: anyone with
//!   the binary and the format can recover it.  Use `prompt = true` when the
//!   password must actually stay secret.
//!
//! In both modes the payload body is real AES-256-GCM ciphertext; the GCM tag
//! (appended to the ciphertext) authenticates the whole stream, so a wrong
//! password or a tampered package is detected before anything runs.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use sha2::{Digest, Sha256};

pub const DEFAULT_ITERATIONS: u32 = 200_000;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const KEY_LEN: usize = 32;
pub const TAG_LEN: usize = 16;

/// Standard IEEE CRC-32 (used for the payload integrity check).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

pub fn random_bytes(buf: &mut [u8]) -> Result<(), String> {
    getrandom::getrandom(buf).map_err(|e| format!("failed to obtain random bytes: {e}"))
}

pub fn derive_key(password: &str, salt: &[u8; SALT_LEN], iterations: u32) -> [u8; KEY_LEN] {
    let mut key = [0u8; KEY_LEN];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations.max(1), &mut key);
    key
}

/// SHA-256 of the derived key, stored in the header so a wrong password is
/// reported cleanly instead of as an opaque GCM failure.
pub fn key_check(key: &[u8; KEY_LEN]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.finalize().into()
}

pub fn key_check_matches(key: &[u8; KEY_LEN], expected: &[u8; 32]) -> bool {
    let actual = key_check(key);
    // constant-time-ish comparison
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= actual[i] ^ expected[i];
    }
    diff == 0
}

fn mask_keystream(salt: &[u8; SALT_LEN], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut counter: u32 = 0;
    while out.len() < len {
        let mut hasher = Sha256::new();
        hasher.update(b"rSFX-pw-mask-v1");
        hasher.update(salt);
        hasher.update(counter.to_le_bytes());
        let block = hasher.finalize();
        out.extend_from_slice(&block[..]);
        counter += 1;
    }
    out.truncate(len);
    out
}

pub fn mask_password(password: &[u8], salt: &[u8; SALT_LEN]) -> Vec<u8> {
    let stream = mask_keystream(salt, password.len());
    password
        .iter()
        .zip(stream.iter())
        .map(|(p, k)| p ^ k)
        .collect()
}

pub fn unmask_password(masked: &[u8], salt: &[u8; SALT_LEN]) -> Result<String, String> {
    let stream = mask_keystream(salt, masked.len());
    let plain: Vec<u8> = masked.iter().zip(stream.iter()).map(|(p, k)| p ^ k).collect();
    String::from_utf8(plain).map_err(|_| "embedded password is corrupted".to_string())
}

/// Encrypts `plain`; returns `(ciphertext_with_tag, nonce)`.
pub fn encrypt(plain: &[u8], key: &[u8; KEY_LEN]) -> Result<(Vec<u8>, [u8; NONCE_LEN]), String> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("cipher init failed: {e}"))?;
    let mut nonce = [0u8; NONCE_LEN];
    random_bytes(&mut nonce)?;
    let out = cipher
        .encrypt(Nonce::from_slice(&nonce), plain)
        .map_err(|_| "AES-GCM encryption failed".to_string())?;
    Ok((out, nonce))
}

pub fn decrypt(
    ciphertext: &[u8],
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, String> {
    if ciphertext.len() < TAG_LEN {
        return Err("encrypted payload is truncated".to_string());
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("cipher init failed: {e}"))?;
    cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| "decryption failed: wrong password or corrupted payload".to_string())
}
