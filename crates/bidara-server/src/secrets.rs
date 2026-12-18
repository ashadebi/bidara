//! Enkripsi at-rest untuk kredensial backup & token Telegram.
//!
//! ChaCha20-Poly1305 dengan kunci dari env `BIDARA_SECRET_KEY`
//! (passphrase apa pun di-hash SHA-256 menjadi kunci 32 byte; idealnya
//! 64 hex acak). Format simpan: `v1:<base64(nonce12 || ciphertext)>`.
//! Nilai plaintext tidak pernah dilog/ditampilkan.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key, Nonce,
};
use sha2::{Digest, Sha256};
use std::io::Read as _;

fn key() -> Option<Key> {
    let raw = std::env::var("BIDARA_SECRET_KEY").ok()?;
    if raw.trim().is_empty() {
        return None;
    }
    let digest = Sha256::digest(raw.trim().as_bytes());
    Some(*Key::from_slice(&digest))
}

#[must_use]
pub fn secret_key_configured() -> bool {
    key().is_some()
}

/// Enkripsi plaintext; `Err` bila `BIDARA_SECRET_KEY` belum diset.
pub fn encrypt(plain: &str) -> Result<String, String> {
    let key = key().ok_or_else(|| {
        "BIDARA_SECRET_KEY is not set in the server env; credentials not saved".to_owned()
    })?;
    let cipher = ChaCha20Poly1305::new(&key);
    let mut nonce_bytes = [0u8; 12];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut nonce_bytes))
        .map_err(|e| format!("failed to read /dev/urandom: {e}"))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plain.as_bytes())
        .map_err(|_| "encryption failed".to_owned())?;
    let mut blob = nonce_bytes.to_vec();
    blob.extend_from_slice(&ciphertext);
    Ok(format!("v1:{}", STANDARD.encode(blob)))
}

/// Dekripsi nilai format `v1:...`. Pesan error tidak memuat nilai.
pub fn decrypt(stored: &str) -> Result<String, String> {
    let key = key().ok_or_else(|| "BIDARA_SECRET_KEY is not set".to_owned())?;
    let encoded = stored
        .strip_prefix("v1:")
        .ok_or_else(|| "unknown stored credential format".to_owned())?;
    let blob = STANDARD
        .decode(encoded)
        .map_err(|_| "stored credential is corrupt (base64)".to_owned())?;
    if blob.len() <= 12 {
        return Err("stored credential is corrupt (too short)".to_owned());
    }
    let cipher = ChaCha20Poly1305::new(&key);
    let plain = cipher
        .decrypt(Nonce::from_slice(&blob[..12]), &blob[12..])
        .map_err(|_| "decryption failed (key changed?)".to_owned())?;
    String::from_utf8(plain).map_err(|_| "stored credential is not UTF-8".to_owned())
}

/// SHA-256 hex (hash file backup).
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Masking untuk tampilan: hanya keberadaan, bukan isi.
#[must_use]
pub fn masked(stored: Option<&str>) -> &'static str {
    match stored {
        Some(s) if !s.is_empty() => "•••••••• (saved, encrypted)",
        _ => "(not set)",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        std::env::set_var("BIDARA_SECRET_KEY", "kunci-uji-bukan-rahasia");
        let enc = encrypt("token-contoh-123").unwrap();
        assert!(enc.starts_with("v1:"));
        assert!(!enc.contains("token-contoh"));
        assert_eq!(decrypt(&enc).unwrap(), "token-contoh-123");
        // nonce acak: enkripsi ulang menghasilkan blob berbeda
        assert_ne!(enc, encrypt("token-contoh-123").unwrap());
    }

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
