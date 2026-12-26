//! Audited pure-Rust cryptography powered by RustCrypto (`argon2`, `sha2`, `hmac`, `subtle`).
//! Zero hand-rolled primitives and zero C FFI.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// OWASP 2023+ recommended Argon2id parameters: 19 MiB memory, 2 iterations, 1 lane.
const ARGON2_M_COST_KIB: u32 = 19_456;
const ARGON2_T_COST: u32 = 2;
const ARGON2_P_COST: u32 = 1;

/// Audited RustCrypto SHA-256 (FIPS 180-4).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Audited RustCrypto HMAC-SHA256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Legacy PBKDF2-HMAC-SHA256 verification helper (used strictly to verify & transparently
/// upgrade pre-Argon2id accounts on next successful sign-in).
fn legacy_pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let iters = iterations.max(1);
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(password, &salt_block);
    let mut out = u;
    for _ in 1..iters {
        u = hmac_sha256(password, &u);
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

pub fn sha256_hex(data: &[u8]) -> String {
    to_hex(&sha256(data))
}

pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    to_hex(&hmac_sha256(key, data))
}

/// Cryptographically secure OS-backed random hex string.
pub fn random_hex(num_bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::getrandom(&mut buf).map_err(|e| format!("CSPRNG error: {e}"))?;
    Ok(to_hex(&buf))
}

/// Enforces baseline password complexity (8+ chars, upper, lower, digit).
pub fn validate_password_policy(password: &str) -> Result<(), String> {
    if password.len() < 8 {
        return Err("Password must be at least 8 characters long".to_string());
    }
    if password.len() > 128 {
        return Err("Password must be 128 characters or fewer".to_string());
    }
    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    if !(has_upper && has_lower && has_digit) {
        return Err(
            "Password must include at least 1 uppercase letter, 1 lowercase letter, and 1 number"
                .to_string(),
        );
    }
    Ok(())
}

fn build_argon2() -> Result<Argon2<'static>, String> {
    let params = Params::new(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST, Some(32))
        .map_err(|e| format!("Argon2 params error: {e}"))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Hashes a password with OWASP-recommended Argon2id (`m=19456 KiB, t=2, p=1`).
pub fn hash_password(password: &str) -> Result<String, String> {
    validate_password_policy(password)?;
    let mut salt_bytes = [0u8; 16];
    getrandom::getrandom(&mut salt_bytes).map_err(|e| format!("CSPRNG error: {e}"))?;
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|e| format!("Salt encode error: {e}"))?;
    let argon2 = build_argon2()?;
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| format!("Argon2id hash error: {e}"))?;
    Ok(hash.to_string())
}

/// Returns true if a stored password hash uses a legacy scheme (e.g. PBKDF2) and should be
/// transparently re-hashed to Argon2id on next successful login.
pub fn needs_password_rehash(stored: &str) -> bool {
    !stored.starts_with("$argon2id$")
}

/// Verifies a password against either an Argon2id PHC string or a legacy `pbkdf2_sha256$` hash.
pub fn verify_password(password: &str, stored: &str) -> bool {
    if stored.starts_with("$argon2id$") {
        let Ok(parsed) = PasswordHash::new(stored) else {
            return false;
        };
        return Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok();
    }
    // Backward-compatible legacy PBKDF2-HMAC-SHA256 verification
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2_sha256" {
        return false;
    }
    let Ok(iters) = parts[1].parse::<u32>() else {
        return false;
    };
    if !(10_000..=2_000_000).contains(&iters) {
        return false;
    }
    let Some(salt) = from_hex(parts[2]) else {
        return false;
    };
    let Some(expected) = from_hex(parts[3]) else {
        return false;
    };
    if expected.len() != 32 {
        return false;
    }
    let actual = legacy_pbkdf2_hmac_sha256(password.as_bytes(), &salt, iters);
    bool::from(actual.ct_eq(expected.as_slice()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_and_hmac_match_rfc_vectors() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hmac_sha256_hex(b"key", b"The quick brown fox jumps over the lazy dog"),
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
    }

    #[test]
    fn password_policy_and_argon2id_hash_roundtrip() {
        assert!(validate_password_policy("short1A").is_err());
        assert!(validate_password_policy("alllowercase1").is_err());
        assert!(validate_password_policy("NoDigitsHere").is_err());

        let h = hash_password("SecurePass123").expect("argon2id hash ok");
        assert!(h.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(!needs_password_rehash(&h));
        assert!(verify_password("SecurePass123", &h));
        assert!(!verify_password("WrongPass123", &h));
    }

    #[test]
    fn legacy_pbkdf2_verifies_and_flags_rehash() {
        let salt = b"0123456789abcdef";
        let dk = legacy_pbkdf2_hmac_sha256(b"LegacyPass123", salt, 10_000);
        let legacy = format!("pbkdf2_sha256$10000${}${}", to_hex(salt), to_hex(&dk));
        assert!(needs_password_rehash(&legacy));
        assert!(verify_password("LegacyPass123", &legacy));
        assert!(!verify_password("WrongPass123", &legacy));
    }
}
