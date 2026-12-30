use age::armor::{ArmoredReader, ArmoredWriter, Format};
use age::secrecy::{ExposeSecret, SecretString};
use age::{Decryptor, Encryptor, Identity, Recipient};
use serde::Serialize;
use std::io::{Read, Write};
use std::str::FromStr;
use zeroize::Zeroizing;

pub const MAX_AGE_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_AGE_RECIPIENTS: usize = 64;
pub const MAX_AGE_INPUT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_SCRYPT_WORK_FACTOR: u8 = 20;

#[derive(Debug, Serialize)]
pub struct AgeKeypair {
    pub kind: String,
    pub public_key: String,
    pub secret_key: String,
}

pub fn generate_age_keypair() -> AgeKeypair {
    #[allow(deprecated)]
    let identity = age::x25519::Identity::generate();
    let public_key = identity.to_public().to_string();
    let secret = identity.to_string();
    AgeKeypair {
        kind: "classic_x25519".to_string(),
        public_key,
        secret_key: secret.expose_secret().to_string(),
    }
}

pub fn generate_age_pq_keypair() -> AgeKeypair {
    let identity = age::pq::Identity::generate();
    let public_key = identity.to_public().to_string();
    let secret = identity.to_string();
    AgeKeypair {
        kind: "pq_mlkem768x25519".to_string(),
        public_key,
        secret_key: secret.expose_secret().to_string(),
    }
}

/// Rejects malformed or flooded age headers before passing data to `age::Decryptor`.
pub fn validate_age_header_limits(bytes: &[u8]) -> Result<(), String> {
    if bytes.is_empty() {
        return Err("Encrypted age input is empty.".to_string());
    }
    if bytes.len() > MAX_AGE_INPUT_BYTES {
        return Err(format!(
            "Encrypted age input exceeds maximum size ({MAX_AGE_INPUT_BYTES} bytes)."
        ));
    }

    // If armored, locate first body line only when checking stanza count on raw text.
    if bytes.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----") {
        let end_marker = b"-----END AGE ENCRYPTED FILE-----";
        if !bytes.windows(end_marker.len()).any(|w| w == end_marker) {
            return Err("Truncated armored age file (missing END marker).".to_string());
        }
        return Ok(());
    }

    if !bytes.starts_with(b"age-encryption.org/v1\n") {
        return Err("Invalid age header magic (expected 'age-encryption.org/v1').".to_string());
    }
    let header_slice = &bytes[..bytes.len().min(MAX_AGE_HEADER_BYTES)];
    let mut recipient_count = 0usize;
    let mut found_mac = false;
    for line in header_slice.split(|&b| b == b'\n') {
        if line.starts_with(b"-> ") {
            recipient_count += 1;
            if recipient_count > MAX_AGE_RECIPIENTS {
                return Err(format!(
                    "age header exceeds maximum recipient stanza count ({MAX_AGE_RECIPIENTS})."
                ));
            }
        } else if line.starts_with(b"--- ") {
            found_mac = true;
            break;
        }
    }
    if !found_mac {
        return Err(format!(
            "age header exceeded {MAX_AGE_HEADER_BYTES} bytes or is missing '---' MAC footer."
        ));
    }
    Ok(())
}

pub fn parse_age_recipient(raw: &str) -> Result<Box<dyn Recipient + Send>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Recipient cannot be empty.".to_string());
    }
    if trimmed.starts_with("age1pq1") {
        let r = age::pq::Recipient::from_str(trimmed).map_err(|_| {
            format!("Invalid age post-quantum (ML-KEM-768 + X25519) recipient '{trimmed}'.")
        })?;
        return Ok(Box::new(r));
    }
    if trimmed.starts_with("age1") {
        #[allow(deprecated)]
        let r = age::x25519::Recipient::from_str(trimmed)
            .map_err(|_| format!("Invalid age x25519 recipient '{trimmed}'."))?;
        return Ok(Box::new(r));
    }
    if trimmed.starts_with("ssh-ed25519 ") || trimmed.starts_with("ssh-rsa ") {
        #[allow(deprecated)]
        let r = age::ssh::Recipient::from_str(trimmed).map_err(|_| {
            "Invalid SSH recipient key (only ssh-ed25519 and ssh-rsa supported).".to_string()
        })?;
        return Ok(Box::new(r));
    }
    Err(
        "Unsupported recipient format (expected age1pq1..., age1..., ssh-ed25519, or ssh-rsa)."
            .to_string(),
    )
}

pub fn parse_age_identity(raw: &str) -> Result<Box<dyn Identity>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Identity key cannot be empty.".to_string());
    }
    if trimmed.len() > 64 * 1024 {
        return Err("Identity key exceeds maximum size (64 KiB).".to_string());
    }
    if trimmed.starts_with("AGE-SECRET-KEY-PQ-1") {
        let id = age::pq::Identity::from_str(trimmed)
            .map_err(|_| "Invalid age post-quantum secret identity.".to_string())?;
        return Ok(Box::new(id));
    }
    if trimmed.starts_with("AGE-SECRET-KEY-1") {
        let id = age::x25519::Identity::from_str(trimmed)
            .map_err(|_| "Invalid age x25519 secret identity.".to_string())?;
        return Ok(Box::new(id));
    }
    if trimmed.contains("OPENSSH PRIVATE KEY") || trimmed.contains("PRIVATE KEY") {
        let secret = SecretString::from(trimmed.to_string());
        let id = age::ssh::Identity::from_buffer(secret.expose_secret().as_bytes(), None)
            .map_err(|_| "Could not parse SSH private key (encrypted SSH keys require unencrypted PEM or passphrase unlock).".to_string())?;
        return Ok(Box::new(id));
    }
    Err(
        "Unsupported identity format (expected AGE-SECRET-KEY-PQ-1..., AGE-SECRET-KEY-1..., or SSH private key)."
            .to_string(),
    )
}

pub fn encrypt_bytes(
    plaintext: &[u8],
    recipients_raw: &[String],
    passphrase: Option<&Zeroizing<String>>,
    armor: bool,
) -> Result<Vec<u8>, String> {
    if plaintext.len() > MAX_AGE_INPUT_BYTES {
        return Err(format!(
            "Plaintext exceeds maximum age size ({MAX_AGE_INPUT_BYTES} bytes)."
        ));
    }
    let encryptor = if let Some(pw) = passphrase.filter(|p| !p.is_empty()) {
        if !recipients_raw.iter().all(|r| r.trim().is_empty()) {
            return Err("Specify either passphrase OR recipients, not both.".to_string());
        }
        Encryptor::with_user_passphrase(SecretString::from(pw.as_str().to_string()))
    } else {
        let mut parsed = Vec::new();
        for raw in recipients_raw {
            let t = raw.trim();
            if t.is_empty() {
                continue;
            }
            if parsed.len() >= MAX_AGE_RECIPIENTS {
                return Err(format!(
                    "At most {MAX_AGE_RECIPIENTS} recipients are allowed."
                ));
            }
            parsed.push(parse_age_recipient(t)?);
        }
        if parsed.is_empty() {
            return Err("Provide at least one recipient or a passphrase.".to_string());
        }
        let refs = parsed.iter().map(|b| b.as_ref() as &dyn Recipient);
        Encryptor::with_recipients(refs)
            .map_err(|e| format!("Failed to initialize age encryptor: {e}"))?
    };

    let mut out = Vec::new();
    if armor {
        let mut aw = ArmoredWriter::wrap_output(&mut out, Format::AsciiArmor)
            .map_err(|e| format!("Armor init failed: {e}"))?;
        let mut writer = encryptor
            .wrap_output(&mut aw)
            .map_err(|e| format!("age encryption failed: {e}"))?;
        writer
            .write_all(plaintext)
            .map_err(|e| format!("age write failed: {e}"))?;
        writer
            .finish()
            .map_err(|e| format!("age finish failed: {e}"))?;
        aw.finish()
            .map_err(|e| format!("Armor finish failed: {e}"))?;
    } else {
        let mut writer = encryptor
            .wrap_output(&mut out)
            .map_err(|e| format!("age encryption failed: {e}"))?;
        writer
            .write_all(plaintext)
            .map_err(|e| format!("age write failed: {e}"))?;
        writer
            .finish()
            .map_err(|e| format!("age finish failed: {e}"))?;
    }
    Ok(out)
}

pub fn decrypt_bytes(
    ciphertext: &[u8],
    identity_raw: Option<&Zeroizing<String>>,
    passphrase: Option<&Zeroizing<String>>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    validate_age_header_limits(ciphertext)?;

    let mut decoded_header_buf = Vec::new();
    let raw_slice: &[u8] = if ciphertext.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----") {
        let reader = ArmoredReader::new(ciphertext);
        reader
            .take((MAX_AGE_INPUT_BYTES + 1) as u64)
            .read_to_end(&mut decoded_header_buf)
            .map_err(|_| "Malformed ASCII-armored age payload.".to_string())?;
        if decoded_header_buf.len() > MAX_AGE_INPUT_BYTES {
            return Err("Decoded armored age payload exceeds size limit.".to_string());
        }
        // Re-validate stanza limits on the de-armored binary header!
        validate_age_header_limits(&decoded_header_buf)?;
        &decoded_header_buf
    } else {
        ciphertext
    };

    let decryptor =
        Decryptor::new(raw_slice).map_err(|_| "Invalid or corrupted age header.".to_string())?;

    let mut plain = Zeroizing::new(Vec::new());
    if decryptor.is_scrypt() {
        let pw = passphrase.filter(|p| !p.is_empty()).ok_or_else(|| {
            "File is passphrase-encrypted; please enter the passphrase.".to_string()
        })?;
        let mut id = age::scrypt::Identity::new(SecretString::from(pw.as_str().to_string()));
        id.set_max_work_factor(MAX_SCRYPT_WORK_FACTOR);
        let reader = decryptor
            .decrypt(std::iter::once(&id as &dyn Identity))
            .map_err(|_| {
                "Passphrase decryption failed (wrong passphrase or excessive work factor)."
                    .to_string()
            })?;
        reader
            .take((MAX_AGE_INPUT_BYTES + 1) as u64)
            .read_to_end(&mut plain)
            .map_err(|_| "Corrupted age ciphertext stream.".to_string())?;
    } else {
        let id_str = identity_raw
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "File requires an age or SSH private identity key.".to_string())?;
        let id = parse_age_identity(id_str.as_str())?;
        let reader = decryptor
            .decrypt(std::iter::once(id.as_ref()))
            .map_err(|_| "Decryption failed (no matching recipient key).".to_string())?;
        reader
            .take((MAX_AGE_INPUT_BYTES + 1) as u64)
            .read_to_end(&mut plain)
            .map_err(|_| "Corrupted age ciphertext stream.".to_string())?;
    }

    if plain.len() > MAX_AGE_INPUT_BYTES {
        return Err("Decrypted output exceeded maximum size limit.".to_string());
    }
    Ok(plain)
}
