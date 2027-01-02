use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use cael_core::storage::{atomic_write_file, read_bytes_capped};
use cael_core::util::ensure_safe_dir;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

pub const VAULT_MAGIC: &[u8; 8] = b"CCVLT1\0\x01";
pub const MAX_VAULT_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_PROFILES: usize = 128;
pub const MAX_KEYS_PER_PROFILE: usize = 1024;
pub const MAX_ENV_IMPORT_BYTES: usize = 1024 * 1024;
pub const KEYRING_SERVICE: &str = "Cael.CaelCert";
pub const KEYRING_ACCOUNT: &str = "env-vault-master-key-v1";

pub const BACKUP_FORMAT_V1: &str = "caelcert-vault-backup-v1";
pub const MIN_BACKUP_PASSPHRASE_CHARS: usize = 12;
pub const DEFAULT_ARGON2_M_KIB: u32 = 65_536;
pub const DEFAULT_ARGON2_T_COST: u32 = 3;
pub const DEFAULT_ARGON2_P_COST: u32 = 1;
pub const MIN_ARGON2_M_KIB: u32 = 8_192;
pub const MAX_ARGON2_M_KIB: u32 = 262_144;
pub const MAX_ARGON2_T_COST: u32 = 16;
pub const MAX_ARGON2_P_COST: u32 = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultBackupKdf {
    algorithm: String,
    version: u32,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    salt_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultBackupEnvelope {
    format: String,
    kdf: VaultBackupKdf,
    cipher: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

pub type VaultEntryList = Vec<(String, Zeroizing<String>)>;

#[derive(Debug, Clone, Serialize)]
pub struct VaultBackupExportStats {
    pub profile_count: usize,
    pub key_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultBackupImportReport {
    pub profiles_imported: usize,
    pub keys_added: usize,
    pub keys_updated: usize,
    pub keys_skipped: usize,
}

fn validate_argon2_params(m_kib: u32, t_cost: u32, p_cost: u32) -> Result<(), String> {
    if !(MIN_ARGON2_M_KIB..=MAX_ARGON2_M_KIB).contains(&m_kib) {
        return Err(format!(
            "Unsupported Argon2id memory cost ({m_kib} KiB; allowed {MIN_ARGON2_M_KIB}–{MAX_ARGON2_M_KIB})."
        ));
    }
    if !(1..=MAX_ARGON2_T_COST).contains(&t_cost) {
        return Err(format!(
            "Unsupported Argon2id time cost ({t_cost}; allowed 1–{MAX_ARGON2_T_COST})."
        ));
    }
    if !(1..=MAX_ARGON2_P_COST).contains(&p_cost) {
        return Err(format!(
            "Unsupported Argon2id parallelism ({p_cost}; allowed 1–{MAX_ARGON2_P_COST})."
        ));
    }
    Ok(())
}

fn derive_argon2id_key(
    passphrase: &Zeroizing<String>,
    salt: &[u8; 16],
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, String> {
    validate_argon2_params(m_kib, t_cost, p_cost)?;
    let params = Params::new(m_kib, t_cost, p_cost, Some(32))
        .map_err(|_| "Invalid Argon2id parameters.".to_string())?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|_| "Argon2id key derivation failed.".to_string())?;
    Ok(key)
}

fn backup_aad(m_kib: u32, t_cost: u32, p_cost: u32, salt_b64: &str, nonce_b64: &str) -> Vec<u8> {
    format!("{BACKUP_FORMAT_V1}|argon2id|19|{m_kib}|{t_cost}|{p_cost}|{salt_b64}|{nonce_b64}")
        .into_bytes()
}

pub trait KeyStore: Send + Sync {
    fn get_master_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, String>;
    fn set_master_key(&self, key: &[u8; 32]) -> Result<(), String>;
}

pub struct OsKeyringStore;

impl KeyStore for OsKeyringStore {
    fn get_master_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT)
            .map_err(|_| "OS keychain is unavailable.".to_string())?;
        match entry.get_password() {
            Ok(encoded) => {
                let encoded = Zeroizing::new(encoded);
                let bytes = Zeroizing::new(
                    hex::decode(encoded.trim())
                        .map_err(|_| "Stored vault master key is corrupted.".to_string())?,
                );
                if bytes.len() != 32 {
                    return Err("Stored vault master key has invalid length.".to_string());
                }
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&bytes);
                Ok(Some(key))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(
                "OS keychain could not be unlocked or read; refusing plaintext fallback."
                    .to_string(),
            ),
        }
    }

    fn set_master_key(&self, key: &[u8; 32]) -> Result<(), String> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT)
            .map_err(|_| "OS keychain is unavailable.".to_string())?;
        let encoded = Zeroizing::new(hex::encode(key));
        entry.set_password(&encoded).map_err(|_| {
            "Could not save vault master key to OS keychain; refusing plaintext fallback."
                .to_string()
        })
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct VaultData {
    profiles: BTreeMap<String, BTreeMap<String, String>>,
}

impl Drop for VaultData {
    fn drop(&mut self) {
        for entries in self.profiles.values_mut() {
            for val in entries.values_mut() {
                val.zeroize();
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultProfileSummary {
    pub name: String,
    pub keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnvParseReport {
    pub entries: Vec<(String, String)>,
    pub skipped_non_utf8_lines: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnvDiffReport {
    pub profile: String,
    pub missing_in_profile: Vec<String>,
    pub extra_in_profile: Vec<String>,
    pub present_in_both: Vec<String>,
}

pub struct EnvVault<K: KeyStore> {
    vault_path: PathBuf,
    keystore: K,
}

impl<K: KeyStore> EnvVault<K> {
    pub fn new(vault_path: PathBuf, keystore: K) -> Self {
        Self {
            vault_path,
            keystore,
        }
    }

    fn get_or_create_key(&self, allow_create: bool) -> Result<Zeroizing<[u8; 32]>, String> {
        if let Some(existing) = self.keystore.get_master_key()? {
            return Ok(existing);
        }
        if !allow_create {
            return Err("Vault master key is missing from OS keychain.".to_string());
        }
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(key.as_mut())
            .map_err(|_| "OS CSPRNG failed while creating vault master key.".to_string())?;
        self.keystore.set_master_key(&key)?;
        Ok(key)
    }

    fn load_data(&self) -> Result<VaultData, String> {
        match std::fs::symlink_metadata(&self.vault_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Confirm keychain is usable up front so users get immediate fail-closed feedback.
                let _ = self.keystore.get_master_key()?;
                return Ok(VaultData::default());
            }
            Err(e) => return Err(format!("Could not inspect encrypted vault file: {e}")),
            Ok(meta) => {
                if cael_core::util::is_symlink_or_reparse_path(&self.vault_path, &meta) {
                    return Err("Refusing to open symlinked vault file.".to_string());
                }
            }
        }
        let key = self.get_or_create_key(false)?;
        let (raw, _fp) = read_bytes_capped(&self.vault_path, MAX_VAULT_BYTES)
            .map_err(|e| format!("Could not read encrypted vault file: {e}"))?;
        if raw.len() < VAULT_MAGIC.len() + 24 + 16 {
            return Err("Encrypted vault file is truncated or corrupted.".to_string());
        }
        if &raw[..VAULT_MAGIC.len()] != VAULT_MAGIC {
            return Err("Encrypted vault file has invalid header magic.".to_string());
        }
        let nonce_start = VAULT_MAGIC.len();
        let nonce_end = nonce_start + 24;
        let aad = &raw[..nonce_end];
        let nonce = XNonce::try_from(&raw[nonce_start..nonce_end])
            .map_err(|_| "Invalid vault nonce.".to_string())?;
        let ct_and_tag = &raw[nonce_end..];
        let split = ct_and_tag.len() - 16;
        let mut buf = Zeroizing::new(ct_and_tag[..split].to_vec());
        let tag = chacha20poly1305::Tag::try_from(&ct_and_tag[split..])
            .map_err(|_| "Invalid vault auth tag.".to_string())?;
        let cipher = XChaCha20Poly1305::new(&Key::from(*key));
        cipher
            .decrypt_inout_detached(&nonce, aad, buf.as_mut_slice().into(), &tag)
            .map_err(|_| {
                "Vault decryption failed (wrong keychain key or tampered file).".to_string()
            })?;
        let data: VaultData = serde_json::from_slice(&buf)
            .map_err(|_| "Decrypted vault payload is malformed.".to_string())?;
        Ok(data)
    }

    fn save_data(&self, data: &VaultData) -> Result<(), String> {
        if data.profiles.len() > MAX_PROFILES {
            return Err(format!("Vault supports at most {MAX_PROFILES} profiles."));
        }
        for (name, entries) in &data.profiles {
            validate_profile_name(name)?;
            if entries.len() > MAX_KEYS_PER_PROFILE {
                return Err(format!(
                    "Profile '{name}' exceeds {MAX_KEYS_PER_PROFILE} keys."
                ));
            }
        }
        let key = self.get_or_create_key(true)?;
        let parent = self.vault_path.parent();
        let canonical_parent = match parent {
            Some(p) => {
                ensure_safe_dir(p)?;
                Some(
                    cael_core::util::canonical_local_path(p)
                        .map_err(|_| "Invalid vault parent directory.".to_string())?,
                )
            }
            None => None,
        };
        let plaintext = Zeroizing::new(
            serde_json::to_vec(data).map_err(|_| "Failed to serialize vault data.".to_string())?,
        );
        let mut nonce_bytes = [0u8; 24];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|_| "OS CSPRNG failed while generating vault nonce.".to_string())?;
        let nonce = XNonce::from(nonce_bytes);
        let mut aad = Vec::with_capacity(VAULT_MAGIC.len() + 24);
        aad.extend_from_slice(VAULT_MAGIC);
        aad.extend_from_slice(&nonce_bytes);

        let mut ct = Zeroizing::new(plaintext.to_vec());
        let cipher = XChaCha20Poly1305::new(&Key::from(*key));
        let tag = cipher
            .encrypt_inout_detached(&nonce, &aad, ct.as_mut_slice().into())
            .map_err(|_| "Vault encryption failed.".to_string())?;

        let mut out = Vec::with_capacity(aad.len() + ct.len() + tag.len());
        out.extend_from_slice(&aad);
        out.extend_from_slice(&ct);
        out.extend_from_slice(tag.as_slice());

        let written = atomic_write_file(
            &self.vault_path,
            canonical_parent.as_deref(),
            &out,
            MAX_VAULT_BYTES,
        )
        .map_err(|e| format!("Failed to write encrypted vault atomically: {e}"))?;
        restrict_file_owner_only(&written);
        Ok(())
    }

    pub fn list_profiles_redacted(&self) -> Result<Vec<VaultProfileSummary>, String> {
        let data = self.load_data()?;
        Ok(data
            .profiles
            .iter()
            .map(|(name, map)| VaultProfileSummary {
                name: name.clone(),
                keys: map.keys().cloned().collect(),
            })
            .collect())
    }

    pub fn set_entry(&self, profile: &str, key: &str, value: &str) -> Result<(), String> {
        validate_profile_name(profile)?;
        validate_env_key(key)?;
        let mut data = self.load_data()?;
        let map = data.profiles.entry(profile.to_string()).or_default();
        if !map.contains_key(key) && map.len() >= MAX_KEYS_PER_PROFILE {
            return Err(format!(
                "Profile '{profile}' exceeds {MAX_KEYS_PER_PROFILE} keys."
            ));
        }
        map.insert(key.to_string(), value.to_string());
        self.save_data(&data)
    }

    pub fn delete_entry(&self, profile: &str, key: &str) -> Result<(), String> {
        validate_profile_name(profile)?;
        let mut data = self.load_data()?;
        if let Some(map) = data.profiles.get_mut(profile) {
            if let Some(mut old) = map.remove(key) {
                old.zeroize();
            }
            if map.is_empty() {
                data.profiles.remove(profile);
            }
        }
        self.save_data(&data)
    }

    pub fn delete_profile(&self, profile: &str) -> Result<(), String> {
        validate_profile_name(profile)?;
        let mut data = self.load_data()?;
        if let Some(mut map) = data.profiles.remove(profile) {
            for val in map.values_mut() {
                val.zeroize();
            }
        }
        self.save_data(&data)
    }

    pub fn reveal_entry(&self, profile: &str, key: &str) -> Result<Zeroizing<String>, String> {
        validate_profile_name(profile)?;
        let data = self.load_data()?;
        let val = data
            .profiles
            .get(profile)
            .and_then(|m| m.get(key))
            .ok_or_else(|| "Vault entry not found.".to_string())?;
        Ok(Zeroizing::new(val.clone()))
    }

    pub fn load_profile_entries(&self, profile: &str) -> Result<Option<VaultEntryList>, String> {
        validate_profile_name(profile)?;
        let data = self.load_data()?;
        let Some(map) = data.profiles.get(profile) else {
            return Ok(None);
        };
        let entries = map
            .iter()
            .map(|(k, v)| (k.clone(), Zeroizing::new(v.clone())))
            .collect();
        Ok(Some(entries))
    }

    pub fn export_encrypted_backup(
        &self,
        profile_filter: Option<&str>,
        passphrase: &Zeroizing<String>,
    ) -> Result<(Vec<u8>, VaultBackupExportStats), String> {
        self.export_encrypted_backup_with_params(
            profile_filter,
            passphrase,
            DEFAULT_ARGON2_M_KIB,
            DEFAULT_ARGON2_T_COST,
            DEFAULT_ARGON2_P_COST,
        )
    }

    pub fn export_encrypted_backup_with_params(
        &self,
        profile_filter: Option<&str>,
        passphrase: &Zeroizing<String>,
        m_kib: u32,
        t_cost: u32,
        p_cost: u32,
    ) -> Result<(Vec<u8>, VaultBackupExportStats), String> {
        if passphrase.chars().count() < MIN_BACKUP_PASSPHRASE_CHARS {
            return Err(format!(
                "Backup passphrase must be at least {MIN_BACKUP_PASSPHRASE_CHARS} characters."
            ));
        }
        validate_argon2_params(m_kib, t_cost, p_cost)?;

        let data = self.load_data()?;
        let mut export = VaultData::default();
        if let Some(filter) = profile_filter.map(str::trim).filter(|s| !s.is_empty()) {
            validate_profile_name(filter)?;
            let Some(map) = data.profiles.get(filter) else {
                return Err(format!("Vault profile '{filter}' not found."));
            };
            export.profiles.insert(filter.to_string(), map.clone());
        } else {
            export.profiles = data.profiles.clone();
        }
        let profile_count = export.profiles.len();
        let key_count: usize = export.profiles.values().map(BTreeMap::len).sum();
        if profile_count == 0 || key_count == 0 {
            return Err("Nothing to export (vault selection is empty).".to_string());
        }

        let plaintext = Zeroizing::new(
            serde_json::to_vec(&export)
                .map_err(|_| "Failed to serialize vault backup.".to_string())?,
        );
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt)
            .map_err(|_| "OS CSPRNG failed while generating backup salt.".to_string())?;
        let mut nonce_bytes = [0u8; 24];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|_| "OS CSPRNG failed while generating backup nonce.".to_string())?;

        let salt_b64 = STANDARD.encode(salt);
        let nonce_b64 = STANDARD.encode(nonce_bytes);
        let aad = backup_aad(m_kib, t_cost, p_cost, &salt_b64, &nonce_b64);
        let key = derive_argon2id_key(passphrase, &salt, m_kib, t_cost, p_cost)?;
        let cipher = XChaCha20Poly1305::new(&Key::from(*key));
        let nonce = XNonce::from(nonce_bytes);

        let mut ct = Zeroizing::new(plaintext.to_vec());
        let tag = cipher
            .encrypt_inout_detached(&nonce, &aad, ct.as_mut_slice().into())
            .map_err(|_| "Vault backup encryption failed.".to_string())?;
        let mut combined = Vec::with_capacity(ct.len() + tag.len());
        combined.extend_from_slice(&ct);
        combined.extend_from_slice(tag.as_slice());

        let env = VaultBackupEnvelope {
            format: BACKUP_FORMAT_V1.to_string(),
            kdf: VaultBackupKdf {
                algorithm: "argon2id".to_string(),
                version: 19,
                m_cost_kib: m_kib,
                t_cost,
                p_cost,
                salt_b64,
            },
            cipher: "xchacha20poly1305".to_string(),
            nonce_b64,
            ciphertext_b64: STANDARD.encode(&combined),
        };
        let bytes = serde_json::to_vec_pretty(&env)
            .map_err(|_| "Failed to encode vault backup envelope.".to_string())?;
        Ok((
            bytes,
            VaultBackupExportStats {
                profile_count,
                key_count,
            },
        ))
    }

    pub fn import_encrypted_backup(
        &self,
        raw: &[u8],
        passphrase: &Zeroizing<String>,
        overwrite_existing: bool,
    ) -> Result<VaultBackupImportReport, String> {
        if raw.is_empty() {
            return Err("Vault backup file is empty.".to_string());
        }
        if raw.len() as u64 > MAX_VAULT_BYTES {
            return Err("Vault backup file exceeds maximum allowed size.".to_string());
        }
        if passphrase.is_empty() {
            return Err("Backup passphrase is required.".to_string());
        }

        let env: VaultBackupEnvelope = serde_json::from_slice(raw)
            .map_err(|_| "Invalid vault backup envelope JSON.".to_string())?;
        if env.format != BACKUP_FORMAT_V1 {
            return Err("Unsupported vault backup format.".to_string());
        }
        if env.cipher != "xchacha20poly1305" {
            return Err("Unsupported vault backup cipher.".to_string());
        }
        if env.kdf.algorithm != "argon2id" || env.kdf.version != 19 {
            return Err("Unsupported vault backup KDF.".to_string());
        }
        validate_argon2_params(env.kdf.m_cost_kib, env.kdf.t_cost, env.kdf.p_cost)?;

        let salt_vec = STANDARD
            .decode(env.kdf.salt_b64.trim())
            .map_err(|_| "Invalid backup salt encoding.".to_string())?;
        if salt_vec.len() != 16 {
            return Err("Invalid backup salt length.".to_string());
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&salt_vec);

        let nonce_vec = STANDARD
            .decode(env.nonce_b64.trim())
            .map_err(|_| "Invalid backup nonce encoding.".to_string())?;
        if nonce_vec.len() != 24 {
            return Err("Invalid backup nonce length.".to_string());
        }
        let nonce = XNonce::try_from(nonce_vec.as_slice())
            .map_err(|_| "Invalid backup nonce.".to_string())?;

        let ct_and_tag = STANDARD
            .decode(env.ciphertext_b64.trim())
            .map_err(|_| "Invalid backup ciphertext encoding.".to_string())?;
        if ct_and_tag.len() < 16 {
            return Err("Backup ciphertext is truncated.".to_string());
        }

        let aad = backup_aad(
            env.kdf.m_cost_kib,
            env.kdf.t_cost,
            env.kdf.p_cost,
            &env.kdf.salt_b64,
            &env.nonce_b64,
        );
        let key = derive_argon2id_key(
            passphrase,
            &salt,
            env.kdf.m_cost_kib,
            env.kdf.t_cost,
            env.kdf.p_cost,
        )?;
        let cipher = XChaCha20Poly1305::new(&Key::from(*key));
        let split = ct_and_tag.len() - 16;
        let mut buf = Zeroizing::new(ct_and_tag[..split].to_vec());
        let tag = chacha20poly1305::Tag::try_from(&ct_and_tag[split..])
            .map_err(|_| "Invalid backup auth tag.".to_string())?;
        cipher
            .decrypt_inout_detached(&nonce, &aad, buf.as_mut_slice().into(), &tag)
            .map_err(|_| {
                "Vault backup decryption failed (wrong passphrase or tampered backup).".to_string()
            })?;

        let imported: VaultData = serde_json::from_slice(&buf)
            .map_err(|_| "Decrypted vault backup payload is malformed.".to_string())?;
        if imported.profiles.len() > MAX_PROFILES {
            return Err(format!(
                "Vault backup exceeds maximum profile count ({MAX_PROFILES})."
            ));
        }
        for (pname, entries) in &imported.profiles {
            validate_profile_name(pname)?;
            if entries.len() > MAX_KEYS_PER_PROFILE {
                return Err(format!(
                    "Profile '{pname}' in backup exceeds {MAX_KEYS_PER_PROFILE} keys."
                ));
            }
            for k in entries.keys() {
                validate_env_key(k)?;
            }
        }

        let mut current = self.load_data()?;
        let mut keys_added = 0usize;
        let mut keys_updated = 0usize;
        let mut keys_skipped = 0usize;
        let profiles_imported = imported.profiles.len();

        for (pname, entries) in &imported.profiles {
            if !current.profiles.contains_key(pname) && current.profiles.len() >= MAX_PROFILES {
                return Err(format!("Vault supports at most {MAX_PROFILES} profiles."));
            }
            let target = current.profiles.entry(pname.clone()).or_default();
            for (k, v) in entries {
                if target.contains_key(k) {
                    if overwrite_existing {
                        target.insert(k.clone(), v.clone());
                        keys_updated += 1;
                    } else {
                        keys_skipped += 1;
                    }
                } else {
                    if target.len() >= MAX_KEYS_PER_PROFILE {
                        return Err(format!(
                            "Profile '{pname}' exceeds {MAX_KEYS_PER_PROFILE} keys."
                        ));
                    }
                    target.insert(k.clone(), v.clone());
                    keys_added += 1;
                }
            }
        }
        self.save_data(&current)?;
        Ok(VaultBackupImportReport {
            profiles_imported,
            keys_added,
            keys_updated,
            keys_skipped,
        })
    }

    pub fn import_env_bytes(&self, profile: &str, raw: &[u8]) -> Result<EnvParseReport, String> {
        validate_profile_name(profile)?;
        let parsed = parse_env_bytes(raw)?;
        let mut data = self.load_data()?;
        let map = data.profiles.entry(profile.to_string()).or_default();
        for (k, v) in &parsed.entries {
            if !map.contains_key(k) && map.len() >= MAX_KEYS_PER_PROFILE {
                return Err(format!(
                    "Profile '{profile}' exceeds {MAX_KEYS_PER_PROFILE} keys."
                ));
            }
            map.insert(k.clone(), v.clone());
        }
        self.save_data(&data)?;
        // Return report with redacted empty values to caller; callers must not echo values.
        Ok(EnvParseReport {
            entries: parsed
                .entries
                .into_iter()
                .map(|(k, _)| (k, String::new()))
                .collect(),
            skipped_non_utf8_lines: parsed.skipped_non_utf8_lines,
            warnings: parsed.warnings,
        })
    }

    pub fn diff_against_example(
        &self,
        profile: &str,
        example_bytes: &[u8],
    ) -> Result<EnvDiffReport, String> {
        validate_profile_name(profile)?;
        let example = parse_env_bytes(example_bytes)?;
        let data = self.load_data()?;
        let profile_keys: BTreeSet<String> = data
            .profiles
            .get(profile)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        let example_keys: BTreeSet<String> = example.entries.into_iter().map(|(k, _)| k).collect();

        Ok(EnvDiffReport {
            profile: profile.to_string(),
            missing_in_profile: example_keys.difference(&profile_keys).cloned().collect(),
            extra_in_profile: profile_keys.difference(&example_keys).cloned().collect(),
            present_in_both: example_keys.intersection(&profile_keys).cloned().collect(),
        })
    }
}

pub fn validate_profile_name(name: &str) -> Result<(), String> {
    let t = name.trim();
    if t.is_empty() || t.len() > 64 {
        return Err("Profile name must be 1–64 characters.".to_string());
    }
    if !t
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(
            "Profile name may only contain letters, digits, '-', '_', and '.'.".to_string(),
        );
    }
    Ok(())
}

pub fn validate_env_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key.len() > 128 {
        return Err("Environment key must be 1–128 characters.".to_string());
    }
    let bytes = key.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return Err("Environment key must start with an ASCII letter or '_'.".to_string());
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err("Environment key may only contain ASCII letters, digits, and '_'.".to_string());
    }
    Ok(())
}

pub fn parse_env_bytes(raw: &[u8]) -> Result<EnvParseReport, String> {
    if raw.len() > MAX_ENV_IMPORT_BYTES {
        return Err(format!(
            ".env input exceeds maximum size ({MAX_ENV_IMPORT_BYTES} bytes)."
        ));
    }
    let mut entries = Vec::new();
    let mut skipped_non_utf8_lines = 0usize;
    let mut warnings = Vec::new();
    let mut line_no = 0usize;
    for chunk in raw.split(|&b| b == b'\n') {
        line_no += 1;
        let line_bytes = chunk.strip_suffix(b"\r").unwrap_or(chunk);
        if line_bytes.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let Ok(line) = std::str::from_utf8(line_bytes) else {
            skipped_non_utf8_lines += 1;
            warnings.push(format!("Skipped non-UTF-8 line {line_no}."));
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .unwrap_or(trimmed)
            .trim_start();
        let Some((k_raw, v_raw)) = body.split_once('=') else {
            warnings.push(format!("Skipped malformed line {line_no} (missing '=')."));
            continue;
        };
        let key = k_raw.trim();
        if validate_env_key(key).is_err() {
            warnings.push(format!("Skipped line {line_no} (invalid key name)."));
            continue;
        }
        let val = unquote_env_value(v_raw.trim());
        entries.push((key.to_string(), val));
        if entries.len() > MAX_KEYS_PER_PROFILE {
            return Err(format!(".env file exceeds {MAX_KEYS_PER_PROFILE} entries."));
        }
    }
    Ok(EnvParseReport {
        entries,
        skipped_non_utf8_lines,
        warnings,
    })
}

fn unquote_env_value(raw: &str) -> String {
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        let inner = &raw[1..raw.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        return raw[1..raw.len() - 1].to_string();
    }
    // Strip unquoted inline comment preceded by whitespace.
    if let Some(pos) = raw.find(" #") {
        return raw[..pos].trim_end().to_string();
    }
    raw.to_string()
}

pub fn restrict_file_owner_only(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

pub fn default_vault_path(data_dir: &Path) -> PathBuf {
    data_dir.join("env-vault.cael")
}
