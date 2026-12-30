use crate::age_wb::{decrypt_bytes, encrypt_bytes};
use aes_gcm::aead::consts::U32;
use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{AesGcm, Key, Nonce, Tag};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use cael_core::storage::{atomic_write_file, read_bytes_capped};
use cael_core::util::canonical_local_regular_file;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha512};
use std::path::Path;
use subtle::ConstantTimeEq;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use zeroize::{Zeroize, Zeroizing};

type Aes256Gcm32 = AesGcm<aes_gcm::aes::Aes256, U32>;

pub const MAX_SOPS_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SOPS_DEPTH: usize = 32;
pub const MAX_SOPS_KEYS: usize = 2000;
pub const DEFAULT_UNENCRYPTED_SUFFIX: &str = "_unencrypted";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SopsFormat {
    Yaml,
    Json,
    Env,
    Ini,
}

#[derive(Debug, Clone, Serialize)]
pub struct SopsEntryMeta {
    pub path: String,
    pub encrypted: bool,
    pub value_type: String,
    pub preview: String,
}

pub struct SopsSession {
    pub format: SopsFormat,
    pub recipients: Vec<String>,
    pub unencrypted_suffix: String,
    pub mac_only_encrypted: bool,
    pub encrypted_regex: Option<String>,
    pub last_modified: String,
    pub mac_valid: bool,
    pub data_key: Zeroizing<[u8; 32]>,
    pub entries: Vec<(String, String, Zeroizing<String>, bool)>, // (path, type, plaintext, was_encrypted)
    pub source_path: Option<std::path::PathBuf>,
    pub expected_parent: Option<std::path::PathBuf>,
}

impl Drop for SopsSession {
    fn drop(&mut self) {
        self.data_key.zeroize();
        for (_, _, val, _) in &mut self.entries {
            val.zeroize();
        }
    }
}

impl SopsSession {
    pub fn redacted_metadata(&self) -> Vec<SopsEntryMeta> {
        self.entries
            .iter()
            .map(|(path, ty, val, encrypted)| SopsEntryMeta {
                path: path.clone(),
                encrypted: *encrypted,
                value_type: ty.clone(),
                preview: if *encrypted {
                    "••••••••".to_string()
                } else {
                    val.as_str().to_string()
                },
            })
            .collect()
    }
}

fn sops_encrypt_value(
    key: &[u8; 32],
    plaintext: &str,
    aad: &[u8],
    value_type: &str,
) -> Result<String, String> {
    let mut iv_bytes = [0u8; 32];
    getrandom::fill(&mut iv_bytes)
        .map_err(|_| "OS CSPRNG failed while generating SOPS IV.".to_string())?;
    let nonce = Nonce::<U32>::from(iv_bytes);
    let cipher = Aes256Gcm32::new(&Key::<Aes256Gcm32>::from(*key));
    let mut buf = Zeroizing::new(plaintext.as_bytes().to_vec());
    let tag = cipher
        .encrypt_inout_detached(&nonce, aad, buf.as_mut_slice().into())
        .map_err(|_| "SOPS AES-256-GCM encryption failed.".to_string())?;
    Ok(format!(
        "ENC[AES256_GCM,data:{},iv:{},tag:{},type:{}]",
        STANDARD.encode(buf.as_slice()),
        STANDARD.encode(iv_bytes),
        STANDARD.encode(tag.as_slice()),
        value_type
    ))
}

fn sops_decrypt_value(
    key: &[u8; 32],
    enc_str: &str,
    aad: &[u8],
) -> Result<(Zeroizing<String>, String), String> {
    let inner = enc_str
        .strip_prefix("ENC[")
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| "Malformed SOPS ENC[...] wrapper.".to_string())?;
    let mut parts = inner.split(',');
    let algo = parts.next().unwrap_or("");
    if algo != "AES256_GCM" {
        return Err(format!(
            "Unsupported SOPS cipher '{algo}' (only AES256_GCM)."
        ));
    }
    let mut data_b64 = None;
    let mut iv_b64 = None;
    let mut tag_b64 = None;
    let mut value_type = "str".to_string();
    for part in parts {
        if let Some(v) = part.strip_prefix("data:") {
            data_b64 = Some(v);
        } else if let Some(v) = part.strip_prefix("iv:") {
            iv_b64 = Some(v);
        } else if let Some(v) = part.strip_prefix("tag:") {
            tag_b64 = Some(v);
        } else if let Some(v) = part.strip_prefix("type:") {
            value_type = v.to_string();
        }
    }
    let mut data = Zeroizing::new(
        STANDARD
            .decode(data_b64.ok_or_else(|| "Missing SOPS 'data' field.".to_string())?)
            .map_err(|_| "Invalid Base64 in SOPS 'data'.".to_string())?,
    );
    let iv = STANDARD
        .decode(iv_b64.ok_or_else(|| "Missing SOPS 'iv' field.".to_string())?)
        .map_err(|_| "Invalid Base64 in SOPS 'iv'.".to_string())?;
    let tag_bytes = STANDARD
        .decode(tag_b64.ok_or_else(|| "Missing SOPS 'tag' field.".to_string())?)
        .map_err(|_| "Invalid Base64 in SOPS 'tag'.".to_string())?;
    if iv.len() != 32 {
        return Err(format!(
            "Unsupported SOPS IV length ({} bytes; expected 32 bytes for SOPS v3).",
            iv.len()
        ));
    }
    if tag_bytes.len() != 16 {
        return Err("Invalid SOPS authentication tag length.".to_string());
    }
    let nonce =
        Nonce::<U32>::try_from(iv.as_slice()).map_err(|_| "Invalid SOPS IV.".to_string())?;
    let tag = Tag::try_from(tag_bytes.as_slice()).map_err(|_| "Invalid SOPS tag.".to_string())?;
    let cipher = Aes256Gcm32::new(&Key::<Aes256Gcm32>::from(*key));
    cipher
        .decrypt_inout_detached(&nonce, aad, data.as_mut_slice().into(), &tag)
        .map_err(|_| "SOPS value decryption failed (MAC/tag mismatch or moved key).".to_string())?;
    let plain = Zeroizing::new(
        String::from_utf8(data.to_vec())
            .map_err(|_| "Decrypted SOPS value was not valid UTF-8.".to_string())?,
    );
    Ok((plain, value_type))
}

fn value_aad(path: &str) -> String {
    // In getsops/sops v3, list elements inherit their parent key's AAD (no numeric index suffix).
    let mut parts = Vec::new();
    for seg in path.split('.') {
        let base = seg.split('[').next().unwrap_or(seg);
        if !base.is_empty() {
            parts.push(base);
        }
    }
    format!("{}:", parts.join(":"))
}

fn sops_leaf_to_bytes<'a>(val: &'a str, value_type: &str) -> &'a [u8] {
    if value_type == "bool" {
        if val.eq_ignore_ascii_case("true") {
            return b"True";
        }
        if val.eq_ignore_ascii_case("false") {
            return b"False";
        }
    }
    val.as_bytes()
}

/// Computes the getsops/sops v3 SHA-512 MAC over leaf values in exact document traversal order.
fn compute_mac_hex(
    entries: &[(String, String, Zeroizing<String>, bool)],
    mac_only_encrypted: bool,
) -> Zeroizing<String> {
    let mut hasher = Sha512::new();
    for (_, ty, val, is_enc) in entries {
        if mac_only_encrypted && !*is_enc {
            continue;
        }
        hasher.update(sops_leaf_to_bytes(val.as_str(), ty));
    }
    Zeroizing::new(hex::encode_upper(hasher.finalize()))
}

fn matches_simple_pattern(leaf: &str, pattern: &str) -> bool {
    // Safe O(N) pattern subset supporting `|` alternation, `^`/`$` anchors, and `.*` wildcard.
    for raw_alt in pattern.split('|') {
        let alt = raw_alt.trim();
        if alt.is_empty() {
            continue;
        }
        let anchored_start = alt.starts_with('^');
        let anchored_end = alt.ends_with('$');
        let without_start = alt.strip_prefix('^').unwrap_or(alt);
        let body = without_start.strip_suffix('$').unwrap_or(without_start);
        if let Some((pre, post)) = body.split_once(".*") {
            let matched = if anchored_start && anchored_end {
                leaf.len() >= pre.len() + post.len()
                    && leaf.starts_with(pre)
                    && leaf.ends_with(post)
            } else if anchored_start {
                leaf.starts_with(pre) && leaf[pre.len()..].contains(post)
            } else if anchored_end {
                leaf.len() >= post.len()
                    && leaf.ends_with(post)
                    && leaf[..leaf.len() - post.len()].contains(pre)
            } else {
                leaf.find(pre)
                    .is_some_and(|i| leaf[i + pre.len()..].contains(post))
            };
            if matched {
                return true;
            }
        } else if anchored_start && anchored_end {
            if leaf == body {
                return true;
            }
        } else if anchored_start {
            if leaf.starts_with(body) {
                return true;
            }
        } else if anchored_end {
            if leaf.ends_with(body) {
                return true;
            }
        } else if leaf.contains(body) {
            return true;
        }
    }
    false
}

fn should_encrypt_key(path: &str, suffix: &str, encrypted_regex: Option<&str>) -> bool {
    let raw_leaf = path.rsplit('.').next().unwrap_or(path);
    let leaf = raw_leaf.split('[').next().unwrap_or(raw_leaf);
    if !suffix.is_empty() && leaf.ends_with(suffix) {
        return false;
    }
    if let Some(pat) = encrypted_regex.filter(|p| !p.trim().is_empty()) {
        return matches_simple_pattern(leaf, pat);
    }
    true
}

fn detect_scalar_type(raw: &str) -> (&'static str, String) {
    let t = raw.trim();
    if t.eq_ignore_ascii_case("true") {
        return ("bool", "true".to_string());
    }
    if t.eq_ignore_ascii_case("false") {
        return ("bool", "false".to_string());
    }
    if t.parse::<i64>().is_ok() {
        return ("int", t.to_string());
    }
    if t.parse::<f64>().is_ok() && t.contains('.') {
        return ("float", t.to_string());
    }
    ("str", t.to_string())
}

fn parse_yaml_scalar_with_type(raw: &str) -> (String, String) {
    let t = raw.trim();
    if (t.len() >= 2 && t.starts_with('"') && t.ends_with('"'))
        || (t.len() >= 2 && t.starts_with('\'') && t.ends_with('\''))
    {
        return (unquote_scalar(t), "str".to_string());
    }
    if t.starts_with("ENC[") {
        return (t.to_string(), "str".to_string());
    }
    let (ty, val) = detect_scalar_type(t);
    (val, ty.to_string())
}

fn detect_format(text: &str, hint: Option<SopsFormat>) -> SopsFormat {
    if let Some(h) = hint {
        return h;
    }
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') {
        return SopsFormat::Json;
    }
    if text.lines().any(|l| l.starts_with("sops_mac=")) {
        return SopsFormat::Env;
    }
    if text.lines().any(|l| l.trim() == "[sops]") {
        return SopsFormat::Ini;
    }
    SopsFormat::Yaml
}

struct ParsedSopsRaw {
    entries: Vec<(String, String, String)>, // (path, raw_val, value_type)
    age_stanzas: Vec<(String, String)>,     // (recipient, armored_enc)
    mac: String,
    last_modified: String,
    unencrypted_suffix: String,
    mac_only_encrypted: bool,
    encrypted_regex: Option<String>,
}

/// Strictly bounded YAML-subset parser: rejects anchors (`&`), aliases (`*`), merge keys (`<<`),
/// custom tags (`!`), excessive depth, and excessive key counts.
fn parse_safe_yaml_flat(text: &str) -> Result<ParsedSopsRaw, String> {
    if text.len() > MAX_SOPS_BYTES {
        return Err("YAML input exceeds maximum size.".to_string());
    }
    let mut entries = Vec::new();
    let mut age_stanzas: Vec<(String, String)> = Vec::new();
    let mut mac = String::new();
    let mut last_modified = String::new();
    let mut unencrypted_suffix = DEFAULT_UNENCRYPTED_SUFFIX.to_string();
    let mut mac_only_encrypted = false;
    let mut encrypted_regex: Option<String> = None;

    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut list_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let mut in_sops = false;
    let mut in_age_list = false;
    let mut in_age_enc_block = false;
    let mut age_enc_indent = 0usize;
    let mut cur_age_recipient = String::new();
    let mut cur_age_enc = String::new();

    for (line_idx, raw_line) in text.lines().enumerate() {
        let line_no = line_idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "---" {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start_matches(' ').len();

        if in_age_enc_block {
            if indent > age_enc_indent || trimmed.starts_with("-----") {
                cur_age_enc.push_str(trimmed);
                cur_age_enc.push('\n');
                continue;
            } else {
                age_stanzas.push((
                    std::mem::take(&mut cur_age_recipient),
                    std::mem::take(&mut cur_age_enc),
                ));
                in_age_enc_block = false;
            }
        }

        // Defend against YAML alias bombs, anchors, merge keys, and arbitrary tags.
        if !trimmed.starts_with("ENC[") && !trimmed.contains(": ENC[") {
            let unquoted = strip_quotes_for_scan(trimmed);
            if unquoted.contains("<<:") || unquoted.contains("<< :") {
                return Err(format!(
                    "YAML merge keys ('<<') are rejected (line {line_no})."
                ));
            }
            for tok in unquoted.split_whitespace() {
                if (tok.starts_with('&') || tok.starts_with('*')) && tok.len() > 1 {
                    return Err(format!(
                        "YAML anchors/aliases are rejected to prevent alias-bomb DoS (line {line_no})."
                    ));
                }
                if tok.starts_with('!') && tok.len() > 1 && !tok.starts_with("!=") {
                    return Err(format!("YAML custom tags are rejected (line {line_no})."));
                }
            }
        }

        if indent == 0 && trimmed == "sops:" {
            in_sops = true;
            in_age_list = false;
            stack.clear();
            continue;
        }
        if in_sops {
            if indent == 0 && !trimmed.starts_with('-') {
                in_sops = false;
            } else {
                if trimmed == "age:" {
                    in_age_list = true;
                    continue;
                }
                if in_age_list {
                    if let Some(rest) = trimmed.strip_prefix("- ") {
                        let kv = rest.trim();
                        if let Some(r) = kv.strip_prefix("recipient:") {
                            if !cur_age_recipient.is_empty() && !cur_age_enc.is_empty() {
                                age_stanzas.push((
                                    std::mem::take(&mut cur_age_recipient),
                                    std::mem::take(&mut cur_age_enc),
                                ));
                            }
                            cur_age_recipient = unquote_scalar(r.trim());
                        } else if let Some(e) = kv.strip_prefix("enc:") {
                            let val = e.trim();
                            if val == "|" || val == "|-" {
                                in_age_enc_block = true;
                                age_enc_indent = indent;
                                cur_age_enc.clear();
                            } else {
                                age_stanzas.push((
                                    std::mem::take(&mut cur_age_recipient),
                                    unquote_scalar(val),
                                ));
                            }
                        }
                        continue;
                    }
                    if let Some(r) = trimmed.strip_prefix("recipient:") {
                        cur_age_recipient = unquote_scalar(r.trim());
                        continue;
                    }
                    if let Some(e) = trimmed.strip_prefix("enc:") {
                        let val = e.trim();
                        if val == "|" || val == "|-" {
                            in_age_enc_block = true;
                            age_enc_indent = indent;
                            cur_age_enc.clear();
                        } else {
                            age_stanzas.push((
                                std::mem::take(&mut cur_age_recipient),
                                unquote_scalar(val),
                            ));
                        }
                        continue;
                    }
                    if indent <= 2 && trimmed.contains(':') {
                        if !cur_age_recipient.is_empty() && !cur_age_enc.is_empty() {
                            age_stanzas.push((
                                std::mem::take(&mut cur_age_recipient),
                                std::mem::take(&mut cur_age_enc),
                            ));
                        }
                        in_age_list = false;
                    }
                }
                if let Some(m) = trimmed.strip_prefix("mac:") {
                    mac = unquote_scalar(m.trim());
                } else if let Some(lm) = trimmed.strip_prefix("lastmodified:") {
                    last_modified = unquote_scalar(lm.trim());
                } else if let Some(us) = trimmed.strip_prefix("unencrypted_suffix:") {
                    unencrypted_suffix = unquote_scalar(us.trim());
                } else if let Some(moe) = trimmed.strip_prefix("mac_only_encrypted:") {
                    mac_only_encrypted = unquote_scalar(moe.trim()).eq_ignore_ascii_case("true");
                } else if let Some(er) = trimmed.strip_prefix("encrypted_regex:") {
                    let s = unquote_scalar(er.trim());
                    if !s.is_empty() {
                        encrypted_regex = Some(s);
                    }
                }
                continue;
            }
        }

        // YAML list item: `- scalar`
        if let Some(item_raw) = trimmed.strip_prefix("- ") {
            while stack.last().is_some_and(|(ind, _)| *ind >= indent) {
                stack.pop();
            }
            if !stack.is_empty() {
                let prefix = stack
                    .iter()
                    .map(|(_, s)| s.as_str())
                    .collect::<Vec<_>>()
                    .join(".");
                let idx = list_counts.entry(prefix.clone()).or_insert(0);
                let path = format!("{prefix}[{idx}]");
                *idx += 1;
                let (val, ty) = parse_yaml_scalar_with_type(item_raw.trim());
                entries.push((path, val, ty));
                if entries.len() > MAX_SOPS_KEYS {
                    return Err(format!("YAML exceeded max key count ({MAX_SOPS_KEYS})."));
                }
                continue;
            }
        }

        if let Some((k_raw, v_raw)) = trimmed.split_once(':') {
            let key = unquote_scalar(k_raw.trim());
            let val = v_raw.trim();
            while stack.last().is_some_and(|(ind, _)| *ind >= indent) {
                stack.pop();
            }
            if stack.len() >= MAX_SOPS_DEPTH {
                return Err(format!(
                    "YAML nesting exceeded max depth ({MAX_SOPS_DEPTH})."
                ));
            }
            if val.is_empty() {
                stack.push((indent, key));
            } else {
                let path = if stack.is_empty() {
                    key
                } else {
                    let prefix = stack
                        .iter()
                        .map(|(_, s)| s.as_str())
                        .collect::<Vec<_>>()
                        .join(".");
                    format!("{prefix}.{key}")
                };
                let (parsed_val, ty) = parse_yaml_scalar_with_type(val);
                entries.push((path, parsed_val, ty));
                if entries.len() > MAX_SOPS_KEYS {
                    return Err(format!("YAML exceeded max key count ({MAX_SOPS_KEYS})."));
                }
            }
        }
    }
    if in_age_enc_block && !cur_age_enc.is_empty() {
        age_stanzas.push((cur_age_recipient, cur_age_enc));
    }

    Ok(ParsedSopsRaw {
        entries,
        age_stanzas,
        mac,
        last_modified,
        unencrypted_suffix,
        mac_only_encrypted,
        encrypted_regex,
    })
}

fn strip_quotes_for_scan(line: &str) -> String {
    if let Some((_, val)) = line.split_once(':') {
        let v = val.trim();
        if (v.starts_with('"') && v.ends_with('"') && v.len() >= 2)
            || (v.starts_with('\'') && v.ends_with('\'') && v.len() >= 2)
        {
            return String::new();
        }
        return v.to_string();
    }
    line.to_string()
}

fn unquote_scalar(s: &str) -> String {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        return inner
            .replace("\\n", "\n")
            .replace("\\\"", "\"")
            .replace("\\\\", "\\");
    }
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return s[1..s.len() - 1].replace("''", "'");
    }
    s.to_string()
}

fn yaml_quote(s: &str) -> String {
    if s.starts_with("ENC[") {
        return s.to_string();
    }
    format!(
        "\"{}\"",
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
    )
}

fn flatten_json_value(
    v: &Value,
    path: &str,
    depth: usize,
    out: &mut Vec<(String, String, String)>,
) -> Result<(), String> {
    if depth > MAX_SOPS_DEPTH {
        return Err(format!(
            "JSON nesting exceeded max depth ({MAX_SOPS_DEPTH})."
        ));
    }
    match v {
        Value::Object(child) => flatten_json_object(child, path, depth + 1, out)?,
        Value::Array(arr) => {
            for (i, elem) in arr.iter().enumerate() {
                let elem_path = format!("{path}[{i}]");
                flatten_json_value(elem, &elem_path, depth + 1, out)?;
            }
        }
        Value::String(s) => out.push((path.to_string(), s.clone(), "str".to_string())),
        Value::Bool(b) => out.push((path.to_string(), b.to_string(), "bool".to_string())),
        Value::Number(n) => {
            let ty = if n.is_i64() || n.is_u64() {
                "int"
            } else {
                "float"
            };
            out.push((path.to_string(), n.to_string(), ty.to_string()));
        }
        Value::Null => out.push((path.to_string(), "null".to_string(), "str".to_string())),
    }
    if out.len() > MAX_SOPS_KEYS {
        return Err(format!("JSON exceeded max key count ({MAX_SOPS_KEYS})."));
    }
    Ok(())
}

fn flatten_json_object(
    obj: &Map<String, Value>,
    prefix: &str,
    depth: usize,
    out: &mut Vec<(String, String, String)>,
) -> Result<(), String> {
    if depth > MAX_SOPS_DEPTH {
        return Err(format!(
            "JSON nesting exceeded max depth ({MAX_SOPS_DEPTH})."
        ));
    }
    for (k, v) in obj {
        if depth == 0 && k == "sops" {
            continue;
        }
        let path = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}.{k}")
        };
        flatten_json_value(v, &path, depth, out)?;
    }
    Ok(())
}

fn parse_env_sops(text: &str) -> ParsedSopsRaw {
    let mut entries = Vec::new();
    let mut age_map: std::collections::BTreeMap<usize, (String, String)> =
        std::collections::BTreeMap::new();
    let mut mac = String::new();
    let mut last_modified = String::new();
    let mut unencrypted_suffix = DEFAULT_UNENCRYPTED_SUFFIX.to_string();
    let mut mac_only_encrypted = false;
    let mut encrypted_regex = None;
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "sops_mac" => mac = val.to_string(),
                "sops_lastmodified" => last_modified = val.to_string(),
                "sops_unencrypted_suffix" => unencrypted_suffix = val.to_string(),
                "sops_mac_only_encrypted" => {
                    mac_only_encrypted = val.eq_ignore_ascii_case("true");
                }
                "sops_encrypted_regex" if !val.is_empty() => {
                    encrypted_regex = Some(val.to_string());
                }
                _ if key.starts_with("sops_age__list_") => {
                    if let Some(rest) = key.strip_prefix("sops_age__list_") {
                        if let Some((idx_s, field)) = rest.split_once("__map_") {
                            if let Ok(idx) = idx_s.parse::<usize>() {
                                let entry = age_map.entry(idx).or_default();
                                if field == "recipient" {
                                    entry.0 = val.to_string();
                                } else if field == "enc" {
                                    entry.1 = val.replace("\\n", "\n");
                                }
                            }
                        }
                    }
                }
                _ if key.starts_with("sops_") => {}
                _ => entries.push((key.to_string(), val.to_string(), "str".to_string())),
            }
        }
    }
    ParsedSopsRaw {
        entries,
        age_stanzas: age_map.into_values().collect(),
        mac,
        last_modified,
        unencrypted_suffix,
        mac_only_encrypted,
        encrypted_regex,
    }
}

fn parse_ini_sops(text: &str) -> ParsedSopsRaw {
    let mut entries = Vec::new();
    let mut age_stanzas: Vec<(String, String)> = Vec::new();
    let mut pending_rec = String::new();
    let mut mac = String::new();
    let mut last_modified = String::new();
    let mut unencrypted_suffix = DEFAULT_UNENCRYPTED_SUFFIX.to_string();
    let mut mac_only_encrypted = false;
    let mut encrypted_regex = None;
    let mut section = String::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with(';') || t.starts_with('#') {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            section = t[1..t.len() - 1].trim().to_string();
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if section == "sops" {
                match key {
                    "mac" => mac = val.to_string(),
                    "lastmodified" => last_modified = val.to_string(),
                    "unencrypted_suffix" => unencrypted_suffix = val.to_string(),
                    "mac_only_encrypted" => {
                        mac_only_encrypted = val.eq_ignore_ascii_case("true");
                    }
                    "encrypted_regex" if !val.is_empty() => {
                        encrypted_regex = Some(val.to_string());
                    }
                    "age_recipient" => pending_rec = val.to_string(),
                    "age_enc" => {
                        age_stanzas
                            .push((std::mem::take(&mut pending_rec), val.replace("\\n", "\n")));
                    }
                    _ => {}
                }
            } else {
                let path = if section.is_empty() {
                    key.to_string()
                } else {
                    format!("{section}.{key}")
                };
                entries.push((path, val.to_string(), "str".to_string()));
            }
        }
    }
    ParsedSopsRaw {
        entries,
        age_stanzas,
        mac,
        last_modified,
        unencrypted_suffix,
        mac_only_encrypted,
        encrypted_regex,
    }
}

fn check_json_depth(text: &str) -> Result<(), String> {
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for b in text.bytes() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_SOPS_DEPTH {
                    return Err(format!(
                        "JSON nesting exceeded max depth ({MAX_SOPS_DEPTH})."
                    ));
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

pub fn validate_sops_key_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.len() > 256 {
        return Err("SOPS key path must be 1–256 characters.".to_string());
    }
    if path.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                ':' | '=' | '&' | '*' | '!' | '#' | '"' | '\'' | '\\' | '`' | '\u{0}'
            )
    }) {
        return Err("SOPS key path contains disallowed characters.".to_string());
    }
    if path.split('.').any(|seg| {
        if seg.trim().is_empty() {
            return true;
        }
        if let Some((base, rest)) = seg.split_once('[') {
            if base.trim().is_empty() || base.contains(']') {
                return true;
            }
            let Some(digits) = rest.strip_suffix(']') else {
                return true;
            };
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return true;
            }
            !matches!(digits.parse::<usize>(), Ok(idx) if idx < MAX_SOPS_KEYS)
        } else {
            seg.contains(']')
        }
    }) {
        return Err(
            "SOPS key path contains empty segments or invalid list index syntax.".to_string(),
        );
    }
    if path.contains("<<") {
        return Err("SOPS key path cannot contain YAML merge syntax.".to_string());
    }
    Ok(())
}

pub fn create_new_session(
    format: SopsFormat,
    recipients: Vec<String>,
    initial_entries: Vec<(String, String)>,
    unencrypted_suffix: Option<String>,
) -> Result<SopsSession, String> {
    if recipients.iter().all(|r| r.trim().is_empty()) {
        return Err("Provide at least one age recipient (age1...).".to_string());
    }
    let mut data_key = Zeroizing::new([0u8; 32]);
    getrandom::fill(data_key.as_mut())
        .map_err(|_| "OS CSPRNG failed while creating SOPS data key.".to_string())?;
    let suffix = unencrypted_suffix.unwrap_or_else(|| DEFAULT_UNENCRYPTED_SUFFIX.to_string());
    let now = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "2026-01-01T00:00:00Z".to_string());
    let mut entries = Vec::with_capacity(initial_entries.len());
    for (p, v) in initial_entries {
        validate_sops_key_path(&p)?;
        let enc = should_encrypt_key(&p, &suffix, None);
        entries.push((p, "str".to_string(), Zeroizing::new(v), enc));
    }
    Ok(SopsSession {
        format,
        recipients: recipients
            .into_iter()
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .collect(),
        unencrypted_suffix: suffix,
        mac_only_encrypted: false,
        encrypted_regex: None,
        last_modified: now,
        mac_valid: true,
        data_key,
        entries,
        source_path: None,
        expected_parent: None,
    })
}

pub fn open_sops_text(
    text: &str,
    format_hint: Option<SopsFormat>,
    age_identity: &Zeroizing<String>,
) -> Result<SopsSession, String> {
    if text.len() > MAX_SOPS_BYTES {
        return Err(format!(
            "SOPS file exceeds maximum size ({MAX_SOPS_BYTES} bytes)."
        ));
    }
    let format = detect_format(text, format_hint);
    let parsed = match format {
        SopsFormat::Yaml => parse_safe_yaml_flat(text)?,
        SopsFormat::Json => {
            check_json_depth(text)?;
            let val: Value =
                serde_json::from_str(text).map_err(|e| format!("Malformed SOPS JSON: {e}"))?;
            let obj = val
                .as_object()
                .ok_or_else(|| "SOPS JSON root must be an object.".to_string())?;
            let mut entries = Vec::new();
            flatten_json_object(obj, "", 0, &mut entries)?;
            let sops = obj
                .get("sops")
                .and_then(Value::as_object)
                .ok_or_else(|| "Missing 'sops' metadata object.".to_string())?;
            let mac = sops
                .get("mac")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let lm = sops
                .get("lastmodified")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let us = sops
                .get("unencrypted_suffix")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_UNENCRYPTED_SUFFIX)
                .to_string();
            let moe = sops
                .get("mac_only_encrypted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let er = sops
                .get("encrypted_regex")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let mut age_stanzas = Vec::new();
            if let Some(arr) = sops.get("age").and_then(Value::as_array) {
                for item in arr {
                    let r = item
                        .get("recipient")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let e = item
                        .get("enc")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if !e.trim().is_empty() {
                        age_stanzas.push((r, e));
                    }
                }
            }
            ParsedSopsRaw {
                entries,
                age_stanzas,
                mac,
                last_modified: lm,
                unencrypted_suffix: us,
                mac_only_encrypted: moe,
                encrypted_regex: er,
            }
        }
        SopsFormat::Env => parse_env_sops(text),
        SopsFormat::Ini => parse_ini_sops(text),
    };

    let ParsedSopsRaw {
        entries: raw_entries,
        age_stanzas,
        mac: mac_enc,
        last_modified,
        unencrypted_suffix,
        mac_only_encrypted,
        encrypted_regex,
    } = parsed;

    if age_stanzas.is_empty() {
        return Err("SOPS file has no 'age' encrypted data key stanza.".to_string());
    }
    let recipients: Vec<String> = age_stanzas
        .iter()
        .map(|(r, _)| r.clone())
        .filter(|r| !r.is_empty())
        .collect();
    let mut dk_opt = None;
    let mut last_err = String::new();
    for (_, enc) in &age_stanzas {
        if enc.trim().is_empty() {
            continue;
        }
        match decrypt_bytes(enc.as_bytes(), Some(age_identity), None) {
            Ok(dk) => {
                dk_opt = Some(dk);
                break;
            }
            Err(e) => last_err = e,
        }
    }
    let dk_raw = dk_opt
        .ok_or_else(|| format!("Failed to unwrap any SOPS age data key stanza: {last_err}"))?;
    if dk_raw.len() != 32 {
        return Err("Unwrapped SOPS data key must be 32 bytes.".to_string());
    }
    let mut data_key = Zeroizing::new([0u8; 32]);
    data_key.copy_from_slice(&dk_raw);

    let mut entries = Vec::with_capacity(raw_entries.len());
    for (path, raw_val, detected_ty) in raw_entries {
        if raw_val.starts_with("ENC[") {
            let aad = value_aad(&path);
            let (plain, ty) = sops_decrypt_value(&data_key, &raw_val, aad.as_bytes())?;
            entries.push((path, ty, plain, true));
        } else {
            entries.push((path, detected_ty, Zeroizing::new(raw_val), false));
        }
    }

    if mac_enc.is_empty() {
        return Err("SOPS file is missing required 'sops.mac' integrity tag.".to_string());
    }
    let (mac_plain, _) = sops_decrypt_value(&data_key, &mac_enc, last_modified.as_bytes())
        .map_err(|_| "SOPS MAC decryption failed (tampered metadata or wrong key).".to_string())?;
    let expected_mac = compute_mac_hex(&entries, mac_only_encrypted);
    let mac_valid = bool::from(mac_plain.as_bytes().ct_eq(expected_mac.as_bytes()));
    if !mac_valid {
        return Err(
            "SOPS MAC verification FAILED — file content has been tampered with.".to_string(),
        );
    }

    Ok(SopsSession {
        format,
        recipients,
        unencrypted_suffix,
        mac_only_encrypted,
        encrypted_regex,
        last_modified,
        mac_valid,
        data_key,
        entries,
        source_path: None,
        expected_parent: None,
    })
}

pub fn render_sops_encrypted(session: &SopsSession) -> Result<String, String> {
    if session.recipients.is_empty() {
        return Err("Cannot encrypt SOPS file without at least one age recipient.".to_string());
    }
    let now = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "2026-01-01T00:00:00Z".to_string());

    let mut effective_entries: Vec<(String, String, Zeroizing<String>, bool)> =
        Vec::with_capacity(session.entries.len());
    let mut enc_entries = Vec::with_capacity(session.entries.len());
    for (path, ty, plain, should_enc) in &session.entries {
        let effective_enc = *should_enc
            && should_encrypt_key(
                path,
                &session.unencrypted_suffix,
                session.encrypted_regex.as_deref(),
            );
        effective_entries.push((path.clone(), ty.clone(), plain.clone(), effective_enc));
        if effective_enc {
            let aad = value_aad(path);
            let enc = sops_encrypt_value(&session.data_key, plain.as_str(), aad.as_bytes(), ty)?;
            enc_entries.push((path.as_str(), ty.as_str(), enc, true));
        } else {
            enc_entries.push((
                path.as_str(),
                ty.as_str(),
                plain.as_str().to_string(),
                false,
            ));
        }
    }

    let mac_hex = compute_mac_hex(&effective_entries, session.mac_only_encrypted);
    let mac_enc = sops_encrypt_value(&session.data_key, mac_hex.as_str(), now.as_bytes(), "str")?;

    // Wrap the 32-byte data key separately per recipient (supports mixing age1... and age1pq1...).
    let mut wrapped_recipients: Vec<(&str, String)> = Vec::with_capacity(session.recipients.len());
    for r in &session.recipients {
        let armored_bytes = encrypt_bytes(
            session.data_key.as_ref(),
            std::slice::from_ref(r),
            None,
            true,
        )?;
        let armored = String::from_utf8(armored_bytes)
            .map_err(|_| "Failed to ASCII-armor SOPS data key.".to_string())?;
        wrapped_recipients.push((r.as_str(), armored));
    }

    match session.format {
        SopsFormat::Json => {
            // Recompute MAC in exact emitted JSON traversal order (sorted object keys + list order).
            let mut root = Map::new();
            for (path, ty, val, is_enc) in &enc_entries {
                let json_val = if *is_enc {
                    Value::String(val.clone())
                } else {
                    match *ty {
                        "bool" => Value::Bool(val.eq_ignore_ascii_case("true")),
                        "int" => val
                            .parse::<i64>()
                            .map(|n| Value::Number(n.into()))
                            .unwrap_or_else(|_| Value::String(val.clone())),
                        "float" => val
                            .parse::<f64>()
                            .ok()
                            .and_then(serde_json::Number::from_f64)
                            .map(Value::Number)
                            .unwrap_or_else(|| Value::String(val.clone())),
                        _ => Value::String(val.clone()),
                    }
                };
                insert_nested_json(&mut root, path, json_val);
            }
            // Match MAC order to the serialized JSON traversal order.
            let mut ordered_for_mac = Vec::new();
            let entry_map: std::collections::HashMap<
                &str,
                &(String, String, Zeroizing<String>, bool),
            > = effective_entries
                .iter()
                .map(|e| (e.0.as_str(), e))
                .collect();
            let mut flat_order = Vec::new();
            flatten_json_object(&root, "", 0, &mut flat_order)?;
            for (p, _, _) in &flat_order {
                if let Some(orig) = entry_map.get(p.as_str()) {
                    ordered_for_mac.push((*orig).clone());
                }
            }
            let mac_hex = compute_mac_hex(&ordered_for_mac, session.mac_only_encrypted);
            let mac_enc =
                sops_encrypt_value(&session.data_key, mac_hex.as_str(), now.as_bytes(), "str")?;

            let age_arr: Vec<Value> = wrapped_recipients
                .iter()
                .map(|(r, armored)| {
                    serde_json::json!({
                        "recipient": r,
                        "enc": armored,
                    })
                })
                .collect();
            let mut sops_obj = Map::new();
            sops_obj.insert("age".to_string(), Value::Array(age_arr));
            if let Some(ref er) = session.encrypted_regex {
                sops_obj.insert("encrypted_regex".to_string(), Value::String(er.clone()));
            }
            sops_obj.insert("lastmodified".to_string(), Value::String(now));
            sops_obj.insert("mac".to_string(), Value::String(mac_enc));
            if session.mac_only_encrypted {
                sops_obj.insert("mac_only_encrypted".to_string(), Value::Bool(true));
            }
            sops_obj.insert(
                "unencrypted_suffix".to_string(),
                Value::String(session.unencrypted_suffix.clone()),
            );
            sops_obj.insert("version".to_string(), Value::String("3.9.0".to_string()));
            root.insert("sops".to_string(), Value::Object(sops_obj));
            serde_json::to_string_pretty(&Value::Object(root))
                .map_err(|_| "Failed to serialize SOPS JSON.".to_string())
        }
        SopsFormat::Yaml => {
            enum YamlNode<'a> {
                Map(std::collections::BTreeMap<&'a str, YamlNode<'a>>),
                List(Vec<(usize, &'a str, &'a str, bool)>),
                Leaf(&'a str, &'a str, bool),
            }
            fn insert_yaml<'a>(
                map: &mut std::collections::BTreeMap<&'a str, YamlNode<'a>>,
                path: &'a str,
                ty: &'a str,
                val: &'a str,
                is_enc: bool,
            ) {
                if let Some((head, tail)) = path.split_once('.') {
                    let entry = map
                        .entry(head)
                        .or_insert_with(|| YamlNode::Map(std::collections::BTreeMap::new()));
                    if let YamlNode::Map(child) = entry {
                        insert_yaml(child, tail, ty, val, is_enc);
                    }
                } else if let Some((list_key, rest)) = path.split_once('[') {
                    let idx = rest
                        .strip_suffix(']')
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(0);
                    let entry = map
                        .entry(list_key)
                        .or_insert_with(|| YamlNode::List(Vec::new()));
                    if let YamlNode::List(items) = entry {
                        items.push((idx, ty, val, is_enc));
                    }
                } else {
                    map.insert(path, YamlNode::Leaf(ty, val, is_enc));
                }
            }
            fn emit_yaml(
                map: &std::collections::BTreeMap<&str, YamlNode<'_>>,
                depth: usize,
                prefix: &str,
                out: &mut String,
                order: &mut Vec<String>,
            ) {
                let indent = " ".repeat(depth * 2);
                for (k, v) in map {
                    let full_path = if prefix.is_empty() {
                        (*k).to_string()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    match v {
                        YamlNode::Leaf(ty, val, is_enc) => {
                            if *is_enc || matches!(*ty, "bool" | "int" | "float") {
                                out.push_str(&format!("{indent}{k}: {val}\n"));
                            } else {
                                out.push_str(&format!("{indent}{k}: {}\n", yaml_quote(val)));
                            }
                            order.push(full_path);
                        }
                        YamlNode::List(items) => {
                            out.push_str(&format!("{indent}{k}:\n"));
                            let mut sorted = items.clone();
                            sorted.sort_by_key(|(idx, _, _, _)| *idx);
                            for (idx, ty, val, is_enc) in sorted {
                                if is_enc || matches!(ty, "bool" | "int" | "float") {
                                    out.push_str(&format!("{indent}  - {val}\n"));
                                } else {
                                    out.push_str(&format!("{indent}  - {}\n", yaml_quote(val)));
                                }
                                order.push(format!("{full_path}[{idx}]"));
                            }
                        }
                        YamlNode::Map(child) => {
                            out.push_str(&format!("{indent}{k}:\n"));
                            emit_yaml(child, depth + 1, &full_path, out, order);
                        }
                    }
                }
            }
            let mut tree = std::collections::BTreeMap::new();
            for (path, ty, val, is_enc) in &enc_entries {
                insert_yaml(&mut tree, path, ty, val, *is_enc);
            }
            let mut out = String::new();
            let mut emitted_order = Vec::new();
            emit_yaml(&tree, 0, "", &mut out, &mut emitted_order);

            // Recompute MAC in exact emitted YAML traversal order.
            let entry_map: std::collections::HashMap<
                &str,
                &(String, String, Zeroizing<String>, bool),
            > = effective_entries
                .iter()
                .map(|e| (e.0.as_str(), e))
                .collect();
            let ordered_for_mac: Vec<_> = emitted_order
                .iter()
                .filter_map(|p| entry_map.get(p.as_str()).map(|e| (*e).clone()))
                .collect();
            let mac_hex = compute_mac_hex(&ordered_for_mac, session.mac_only_encrypted);
            let mac_enc =
                sops_encrypt_value(&session.data_key, mac_hex.as_str(), now.as_bytes(), "str")?;

            out.push_str("sops:\n  age:\n");
            for (r, armored) in &wrapped_recipients {
                out.push_str(&format!("    - recipient: {r}\n      enc: |\n"));
                for line in armored.lines() {
                    out.push_str(&format!("        {line}\n"));
                }
            }
            if let Some(ref er) = session.encrypted_regex {
                out.push_str(&format!("  encrypted_regex: {}\n", yaml_quote(er)));
            }
            out.push_str(&format!("  lastmodified: \"{now}\"\n"));
            out.push_str(&format!("  mac: {mac_enc}\n"));
            if session.mac_only_encrypted {
                out.push_str("  mac_only_encrypted: true\n");
            }
            out.push_str(&format!(
                "  unencrypted_suffix: {}\n  version: 3.9.0\n",
                session.unencrypted_suffix
            ));
            Ok(out)
        }
        SopsFormat::Env => {
            let mut out = String::new();
            for (path, _, val, _) in enc_entries {
                out.push_str(&format!("{path}={val}\n"));
            }
            for (idx, (r, armored)) in wrapped_recipients.iter().enumerate() {
                out.push_str(&format!("sops_age__list_{idx}__map_recipient={r}\n"));
                out.push_str(&format!(
                    "sops_age__list_{idx}__map_enc={}\n",
                    armored.replace('\n', "\\n")
                ));
            }
            if let Some(ref er) = session.encrypted_regex {
                out.push_str(&format!("sops_encrypted_regex={er}\n"));
            }
            out.push_str(&format!("sops_lastmodified={now}\n"));
            out.push_str(&format!("sops_mac={mac_enc}\n"));
            if session.mac_only_encrypted {
                out.push_str("sops_mac_only_encrypted=true\n");
            }
            out.push_str(&format!(
                "sops_unencrypted_suffix={}\n",
                session.unencrypted_suffix
            ));
            out.push_str("sops_version=3.9.0\n");
            Ok(out)
        }
        SopsFormat::Ini => {
            let mut top_level = Vec::new();
            let mut sections: std::collections::BTreeMap<&str, Vec<(&str, &str)>> =
                std::collections::BTreeMap::new();
            let mut emitted_order = Vec::new();
            for (path, _, val, _) in &enc_entries {
                if let Some((sec, key)) = path.split_once('.') {
                    sections.entry(sec).or_default().push((key, val.as_str()));
                } else {
                    top_level.push((path, val.as_str()));
                }
            }
            let mut out = String::new();
            for (k, v) in top_level {
                out.push_str(&format!("{k}={v}\n"));
                emitted_order.push((*k).to_string());
            }
            for (sec, items) in sections {
                out.push_str(&format!("[{sec}]\n"));
                for (k, v) in items {
                    out.push_str(&format!("{k}={v}\n"));
                    emitted_order.push(format!("{sec}.{k}"));
                }
            }
            let entry_map: std::collections::HashMap<
                &str,
                &(String, String, Zeroizing<String>, bool),
            > = effective_entries
                .iter()
                .map(|e| (e.0.as_str(), e))
                .collect();
            let ordered_for_mac: Vec<_> = emitted_order
                .iter()
                .filter_map(|p| entry_map.get(p.as_str()).map(|e| (*e).clone()))
                .collect();
            let mac_hex = compute_mac_hex(&ordered_for_mac, session.mac_only_encrypted);
            let mac_enc =
                sops_encrypt_value(&session.data_key, mac_hex.as_str(), now.as_bytes(), "str")?;

            out.push_str("[sops]\n");
            for (r, armored) in &wrapped_recipients {
                out.push_str(&format!("age_recipient={r}\n"));
                out.push_str(&format!("age_enc={}\n", armored.replace('\n', "\\n")));
            }
            if let Some(ref er) = session.encrypted_regex {
                out.push_str(&format!("encrypted_regex={er}\n"));
            }
            out.push_str(&format!("lastmodified={now}\n"));
            out.push_str(&format!("mac={mac_enc}\n"));
            if session.mac_only_encrypted {
                out.push_str("mac_only_encrypted=true\n");
            }
            out.push_str(&format!(
                "unencrypted_suffix={}\n",
                session.unencrypted_suffix
            ));
            out.push_str("version=3.9.0\n");
            Ok(out)
        }
    }
}

fn insert_nested_json(map: &mut Map<String, Value>, path: &str, value: Value) {
    if let Some((head, tail)) = path.split_once('.') {
        let entry = map
            .entry(head.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(child) = entry {
            insert_nested_json(child, tail, value);
        }
    } else if let Some((list_key, rest)) = path.split_once('[') {
        let Some(idx) = rest
            .strip_suffix(']')
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&i| i < MAX_SOPS_KEYS)
        else {
            return;
        };
        let entry = map
            .entry(list_key.to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Value::Array(arr) = entry {
            if arr.len() <= idx {
                arr.resize(idx + 1, Value::Null);
            }
            arr[idx] = value;
        }
    } else {
        map.insert(path.to_string(), value);
    }
}

pub fn open_sops_file(
    path: &Path,
    age_identity: &Zeroizing<String>,
) -> Result<SopsSession, String> {
    let canon = canonical_local_regular_file(path)
        .map_err(|_| "Refusing to open unsafe, symlinked, or non-regular SOPS file.".to_string())?;
    let (bytes, _) = read_bytes_capped(&canon, MAX_SOPS_BYTES as u64)
        .map_err(|e| format!("Could not read SOPS file: {e}"))?;
    let text =
        String::from_utf8(bytes).map_err(|_| "SOPS file must be valid UTF-8.".to_string())?;
    let ext_hint = path.extension().and_then(|e| e.to_str()).and_then(|s| {
        match s.to_ascii_lowercase().as_str() {
            "yaml" | "yml" => Some(SopsFormat::Yaml),
            "json" => Some(SopsFormat::Json),
            "env" => Some(SopsFormat::Env),
            "ini" => Some(SopsFormat::Ini),
            _ => None,
        }
    });
    let mut session = open_sops_text(&text, ext_hint, age_identity)?;
    session.expected_parent = canon.parent().map(Path::to_path_buf);
    session.source_path = Some(canon);
    Ok(session)
}

pub fn save_sops_file_atomic(
    session: &SopsSession,
    target: &Path,
) -> Result<std::path::PathBuf, String> {
    let rendered = render_sops_encrypted(session)?;
    let expected = if session.source_path.as_deref() == Some(target) {
        session.expected_parent.as_deref()
    } else {
        None
    };
    atomic_write_file(target, expected, rendered.as_bytes(), MAX_SOPS_BYTES as u64)
        .map_err(|e| format!("Atomic SOPS save failed: {e}"))
}
