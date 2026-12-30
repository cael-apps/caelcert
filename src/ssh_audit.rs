use cael_core::storage::read_bytes_capped;
use cael_core::util::{canonical_local_regular_file, strip_bidi_controls};
use serde::Serialize;
use ssh_key::{Algorithm, HashAlg, PublicKey};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub const MAX_SSH_CONFIG_BYTES: u64 = 1024 * 1024;
pub const MAX_INCLUDE_DEPTH: usize = 8;
pub const MAX_INCLUDE_FILES: usize = 64;
pub const MAX_SSH_PUBKEY_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct SshHostEntry {
    pub patterns: Vec<String>,
    pub source_file: String,
    pub line: usize,
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub port: Option<String>,
    pub identity_files: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SshPublicKeyInfo {
    pub source: String,
    pub algorithm: String,
    pub fingerprint_sha256: String,
    pub comment: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SshAuditReport {
    pub read_only: bool,
    pub hosts: Vec<SshHostEntry>,
    pub duplicate_hosts: Vec<String>,
    pub pq_kex_detected: Vec<String>,
    pub public_keys: Vec<SshPublicKeyInfo>,
    pub warnings: Vec<String>,
    pub included_files_count: usize,
}

fn home_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("USERPROFILE").map(PathBuf::from)
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

fn default_ssh_dir() -> Option<PathBuf> {
    home_dir().map(|h| h.join(".ssh"))
}

fn expand_tilde(raw: &str, ssh_dir: Option<&Path>) -> PathBuf {
    let trimmed = raw.trim().trim_matches('"');
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        if let Some(home) = home_dir() {
            return home.join(rest);
        }
    }
    let p = PathBuf::from(trimmed);
    if p.is_relative() {
        if let Some(dir) = ssh_dir {
            return dir.join(p);
        }
    }
    p
}

fn check_weak_alg_tokens(directive: &str, val: &str, warnings: &mut Vec<String>) {
    let lower = val.to_ascii_lowercase();
    for bad in [
        "ssh-rsa",
        "ssh-dss",
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group14-sha1",
        "hmac-sha1",
        "hmac-md5",
        "arcfour",
        "3des-cbc",
        "aes128-cbc",
        "aes192-cbc",
        "aes256-cbc",
    ] {
        if lower
            .split(',')
            .any(|tok| tok.trim().trim_start_matches(['+', '-']) == bad)
            && !lower.contains(&format!("-{bad}"))
        {
            warnings.push(format!(
                "{directive} enables weak/legacy algorithm '{bad}'."
            ));
        }
    }
}

struct ParseState {
    visited: HashSet<PathBuf>,
    hosts: Vec<SshHostEntry>,
    pq_kex_detected: Vec<String>,
    warnings: Vec<String>,
    total_bytes: u64,
    files_count: usize,
}

fn check_pq_kex_tokens(val: &str, out: &mut Vec<String>) {
    for raw_tok in val.split(',') {
        let tok = raw_tok.trim();
        if tok.starts_with('-') {
            continue;
        }
        let name = tok.trim_start_matches('+').to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "mlkem768x25519-sha256"
                | "sntrup761x25519-sha512@openssh.com"
                | "sntrup761x25519-sha512"
        ) && !out.iter().any(|existing| existing == &name)
        {
            out.push(name);
        }
    }
}

fn split_directive(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let mut split_idx = None;
    for (i, ch) in trimmed.char_indices() {
        if ch.is_ascii_whitespace() || ch == '=' {
            split_idx = Some(i);
            break;
        }
    }
    let idx = split_idx?;
    let key = &trimmed[..idx];
    let rest = trimmed[idx..].trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '=');
    Some((key, rest))
}

fn parse_config_text(
    text: &str,
    source_label: &str,
    base_ssh_dir: Option<&Path>,
    follow_includes: bool,
    depth: usize,
    state: &mut ParseState,
) {
    let mut current: Option<SshHostEntry> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let Some((key_raw, val_raw)) = split_directive(raw_line) else {
            continue;
        };
        let key = key_raw.to_ascii_lowercase();
        let val = val_raw.trim();

        match key.as_str() {
            "host" => {
                if let Some(prev) = current.take() {
                    state.hosts.push(prev);
                }
                let patterns: Vec<String> =
                    val.split_whitespace().map(strip_bidi_controls).collect();
                current = Some(SshHostEntry {
                    patterns,
                    source_file: strip_bidi_controls(source_label),
                    line: line_no,
                    hostname: None,
                    user: None,
                    port: None,
                    identity_files: Vec::new(),
                    warnings: Vec::new(),
                });
            }
            "match" => {
                if let Some(prev) = current.take() {
                    state.hosts.push(prev);
                }
                current = Some(SshHostEntry {
                    patterns: vec![format!("Match {}", strip_bidi_controls(val))],
                    source_file: strip_bidi_controls(source_label),
                    line: line_no,
                    hostname: None,
                    user: None,
                    port: None,
                    identity_files: Vec::new(),
                    warnings: Vec::new(),
                });
            }
            "include" => {
                if !follow_includes {
                    continue;
                }
                if depth >= MAX_INCLUDE_DEPTH {
                    state.warnings.push(format!(
                        "Stopped following Include at line {line_no} in '{source_label}': max depth ({MAX_INCLUDE_DEPTH}) reached."
                    ));
                    continue;
                }
                for raw_pat in val.split_whitespace() {
                    let expanded = expand_tilde(raw_pat, base_ssh_dir);
                    let pat_str = expanded.to_string_lossy().into_owned();
                    let matches = match glob::glob(&pat_str) {
                        Ok(paths) => paths.filter_map(Result::ok).collect::<Vec<_>>(),
                        Err(e) => {
                            state
                                .warnings
                                .push(format!("Invalid Include glob '{raw_pat}': {e}"));
                            continue;
                        }
                    };
                    for m in matches {
                        if state.files_count >= MAX_INCLUDE_FILES {
                            state.warnings.push(format!(
                                "Include file limit ({MAX_INCLUDE_FILES}) reached; remaining files skipped."
                            ));
                            return;
                        }
                        let canon = match canonical_local_regular_file(&m) {
                            Ok(c) => c,
                            Err(_) => {
                                state.warnings.push(format!(
                                    "Skipped unsafe/symlink/non-regular Include target '{}'.",
                                    strip_bidi_controls(&m.to_string_lossy())
                                ));
                                continue;
                            }
                        };
                        if !state.visited.insert(canon.clone()) {
                            state.warnings.push(format!(
                                "Include loop detected and broken for '{}'.",
                                strip_bidi_controls(&canon.to_string_lossy())
                            ));
                            continue;
                        }
                        let (bytes, _) = match read_bytes_capped(&canon, MAX_SSH_CONFIG_BYTES) {
                            Ok(b) => b,
                            Err(e) => {
                                state.warnings.push(format!(
                                    "Could not read Include '{}': {e}",
                                    strip_bidi_controls(&canon.to_string_lossy())
                                ));
                                continue;
                            }
                        };
                        state.total_bytes = state.total_bytes.saturating_add(bytes.len() as u64);
                        if state.total_bytes > MAX_SSH_CONFIG_BYTES {
                            state.warnings.push(
                                "Total included SSH config size exceeded 1 MiB; stopped reading."
                                    .to_string(),
                            );
                            return;
                        }
                        state.files_count += 1;
                        let inc_text = String::from_utf8_lossy(&bytes);
                        let label = canon.to_string_lossy().into_owned();
                        parse_config_text(&inc_text, &label, base_ssh_dir, true, depth + 1, state);
                    }
                }
            }
            _ => {
                let target_warnings = if let Some(ref mut h) = current {
                    &mut h.warnings
                } else {
                    &mut state.warnings
                };
                match key.as_str() {
                    "hostname" => {
                        if let Some(ref mut h) = current {
                            h.hostname = Some(strip_bidi_controls(val));
                        }
                    }
                    "user" => {
                        if let Some(ref mut h) = current {
                            h.user = Some(strip_bidi_controls(val));
                        }
                    }
                    "port" => {
                        if let Some(ref mut h) = current {
                            h.port = Some(strip_bidi_controls(val));
                        }
                    }
                    "identityfile" => {
                        let display = strip_bidi_controls(val);
                        let raw_unquoted = val.trim().trim_matches('"');
                        if cael_core::util::is_unc_or_device_path_str(raw_unquoted) {
                            target_warnings.push(format!(
                                "Blocked UNC/device IdentityFile path '{display}' (never probed over network)."
                            ));
                        } else {
                            let expanded = expand_tilde(val, base_ssh_dir);
                            if cael_core::util::is_unc_or_device_path_str(
                                &expanded.to_string_lossy(),
                            ) || cael_core::util::has_ntfs_ads_colon(&expanded)
                                || cael_core::util::symlink_targets_unc(&expanded)
                            {
                                target_warnings
                                    .push(format!("Blocked unsafe IdentityFile path '{display}'."));
                            } else if !expanded.exists() {
                                // Existence check only on validated local paths — NEVER read private keys!
                                target_warnings
                                    .push(format!("IdentityFile '{display}' does not exist."));
                            }
                        }
                        if let Some(ref mut h) = current {
                            h.identity_files.push(display);
                        }
                    }
                    "forwardagent" if val.eq_ignore_ascii_case("yes") => {
                        target_warnings.push(
                            "ForwardAgent yes exposes your local SSH agent to remote hosts."
                                .to_string(),
                        );
                    }
                    "stricthostkeychecking"
                        if val.eq_ignore_ascii_case("no") || val.eq_ignore_ascii_case("off") =>
                    {
                        target_warnings.push(
                            "StrictHostKeyChecking is disabled (vulnerable to MITM attacks)."
                                .to_string(),
                        );
                    }
                    "userknownhostsfile"
                        if val == "/dev/null" || val.eq_ignore_ascii_case("NUL") =>
                    {
                        target_warnings.push(
                            "UserKnownHostsFile discards host keys (vulnerable to MITM attacks)."
                                .to_string(),
                        );
                    }
                    "kexalgorithms" => {
                        check_weak_alg_tokens(key_raw, val, target_warnings);
                        check_pq_kex_tokens(val, &mut state.pq_kex_detected);
                    }
                    "hostkeyalgorithms"
                    | "pubkeyacceptedalgorithms"
                    | "pubkeyacceptedkeytypes"
                    | "ciphers"
                    | "macs" => {
                        check_weak_alg_tokens(key_raw, val, target_warnings);
                    }
                    _ => {}
                }
            }
        }
    }

    if let Some(last) = current.take() {
        state.hosts.push(last);
    }
}

fn find_duplicates(hosts: &[SshHostEntry]) -> Vec<String> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for h in hosts {
        for pat in &h.patterns {
            if pat == "*" || pat.starts_with("Match ") {
                continue;
            }
            *counts.entry(pat.to_ascii_lowercase()).or_insert(0) += 1;
        }
    }
    let mut dups: Vec<String> = counts
        .into_iter()
        .filter_map(|(k, c)| if c > 1 { Some(k) } else { None })
        .collect();
    dups.sort();
    dups
}

pub fn audit_public_key_line(source: &str, line: &str) -> Result<SshPublicKeyInfo, String> {
    let pk = PublicKey::from_openssh(line.trim())
        .map_err(|e| format!("Invalid OpenSSH public key: {e}"))?;
    let alg = pk.algorithm();
    let fp = pk.fingerprint(HashAlg::Sha256).to_string();
    let comment = strip_bidi_controls(pk.comment().as_str().unwrap_or(""));
    let mut warnings = Vec::new();
    match alg {
        Algorithm::Dsa => {
            warnings.push("DSA keys are deprecated and insecure; migrate to Ed25519.".to_string())
        }
        Algorithm::Rsa { .. } => {
            if let Some(rsa) = pk.key_data().rsa() {
                let bits = rsa.n().as_bytes().len().saturating_mul(8);
                if bits < 2048 {
                    warnings.push(format!(
                        "Weak RSA key (~{bits} bits); minimum recommended is 2048 bits."
                    ));
                } else if bits < 3072 {
                    warnings.push(format!(
                        "RSA key (~{bits} bits); consider Ed25519 or RSA-3072+ for long-term use."
                    ));
                }
            }
        }
        Algorithm::Ed25519 => {}
        Algorithm::Ecdsa { .. } => {}
        _ => {}
    }
    Ok(SshPublicKeyInfo {
        source: strip_bidi_controls(source),
        algorithm: alg.to_string(),
        fingerprint_sha256: fp,
        comment,
        warnings,
    })
}

pub fn audit_ssh_config_text(config_text: &str, pubkeys_text: &str) -> SshAuditReport {
    let mut state = ParseState {
        visited: HashSet::new(),
        hosts: Vec::new(),
        pq_kex_detected: Vec::new(),
        warnings: Vec::new(),
        total_bytes: config_text.len() as u64,
        files_count: 1,
    };
    if config_text.len() as u64 > MAX_SSH_CONFIG_BYTES {
        state
            .warnings
            .push("SSH config input exceeded 1 MiB; truncated.".to_string());
    }
    let bounded = &config_text[..floor_char_boundary(config_text, MAX_SSH_CONFIG_BYTES as usize)];
    parse_config_text(
        bounded,
        "pasted config",
        default_ssh_dir().as_deref(),
        false,
        0,
        &mut state,
    );

    let mut public_keys = Vec::new();
    for (idx, line) in pubkeys_text.lines().take(256).enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match audit_public_key_line(&format!("line {}", idx + 1), trimmed) {
            Ok(info) => public_keys.push(info),
            Err(e) => state
                .warnings
                .push(format!("Public key line {}: {e}", idx + 1)),
        }
    }

    let duplicate_hosts = find_duplicates(&state.hosts);
    state.pq_kex_detected.sort();
    SshAuditReport {
        read_only: true,
        hosts: state.hosts,
        duplicate_hosts,
        pq_kex_detected: state.pq_kex_detected,
        public_keys,
        warnings: state.warnings,
        included_files_count: state.files_count,
    }
}

pub fn audit_ssh_config_file(path: &Path) -> Result<SshAuditReport, String> {
    let canon = canonical_local_regular_file(path).map_err(|_| {
        "Refusing to read unsafe, symlinked, or non-regular SSH config path.".to_string()
    })?;
    let (bytes, _) = read_bytes_capped(&canon, MAX_SSH_CONFIG_BYTES)
        .map_err(|e| format!("Could not read SSH config: {e}"))?;
    let base_dir = canon.parent().map(Path::to_path_buf);

    let mut state = ParseState {
        visited: HashSet::new(),
        hosts: Vec::new(),
        pq_kex_detected: Vec::new(),
        warnings: Vec::new(),
        total_bytes: bytes.len() as u64,
        files_count: 1,
    };
    state.visited.insert(canon.clone());
    let text = String::from_utf8_lossy(&bytes);
    parse_config_text(
        &text,
        &canon.to_string_lossy(),
        base_dir.as_deref(),
        true,
        0,
        &mut state,
    );

    // Also inspect sibling *.pub files read-only (never touch private keys!).
    let mut public_keys = Vec::new();
    if let Some(dir) = base_dir.as_deref() {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.filter_map(Result::ok).take(64) {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) == Some("pub") {
                    if let Ok(cp) = canonical_local_regular_file(&p) {
                        if let Ok((kb, _)) = read_bytes_capped(&cp, MAX_SSH_PUBKEY_BYTES) {
                            let content = String::from_utf8_lossy(&kb);
                            if let Some(first) = content.lines().find(|l| !l.trim().is_empty()) {
                                let name = p
                                    .file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .unwrap_or_default();
                                match audit_public_key_line(&name, first) {
                                    Ok(info) => public_keys.push(info),
                                    Err(e) => state.warnings.push(format!("{name}: {e}")),
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let duplicate_hosts = find_duplicates(&state.hosts);
    state.pq_kex_detected.sort();
    Ok(SshAuditReport {
        read_only: true,
        hosts: state.hosts,
        duplicate_hosts,
        pq_kex_detected: state.pq_kex_detected,
        public_keys,
        warnings: state.warnings,
        included_files_count: state.files_count,
    })
}

pub fn audit_default_user_ssh() -> Result<SshAuditReport, String> {
    let dir =
        default_ssh_dir().ok_or_else(|| "Could not determine user home directory.".to_string())?;
    let cfg = dir.join("config");
    if !cfg.exists() {
        return Err("~/.ssh/config was not found.".to_string());
    }
    audit_ssh_config_file(&cfg)
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut i = max_bytes;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}
