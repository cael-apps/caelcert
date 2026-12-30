use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::pkcs8::DecodePublicKey as EdDecodePublicKey;
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use minisign_verify::{PublicKey as MinisignPubKey, Signature as MinisignSig};
use p256::ecdsa::{DerSignature as P256DerSig, VerifyingKey as P256VerifyingKey};
use p256::pkcs8::der::Decode as DerDecode;
use p384::ecdsa::{DerSignature as P384DerSig, VerifyingKey as P384VerifyingKey};
use rsa::sha2::{Digest, Sha256};
use rsa::PublicKey as RsaPublicKey;
use serde::Serialize;
use serde_json::Value;
use ssh_key::{PublicKey as SshPublicKey, SshSig};
use subtle::ConstantTimeEq;
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::{parse_x509_pem, FromDer, X509Certificate};

pub const MAX_SIG_TEXT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct CheckItem {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub scheme: String,
    pub valid: bool,
    pub signer: Option<String>,
    pub trusted_comment: Option<String>,
    pub checks: Vec<CheckItem>,
    pub error: Option<String>,
}

pub fn verify_minisign(
    artifact_bytes: &[u8],
    pubkey_text: &str,
    signature_text: &str,
) -> VerifyReport {
    let mut checks = Vec::new();
    let pk = match MinisignPubKey::decode(pubkey_text.trim()) {
        Ok(k) => k,
        Err(e) => {
            return VerifyReport {
                scheme: "Minisign".to_string(),
                valid: false,
                signer: None,
                trusted_comment: None,
                checks,
                error: Some(format!("Invalid Minisign public key: {e}")),
            };
        }
    };
    let sig = match MinisignSig::decode(signature_text.trim()) {
        Ok(s) => s,
        Err(e) => {
            return VerifyReport {
                scheme: "Minisign".to_string(),
                valid: false,
                signer: None,
                trusted_comment: None,
                checks,
                error: Some(format!("Invalid Minisign signature: {e}")),
            };
        }
    };
    let trusted_comment = Some(sig.trusted_comment().to_string());
    match pk.verify(artifact_bytes, &sig, false) {
        Ok(()) => {
            checks.push(CheckItem {
                name: "minisign_signature".to_string(),
                passed: true,
                detail: "Signature and global trusted comment verified.".to_string(),
            });
            VerifyReport {
                scheme: "Minisign".to_string(),
                valid: true,
                signer: None,
                trusted_comment,
                checks,
                error: None,
            }
        }
        Err(e) => {
            checks.push(CheckItem {
                name: "minisign_signature".to_string(),
                passed: false,
                detail: format!("Verification failed: {e}"),
            });
            VerifyReport {
                scheme: "Minisign".to_string(),
                valid: false,
                signer: None,
                trusted_comment,
                checks,
                error: Some("Minisign signature verification FAILED.".to_string()),
            }
        }
    }
}

pub fn verify_sshsig(
    artifact_bytes: &[u8],
    allowed_pubkey_text: &str,
    namespace: &str,
    sig_pem: &str,
) -> VerifyReport {
    let mut checks = Vec::new();
    let ns = namespace.trim();
    if ns.is_empty() {
        return VerifyReport {
            scheme: "SSH Signature (SSHSIG)".to_string(),
            valid: false,
            signer: None,
            trusted_comment: None,
            checks,
            error: Some("Namespace is required for SSH signature verification.".to_string()),
        };
    }
    let pk = match SshPublicKey::from_openssh(allowed_pubkey_text.trim()) {
        Ok(k) => k,
        Err(e) => {
            return VerifyReport {
                scheme: "SSH Signature (SSHSIG)".to_string(),
                valid: false,
                signer: None,
                trusted_comment: None,
                checks,
                error: Some(format!("Invalid OpenSSH public key: {e}")),
            };
        }
    };
    let sig = match SshSig::from_pem(sig_pem.trim().as_bytes()) {
        Ok(s) => s,
        Err(e) => {
            return VerifyReport {
                scheme: "SSH Signature (SSHSIG)".to_string(),
                valid: false,
                signer: None,
                trusted_comment: None,
                checks,
                error: Some(format!("Invalid SSHSIG PEM block: {e}")),
            };
        }
    };

    let ns_match = sig.namespace() == ns;
    checks.push(CheckItem {
        name: "namespace".to_string(),
        passed: ns_match,
        detail: if ns_match {
            format!("Namespace '{ns}' matches.")
        } else {
            format!(
                "Namespace mismatch: signature has '{}', expected '{ns}'.",
                sig.namespace()
            )
        },
    });
    if !ns_match {
        return VerifyReport {
            scheme: "SSH Signature (SSHSIG)".to_string(),
            valid: false,
            signer: Some(pk.fingerprint(ssh_key::HashAlg::Sha256).to_string()),
            trusted_comment: None,
            checks,
            error: Some("SSHSIG namespace mismatch.".to_string()),
        };
    }

    let signer_fp = pk.fingerprint(ssh_key::HashAlg::Sha256).to_string();
    match pk.verify(ns, artifact_bytes, &sig) {
        Ok(()) => {
            checks.push(CheckItem {
                name: "ssh_signature".to_string(),
                passed: true,
                detail: "SSHSIG verified against allowed public key.".to_string(),
            });
            VerifyReport {
                scheme: "SSH Signature (SSHSIG)".to_string(),
                valid: true,
                signer: Some(signer_fp),
                trusted_comment: None,
                checks,
                error: None,
            }
        }
        Err(e) => {
            checks.push(CheckItem {
                name: "ssh_signature".to_string(),
                passed: false,
                detail: format!("Verification failed: {e}"),
            });
            VerifyReport {
                scheme: "SSH Signature (SSHSIG)".to_string(),
                valid: false,
                signer: Some(signer_fp),
                trusted_comment: None,
                checks,
                error: Some("SSH signature verification FAILED.".to_string()),
            }
        }
    }
}

fn verify_spki_sig(spki_der: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), String> {
    if let Ok(vk) = P256VerifyingKey::from_public_key_der(spki_der) {
        let s = <P256DerSig as DerDecode>::from_der(sig)
            .map_err(|_| "Invalid P-256 DER signature.".to_string())?;
        use p256::ecdsa::signature::Verifier;
        return vk
            .verify(msg, &s)
            .map_err(|_| "P-256 signature mismatch.".to_string());
    }
    if let Ok(vk) = P384VerifyingKey::from_public_key_der(spki_der) {
        let s = <P384DerSig as DerDecode>::from_der(sig)
            .map_err(|_| "Invalid P-384 DER signature.".to_string())?;
        use p384::ecdsa::signature::Verifier;
        return vk
            .verify(msg, &s)
            .map_err(|_| "P-384 signature mismatch.".to_string());
    }
    if let Ok(vk) = <EdVerifyingKey as EdDecodePublicKey>::from_public_key_der(spki_der) {
        let s = EdSignature::from_slice(sig)
            .map_err(|_| "Invalid Ed25519 signature length.".to_string())?;
        use ed25519_dalek::Verifier;
        return vk
            .verify(msg, &s)
            .map_err(|_| "Ed25519 signature mismatch.".to_string());
    }
    if let Ok(pk) = RsaPublicKey::from_public_key_der(spki_der) {
        return pk
            .pkcs1v15_verify::<Sha256>(msg, sig)
            .map_err(|_| "RSA PKCS#1 v1.5 SHA-256 signature mismatch.".to_string());
    }
    Err("Unsupported public key algorithm in certificate/root.".to_string())
}

fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let header = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut out = Vec::with_capacity(header.len() + payload.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
    out
}

fn verify_merkle_inclusion(
    leaf_hash: &[u8],
    log_index: u64,
    tree_size: u64,
    proof_hashes: &[Vec<u8>],
    expected_root: &[u8],
) -> bool {
    if tree_size == 0
        || log_index >= tree_size
        || leaf_hash.len() != 32
        || expected_root.len() != 32
    {
        return false;
    }
    let mut index = log_index;
    let mut size = tree_size - 1;
    let mut acc = [0u8; 32];
    acc.copy_from_slice(leaf_hash);
    for h in proof_hashes {
        if h.len() != 32 {
            return false;
        }
        let mut hasher = Sha256::new();
        hasher.update([0x01]);
        if index & 1 == 1 || index == size {
            hasher.update(h);
            hasher.update(acc);
        } else {
            hasher.update(acc);
            hasher.update(h);
        }
        acc.copy_from_slice(&hasher.finalize());
        if index & 1 == 1 {
            while index & 1 == 1 {
                index >>= 1;
                size >>= 1;
            }
        }
        index >>= 1;
        size >>= 1;
    }
    index == 0 && size == 0 && bool::from(acc.ct_eq(expected_root))
}

struct TrustedRootMaterial {
    ca_ders: Vec<Vec<u8>>,
    tlog_keys: Vec<(Vec<u8>, Vec<u8>)>,
}

fn parse_trusted_root_certs(trusted_root: &Value) -> TrustedRootMaterial {
    let mut ca_ders = Vec::new();
    let mut tlog_keys = Vec::new();

    if let Some(cas) = trusted_root
        .get("certificateAuthorities")
        .and_then(Value::as_array)
    {
        for ca in cas {
            if let Some(certs) = ca
                .get("certChain")
                .and_then(|c| c.get("certificates"))
                .and_then(Value::as_array)
            {
                for cert in certs {
                    if let Some(b64) = cert.get("rawBytes").and_then(Value::as_str) {
                        if let Ok(der) = STANDARD.decode(b64) {
                            ca_ders.push(der);
                        }
                    }
                }
            }
        }
    }
    if let Some(tlogs) = trusted_root.get("tlogs").and_then(Value::as_array) {
        for log in tlogs {
            let log_id = log
                .get("logId")
                .and_then(|l| l.get("keyId"))
                .and_then(Value::as_str)
                .and_then(|b| STANDARD.decode(b).ok());
            let pk_der = log
                .get("publicKey")
                .and_then(|p| p.get("rawBytes"))
                .and_then(Value::as_str)
                .and_then(|b| STANDARD.decode(b).ok());
            if let (Some(id), Some(pk)) = (log_id, pk_der) {
                tlog_keys.push((id, pk));
            }
        }
    }
    TrustedRootMaterial { ca_ders, tlog_keys }
}

fn extract_leaf_cert_der(bundle: &Value) -> Result<Vec<u8>, String> {
    let vm = bundle
        .get("verificationMaterial")
        .ok_or_else(|| "Bundle missing 'verificationMaterial'.".to_string())?;
    if let Some(b64) = vm
        .get("certificate")
        .and_then(|c| c.get("rawBytes"))
        .and_then(Value::as_str)
    {
        return STANDARD
            .decode(b64)
            .map_err(|_| "Invalid Base64 in verificationMaterial.certificate.".to_string());
    }
    if let Some(first) = vm
        .get("x509CertificateChain")
        .and_then(|c| c.get("certificates"))
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|c| c.get("rawBytes"))
        .and_then(Value::as_str)
    {
        return STANDARD
            .decode(first)
            .map_err(|_| "Invalid Base64 in x509CertificateChain.".to_string());
    }
    if let Some(pem_str) = vm
        .get("publicKey")
        .and_then(|p| p.get("hint"))
        .and_then(Value::as_str)
    {
        if pem_str.starts_with("-----BEGIN ") {
            if let Ok((_, pem)) = parse_x509_pem(pem_str.as_bytes()) {
                return Ok(pem.contents);
            }
        }
    }
    Err("Bundle missing signing certificate in verificationMaterial.".to_string())
}

/// Offline pure-Rust SLSA / Sigstore bundle verifier (zero network calls).
pub fn verify_sigstore_bundle(
    artifact_bytes: &[u8],
    bundle_json: &str,
    trusted_root_json: &str,
    now_epoch: i64,
) -> VerifyReport {
    let mut checks = Vec::new();
    if bundle_json.len() > MAX_SIG_TEXT_BYTES || trusted_root_json.len() > MAX_SIG_TEXT_BYTES {
        return VerifyReport {
            scheme: "SLSA / Sigstore Bundle".to_string(),
            valid: false,
            signer: None,
            trusted_comment: None,
            checks,
            error: Some("Bundle or trusted root JSON exceeded size limit.".to_string()),
        };
    }

    let bundle: Value = match serde_json::from_str(bundle_json) {
        Ok(v) => v,
        Err(e) => {
            return VerifyReport {
                scheme: "SLSA / Sigstore Bundle".to_string(),
                valid: false,
                signer: None,
                trusted_comment: None,
                checks,
                error: Some(format!("Malformed Sigstore bundle JSON: {e}")),
            };
        }
    };
    let root: Value = match serde_json::from_str(trusted_root_json) {
        Ok(v) => v,
        Err(e) => {
            return VerifyReport {
                scheme: "SLSA / Sigstore Bundle".to_string(),
                valid: false,
                signer: None,
                trusted_comment: None,
                checks,
                error: Some(format!("Malformed trusted_root.json: {e}")),
            };
        }
    };

    let TrustedRootMaterial { ca_ders, tlog_keys } = parse_trusted_root_certs(&root);
    if ca_ders.is_empty() {
        return VerifyReport {
            scheme: "SLSA / Sigstore Bundle".to_string(),
            valid: false,
            signer: None,
            trusted_comment: None,
            checks,
            error: Some("trusted_root.json contained no certificateAuthorities.".to_string()),
        };
    }

    let leaf_der = match extract_leaf_cert_der(&bundle) {
        Ok(d) => d,
        Err(e) => {
            return VerifyReport {
                scheme: "SLSA / Sigstore Bundle".to_string(),
                valid: false,
                signer: None,
                trusted_comment: None,
                checks,
                error: Some(e),
            };
        }
    };
    let (_, leaf_cert) = match X509Certificate::from_der(&leaf_der) {
        Ok(c) => c,
        Err(e) => {
            return VerifyReport {
                scheme: "SLSA / Sigstore Bundle".to_string(),
                valid: false,
                signer: None,
                trusted_comment: None,
                checks,
                error: Some(format!("Malformed signing certificate DER: {e}")),
            };
        }
    };

    let signer_subject = Some(leaf_cert.subject().to_string());
    let artifact_sha256_hex = hex::encode(Sha256::digest(artifact_bytes));

    // 1. Verify leaf cert is signed by a trusted CA root in local trusted_root.json.
    let mut chain_ok = false;
    let mut chain_detail =
        "Signing certificate is not issued by any CA in trusted_root.json.".to_string();
    let check_time = bundle
        .get("verificationMaterial")
        .and_then(|v| v.get("tlogEntries"))
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|e| e.get("integratedTime"))
        .and_then(|t| {
            t.as_i64()
                .or_else(|| t.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(now_epoch);

    for ca_der in &ca_ders {
        let Ok((_, ca_cert)) = X509Certificate::from_der(ca_der) else {
            continue;
        };
        if leaf_cert.issuer() != ca_cert.subject() {
            continue;
        }
        let is_ca = leaf_cert.validity().not_before.timestamp() <= check_time
            && check_time <= leaf_cert.validity().not_after.timestamp();
        let has_ca_flag = ca_cert.extensions().iter().any(
            |ext| matches!(ext.parsed_extension(), ParsedExtension::BasicConstraints(bc) if bc.ca),
        );
        if has_ca_flag
            && leaf_cert
                .verify_signature(Some(ca_cert.public_key()))
                .is_ok()
        {
            if is_ca {
                chain_ok = true;
                chain_detail = format!(
                    "Leaf cert verified against local trusted CA '{}' at epoch {check_time}.",
                    ca_cert.subject()
                );
            } else {
                chain_detail = format!(
                    "Leaf cert signature matched CA but was expired/not yet valid at epoch {check_time}."
                );
            }
            break;
        }
    }
    checks.push(CheckItem {
        name: "cert_chain".to_string(),
        passed: chain_ok,
        detail: chain_detail,
    });

    // 2. Verify DSSE envelope or messageSignature against artifact digest + leaf cert public key.
    let mut digest_ok = false;
    let mut sig_ok = false;
    if let Some(dsse) = bundle.get("dsseEnvelope") {
        let payload_type = dsse
            .get("payloadType")
            .and_then(Value::as_str)
            .unwrap_or("");
        let payload_bytes = dsse
            .get("payload")
            .and_then(Value::as_str)
            .and_then(|b| STANDARD.decode(b).ok())
            .unwrap_or_default();
        if let Ok(stmt) = serde_json::from_slice::<Value>(&payload_bytes) {
            if let Some(subjects) = stmt.get("subject").and_then(Value::as_array) {
                digest_ok = subjects.iter().any(|sub| {
                    sub.get("digest")
                        .and_then(|d| d.get("sha256"))
                        .and_then(Value::as_str)
                        .is_some_and(|hex_d| hex_d.eq_ignore_ascii_case(&artifact_sha256_hex))
                });
            }
        }
        checks.push(CheckItem {
            name: "artifact_digest".to_string(),
            passed: digest_ok,
            detail: if digest_ok {
                format!("Artifact SHA-256 ({artifact_sha256_hex}) matches in-toto DSSE subject.")
            } else {
                "Artifact SHA-256 does not match any DSSE statement subject.".to_string()
            },
        });

        let pae = dsse_pae(payload_type, &payload_bytes);
        let sig_bytes = dsse
            .get("signatures")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|s| s.get("sig"))
            .and_then(Value::as_str)
            .and_then(|b| STANDARD.decode(b).ok())
            .unwrap_or_default();
        let res = verify_spki_sig(leaf_cert.public_key().raw, &pae, &sig_bytes);
        sig_ok = res.is_ok();
        checks.push(CheckItem {
            name: "dsse_signature".to_string(),
            passed: sig_ok,
            detail: res
                .err()
                .unwrap_or_else(|| "DSSE PAE signature verified.".to_string()),
        });
    } else if let Some(ms) = bundle.get("messageSignature") {
        let expected_digest = ms
            .get("messageDigest")
            .and_then(|d| d.get("digest"))
            .and_then(Value::as_str)
            .and_then(|b| STANDARD.decode(b).ok())
            .unwrap_or_default();
        let actual = Sha256::digest(artifact_bytes);
        digest_ok = bool::from(expected_digest.as_slice().ct_eq(actual.as_slice()));
        checks.push(CheckItem {
            name: "artifact_digest".to_string(),
            passed: digest_ok,
            detail: if digest_ok {
                "Artifact SHA-256 matches messageSignature.messageDigest.".to_string()
            } else {
                "Artifact SHA-256 does not match messageSignature.messageDigest.".to_string()
            },
        });
        let sig_bytes = ms
            .get("signature")
            .and_then(Value::as_str)
            .and_then(|b| STANDARD.decode(b).ok())
            .unwrap_or_default();
        let res = verify_spki_sig(leaf_cert.public_key().raw, artifact_bytes, &sig_bytes);
        sig_ok = res.is_ok();
        checks.push(CheckItem {
            name: "message_signature".to_string(),
            passed: sig_ok,
            detail: res
                .err()
                .unwrap_or_else(|| "Message signature verified.".to_string()),
        });
    } else {
        checks.push(CheckItem {
            name: "bundle_content".to_string(),
            passed: false,
            detail: "Bundle contains neither dsseEnvelope nor messageSignature.".to_string(),
        });
    }

    // 3. Verify Rekor transparency log entry (inclusion proof + signed checkpoint) when present.
    let mut tlog_ok = true;
    if let Some(entries) = bundle
        .get("verificationMaterial")
        .and_then(|v| v.get("tlogEntries"))
        .and_then(Value::as_array)
    {
        if let Some(entry) = entries.first() {
            let entry_log_id = entry
                .get("logId")
                .and_then(|l| l.get("keyId"))
                .and_then(Value::as_str)
                .and_then(|b| STANDARD.decode(b).ok());
            let matched_tlog = entry_log_id
                .as_ref()
                .and_then(|id| tlog_keys.iter().find(|(tid, _)| tid == id));
            if let Some((_, pk_der)) = matched_tlog {
                let mut entry_authenticated = false;
                if let (Some(proof), Some(body_b64)) = (
                    entry.get("inclusionProof"),
                    entry.get("canonicalizedBody").and_then(Value::as_str),
                ) {
                    let body = STANDARD.decode(body_b64).unwrap_or_default();
                    let mut leaf_h = Sha256::new();
                    leaf_h.update([0x00]);
                    leaf_h.update(&body);
                    let leaf_digest = leaf_h.finalize();

                    let log_idx = proof
                        .get("logIndex")
                        .and_then(|v| {
                            v.as_u64()
                                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                        })
                        .unwrap_or(0);
                    let tree_size = proof
                        .get("treeSize")
                        .and_then(|v| {
                            v.as_u64()
                                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                        })
                        .unwrap_or(0);
                    let root_hash = proof
                        .get("rootHash")
                        .and_then(Value::as_str)
                        .and_then(|b| STANDARD.decode(b).ok())
                        .unwrap_or_default();
                    let hashes: Vec<Vec<u8>> = proof
                        .get("hashes")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().and_then(|b| STANDARD.decode(b).ok()))
                                .collect()
                        })
                        .unwrap_or_default();
                    let inc_ok = verify_merkle_inclusion(
                        leaf_digest.as_slice(),
                        log_idx,
                        tree_size,
                        &hashes,
                        &root_hash,
                    );
                    checks.push(CheckItem {
                        name: "rekor_inclusion".to_string(),
                        passed: inc_ok,
                        detail: if inc_ok {
                            "RFC 6962 Rekor Merkle inclusion proof verified.".to_string()
                        } else {
                            "Rekor Merkle inclusion proof FAILED.".to_string()
                        },
                    });

                    let mut cp_ok = false;
                    if let Some(envelope) = proof
                        .get("checkpoint")
                        .and_then(|c| c.get("envelope"))
                        .and_then(Value::as_str)
                    {
                        if let Some((cp_body, sig_line)) = envelope.split_once("\n\n") {
                            let body_lines: Vec<&str> = cp_body.lines().collect();
                            let body_root = body_lines
                                .get(2)
                                .and_then(|s| STANDARD.decode(s.trim()).ok())
                                .unwrap_or_default();
                            let root_matches = !root_hash.is_empty()
                                && bool::from(body_root.as_slice().ct_eq(root_hash.as_slice()));
                            if root_matches {
                                if let Some(b64_sig) = sig_line
                                    .lines()
                                    .find(|l| l.starts_with("\u{2014} "))
                                    .and_then(|l| l.rsplit(' ').next())
                                    .and_then(|s| STANDARD.decode(s.trim()).ok())
                                {
                                    // Format: 4-byte key hash prefix + raw signature bytes
                                    if b64_sig.len() > 4 {
                                        let sig_raw = &b64_sig[4..];
                                        let msg = format!("{cp_body}\n");
                                        cp_ok = verify_spki_sig(pk_der, msg.as_bytes(), sig_raw)
                                            .is_ok();
                                    }
                                }
                            }
                        }
                    }
                    checks.push(CheckItem {
                        name: "rekor_checkpoint".to_string(),
                        passed: cp_ok,
                        detail: if cp_ok {
                            "Rekor signed checkpoint verified against local trusted log key."
                                .to_string()
                        } else {
                            "Rekor checkpoint missing or signature FAILED against local trusted log key."
                                .to_string()
                        },
                    });
                    if inc_ok && cp_ok {
                        entry_authenticated = true;
                    }
                }
                if !entry_authenticated {
                    if let Some(set_b64) = entry
                        .get("inclusionPromise")
                        .and_then(|p| p.get("signedEntryTimestamp"))
                        .and_then(Value::as_str)
                    {
                        let set_sig = STANDARD.decode(set_b64).unwrap_or_default();
                        let log_index_val = entry.get("logIndex").cloned().unwrap_or(Value::Null);
                        let integrated_time_val =
                            entry.get("integratedTime").cloned().unwrap_or(Value::Null);
                        let log_id_hex =
                            entry_log_id.as_deref().map(hex::encode).unwrap_or_default();
                        let body_str = entry
                            .get("canonicalizedBody")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let body_json =
                            serde_json::to_string(&body_str).unwrap_or_else(|_| "\"\"".to_string());
                        // RFC 8785 sorted-key canonical JSON subset for Rekor SET payload.
                        let canonical_set = format!(
                            r#"{{"body":{body_json},"integratedTime":{integrated_time_val},"logID":"{log_id_hex}","logIndex":{log_index_val}}}"#
                        );
                        let set_ok =
                            verify_spki_sig(pk_der, canonical_set.as_bytes(), &set_sig).is_ok();
                        checks.push(CheckItem {
                            name: "rekor_set".to_string(),
                            passed: set_ok,
                            detail: if set_ok {
                                "Rekor signedEntryTimestamp (SET) verified.".to_string()
                            } else {
                                "Rekor signedEntryTimestamp (SET) FAILED.".to_string()
                            },
                        });
                        if set_ok {
                            entry_authenticated = true;
                        }
                    }
                }
                if !entry_authenticated {
                    tlog_ok = false;
                }
            } else {
                tlog_ok = false;
                checks.push(CheckItem {
                    name: "rekor_log_id".to_string(),
                    passed: false,
                    detail: "Bundle Rekor logId was not found in local trusted_root.json."
                        .to_string(),
                });
            }
        }
    }

    let valid = chain_ok && digest_ok && sig_ok && tlog_ok;
    VerifyReport {
        scheme: "SLSA / Sigstore Bundle".to_string(),
        valid,
        signer: signer_subject,
        trusted_comment: None,
        checks,
        error: if valid {
            None
        } else {
            Some("One or more offline Sigstore verification checks failed.".to_string())
        },
    }
}
