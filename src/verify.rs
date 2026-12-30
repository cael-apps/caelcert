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

fn detect_minisign_scheme(pubkey_text: &str) -> String {
    let key_line = pubkey_text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("untrusted comment:"))
        .unwrap_or("");
    if key_line.starts_with("U0w") {
        "Minisign — SLH-DSA-SHA2-128s (Post-Quantum)".to_string()
    } else if key_line.starts_with("RW") || key_line.starts_with("RU") {
        "Minisign — Ed25519".to_string()
    } else {
        "Minisign".to_string()
    }
}

pub fn verify_minisign(
    artifact_bytes: &[u8],
    pubkey_text: &str,
    signature_text: &str,
) -> VerifyReport {
    let mut checks = Vec::new();
    let scheme = detect_minisign_scheme(pubkey_text);
    let pk = match MinisignPubKey::decode(pubkey_text.trim())
        .or_else(|_| MinisignPubKey::from_base64(pubkey_text.trim()))
    {
        Ok(k) => k,
        Err(e) => {
            return VerifyReport {
                scheme,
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
                scheme,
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
                detail: format!("Signature and global trusted comment verified ({scheme})."),
            });
            VerifyReport {
                scheme,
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
                scheme,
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

fn extract_bundle_intermediates(bundle: &Value) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if let Some(arr) = bundle
        .get("verificationMaterial")
        .and_then(|v| v.get("x509CertificateChain"))
        .and_then(|c| c.get("certificates"))
        .and_then(Value::as_array)
    {
        for item in arr.iter().skip(1).take(8) {
            if let Some(b64) = item.get("rawBytes").and_then(Value::as_str) {
                if let Ok(der) = STANDARD.decode(b64) {
                    out.push(der);
                }
            }
        }
    }
    out
}

fn decode_der_or_pem_cert(b64: &str) -> Option<Vec<u8>> {
    let raw = STANDARD.decode(b64.trim()).ok()?;
    if raw.starts_with(b"-----BEGIN ") {
        parse_x509_pem(&raw).ok().map(|(_, pem)| pem.contents)
    } else {
        Some(raw)
    }
}

fn extract_fulcio_ext_string(raw: &[u8]) -> Option<String> {
    // Fulcio v1 (1.3.6.1.4.1.57264.1.1) stores raw UTF-8; v2 (.1.8) stores DER UTF8String/IA5String.
    let slice = if raw.len() >= 2 && matches!(raw[0], 0x0C | 0x16) {
        if (raw[1] & 0x80) == 0 && raw.len() >= 2 + raw[1] as usize {
            &raw[2..2 + raw[1] as usize]
        } else if raw[1] == 0x81 && raw.len() >= 3 {
            let len = raw[2] as usize;
            if raw.len() >= 3 + len {
                &raw[3..3 + len]
            } else {
                raw
            }
        } else {
            raw
        }
    } else {
        raw
    };
    let s = std::str::from_utf8(slice).ok()?;
    let clean = cael_core::util::strip_bidi_controls(s.trim());
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn extract_fulcio_signer_identity(leaf_cert: &X509Certificate<'_>) -> Option<String> {
    let mut oidc_issuer: Option<String> = None;
    let mut san_id: Option<String> = None;

    for ext in leaf_cert.extensions() {
        let oid = ext.oid.to_id_string();
        if oid == "1.3.6.1.4.1.57264.1.8"
            || (oid == "1.3.6.1.4.1.57264.1.1" && oidc_issuer.is_none())
        {
            oidc_issuer = extract_fulcio_ext_string(ext.value);
        } else if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for name in &san.general_names {
                match name {
                    x509_parser::extensions::GeneralName::URI(u) if san_id.is_none() => {
                        san_id = Some(cael_core::util::strip_bidi_controls(u));
                    }
                    x509_parser::extensions::GeneralName::RFC822Name(e) if san_id.is_none() => {
                        san_id = Some(cael_core::util::strip_bidi_controls(e));
                    }
                    _ => {}
                }
            }
        }
    }

    let base = san_id
        .unwrap_or_else(|| cael_core::util::strip_bidi_controls(&leaf_cert.subject().to_string()));
    match oidc_issuer {
        Some(iss) => Some(format!("{base} (issuer={iss})")),
        None => Some(base),
    }
}

fn verify_cert_chain_multihop(
    leaf_der: &[u8],
    leaf_cert: &X509Certificate<'_>,
    bundle_intermediates: &[Vec<u8>],
    trusted_ca_ders: &[Vec<u8>],
    check_time: i64,
) -> (bool, String) {
    const MAX_HOPS: usize = 8;

    let mut anchors: Vec<X509Certificate<'_>> = Vec::new();
    let mut intermediates: Vec<Vec<u8>> = bundle_intermediates.to_vec();
    for der in trusted_ca_ders {
        if let Ok((_, cert)) = X509Certificate::from_der(der) {
            let is_ca = cert.extensions().iter().any(
                |ext| matches!(ext.parsed_extension(), ParsedExtension::BasicConstraints(bc) if bc.ca),
            );
            if !is_ca {
                continue;
            }
            if cert.subject() == cert.issuer()
                && cert.verify_signature(Some(cert.public_key())).is_ok()
            {
                anchors.push(cert);
            } else {
                intermediates.push(der.clone());
            }
        }
    }

    // Track current cert DER bytes we own so we never borrow across iterations.
    let mut cur_der = leaf_der.to_vec();
    let mut visited_ders: Vec<Vec<u8>> = vec![leaf_der.to_vec()];
    let _ = leaf_cert;

    for hop in 0..MAX_HOPS {
        let Ok((_, cur)) = X509Certificate::from_der(&cur_der) else {
            return (
                false,
                "Malformed certificate encountered while walking chain.".to_string(),
            );
        };
        let nb = cur.validity().not_before.timestamp();
        let na = cur.validity().not_after.timestamp();
        if check_time < nb || check_time > na {
            return (
                false,
                format!(
                    "Certificate '{}' was expired or not yet valid at epoch {check_time}.",
                    cur.subject()
                ),
            );
        }

        // First try matching a trust anchor directly.
        for anchor in &anchors {
            if cur.issuer() != anchor.subject() {
                continue;
            }
            let anb = anchor.validity().not_before.timestamp();
            let ana = anchor.validity().not_after.timestamp();
            if cur.verify_signature(Some(anchor.public_key())).is_ok() {
                if check_time < anb || check_time > ana {
                    return (
                        false,
                        format!(
                            "Trusted root CA '{}' was expired or not yet valid at epoch {check_time}.",
                            anchor.subject()
                        ),
                    );
                }
                return (
                    true,
                    format!(
                        "Verified {}-hop chain to trusted CA '{}' at epoch {check_time}.",
                        hop + 1,
                        anchor.subject()
                    ),
                );
            }
        }

        // Otherwise advance through an intermediate CA cert.
        let mut next_der = None;
        for cand_der in &intermediates {
            if visited_ders.iter().any(|v| v == cand_der) {
                continue;
            }
            let Ok((_, cand)) = X509Certificate::from_der(cand_der) else {
                continue;
            };
            let bc_opt = cand
                .extensions()
                .iter()
                .find_map(|ext| match ext.parsed_extension() {
                    ParsedExtension::BasicConstraints(bc) if bc.ca => Some(bc),
                    _ => None,
                });
            let Some(bc) = bc_opt else {
                continue;
            };
            if bc
                .path_len_constraint
                .is_some_and(|max_len| hop > max_len as usize)
            {
                continue;
            }
            if cur.issuer() != cand.subject() {
                continue;
            }
            if cur.verify_signature(Some(cand.public_key())).is_ok() {
                next_der = Some(cand_der.clone());
                break;
            }
        }
        if let Some(nd) = next_der {
            visited_ders.push(nd.clone());
            cur_der = nd;
        } else {
            return (
                false,
                "Signing certificate chain does not terminate at any CA in trusted_root.json."
                    .to_string(),
            );
        }
    }

    (
        false,
        format!("Certificate chain exceeded maximum depth ({MAX_HOPS} hops)."),
    )
}

fn verify_rekor_body_binding(
    body_bytes: &[u8],
    leaf_der: &[u8],
    bundle: &Value,
    artifact_sha256_hex: &str,
) -> (bool, String) {
    let body_json: Value = match serde_json::from_slice(body_bytes) {
        Ok(v) => v,
        Err(_) => {
            return (
                false,
                "Rekor canonicalizedBody is not valid JSON.".to_string(),
            );
        }
    };
    let kind = body_json.get("kind").and_then(Value::as_str).unwrap_or("");
    let Some(spec) = body_json.get("spec") else {
        return (false, "Rekor entry missing 'spec' field.".to_string());
    };

    match kind {
        "hashedrekord" => {
            let rekor_cert = spec
                .get("signature")
                .and_then(|s| s.get("publicKey"))
                .and_then(|p| p.get("content"))
                .and_then(Value::as_str)
                .and_then(decode_der_or_pem_cert);
            let Some(cert_bytes) = rekor_cert else {
                return (
                    false,
                    "Rekor hashedrekord missing signature.publicKey.content.".to_string(),
                );
            };
            if !bool::from(cert_bytes.as_slice().ct_eq(leaf_der)) {
                return (
                    false,
                    "Rekor hashedrekord certificate does not match bundle leaf certificate."
                        .to_string(),
                );
            }
            let rekor_sig = spec
                .get("signature")
                .and_then(|s| s.get("content"))
                .and_then(Value::as_str)
                .and_then(|b| STANDARD.decode(b.trim()).ok())
                .unwrap_or_default();
            let bundle_sig = bundle
                .get("messageSignature")
                .and_then(|m| m.get("signature"))
                .and_then(Value::as_str)
                .and_then(|b| STANDARD.decode(b.trim()).ok())
                .unwrap_or_default();
            if rekor_sig.is_empty()
                || !bool::from(rekor_sig.as_slice().ct_eq(bundle_sig.as_slice()))
            {
                return (
                    false,
                    "Rekor hashedrekord signature does not match bundle messageSignature."
                        .to_string(),
                );
            }
            let rekor_hash = spec
                .get("data")
                .and_then(|d| d.get("hash"))
                .and_then(|h| h.get("value"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let expected_hash = artifact_sha256_hex.to_ascii_lowercase();
            if !bool::from(rekor_hash.as_bytes().ct_eq(expected_hash.as_bytes())) {
                return (
                    false,
                    "Rekor hashedrekord data hash does not match artifact SHA-256.".to_string(),
                );
            }
            (
                true,
                "Rekor hashedrekord bound to bundle leaf cert, signature, and artifact hash."
                    .to_string(),
            )
        }
        "dsse" => {
            let Some(dsse) = bundle.get("dsseEnvelope") else {
                return (
                    false,
                    "Rekor entry kind is 'dsse' but bundle lacks dsseEnvelope.".to_string(),
                );
            };
            let rekor_sig_obj = spec
                .get("signatures")
                .and_then(Value::as_array)
                .and_then(|a| a.first());
            let Some(cert_bytes) = rekor_sig_obj
                .and_then(|s| s.get("verifier"))
                .and_then(Value::as_str)
                .and_then(decode_der_or_pem_cert)
            else {
                return (false, "Rekor dsse entry missing verifier cert.".to_string());
            };
            if !bool::from(cert_bytes.as_slice().ct_eq(leaf_der)) {
                return (
                    false,
                    "Rekor dsse verifier certificate does not match bundle leaf certificate."
                        .to_string(),
                );
            }
            let rekor_sig = rekor_sig_obj
                .and_then(|s| s.get("signature"))
                .and_then(Value::as_str)
                .and_then(|b| STANDARD.decode(b.trim()).ok())
                .unwrap_or_default();
            let bundle_sig = dsse
                .get("signatures")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|s| s.get("sig"))
                .and_then(Value::as_str)
                .and_then(|b| STANDARD.decode(b.trim()).ok())
                .unwrap_or_default();
            if rekor_sig.is_empty()
                || !bool::from(rekor_sig.as_slice().ct_eq(bundle_sig.as_slice()))
            {
                return (
                    false,
                    "Rekor dsse signature does not match bundle dsseEnvelope signature."
                        .to_string(),
                );
            }
            let payload_bytes = dsse
                .get("payload")
                .and_then(Value::as_str)
                .and_then(|b| STANDARD.decode(b.trim()).ok())
                .unwrap_or_default();
            let actual_payload_hash = hex::encode(Sha256::digest(&payload_bytes));
            let rekor_payload_hash = spec
                .get("payloadHash")
                .and_then(|h| h.get("value"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            if !bool::from(
                rekor_payload_hash
                    .as_bytes()
                    .ct_eq(actual_payload_hash.as_bytes()),
            ) {
                return (
                    false,
                    "Rekor dsse payloadHash does not match bundle dsseEnvelope payload."
                        .to_string(),
                );
            }
            (
                true,
                "Rekor dsse entry bound to bundle leaf cert, signature, and payloadHash."
                    .to_string(),
            )
        }
        "intoto" => {
            let Some(dsse) = bundle.get("dsseEnvelope") else {
                return (
                    false,
                    "Rekor entry kind is 'intoto' but bundle lacks dsseEnvelope.".to_string(),
                );
            };
            let env_sig = spec
                .get("content")
                .and_then(|c| c.get("envelope"))
                .and_then(|e| e.get("signatures"))
                .and_then(Value::as_array)
                .and_then(|a| a.first());
            let Some(cert_bytes) = env_sig
                .and_then(|s| s.get("publicKey"))
                .and_then(Value::as_str)
                .and_then(decode_der_or_pem_cert)
            else {
                return (
                    false,
                    "Rekor intoto entry missing envelope publicKey.".to_string(),
                );
            };
            if !bool::from(cert_bytes.as_slice().ct_eq(leaf_der)) {
                return (
                    false,
                    "Rekor intoto publicKey does not match bundle leaf certificate.".to_string(),
                );
            }
            let rekor_sig = env_sig
                .and_then(|s| s.get("sig"))
                .and_then(Value::as_str)
                .and_then(|b| STANDARD.decode(b.trim()).ok())
                .unwrap_or_default();
            let bundle_sig = dsse
                .get("signatures")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|s| s.get("sig"))
                .and_then(Value::as_str)
                .and_then(|b| STANDARD.decode(b.trim()).ok())
                .unwrap_or_default();
            if rekor_sig.is_empty()
                || !bool::from(rekor_sig.as_slice().ct_eq(bundle_sig.as_slice()))
            {
                return (
                    false,
                    "Rekor intoto signature does not match bundle dsseEnvelope signature."
                        .to_string(),
                );
            }
            let payload_bytes = dsse
                .get("payload")
                .and_then(Value::as_str)
                .and_then(|b| STANDARD.decode(b.trim()).ok())
                .unwrap_or_default();
            let actual_payload_hash = hex::encode(Sha256::digest(&payload_bytes));
            let rekor_payload_hash = spec
                .get("content")
                .and_then(|c| c.get("payloadHash").or_else(|| c.get("hash")))
                .and_then(|h| h.get("value"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            if rekor_payload_hash.is_empty()
                || !bool::from(
                    rekor_payload_hash
                        .as_bytes()
                        .ct_eq(actual_payload_hash.as_bytes()),
                )
            {
                return (
                    false,
                    "Rekor intoto payloadHash missing or does not match bundle dsseEnvelope payload."
                        .to_string(),
                );
            }
            (
                true,
                "Rekor intoto entry bound to bundle leaf cert, DSSE signature, and payloadHash."
                    .to_string(),
            )
        }
        other => (
            false,
            format!(
                "Unsupported Rekor entry kind '{other}' (expected hashedrekord, dsse, or intoto)."
            ),
        ),
    }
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

    let signer_subject = extract_fulcio_signer_identity(&leaf_cert);
    let artifact_sha256_hex = hex::encode(Sha256::digest(artifact_bytes));

    // 1. Verify multi-hop cert chain leaf -> intermediate(s) -> root in local trusted_root.json.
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

    let bundle_intermediates = extract_bundle_intermediates(&bundle);
    let (chain_ok, chain_detail) = verify_cert_chain_multihop(
        &leaf_der,
        &leaf_cert,
        &bundle_intermediates,
        &ca_ders,
        check_time,
    );
    checks.push(CheckItem {
        name: "cert_chain".to_string(),
        passed: chain_ok,
        detail: chain_detail,
    });

    // 1b. Enforce CodeSigning Extended Key Usage on the signing leaf certificate.
    let eku_ok = leaf_cert.extensions().iter().any(|ext| {
        matches!(ext.parsed_extension(), ParsedExtension::ExtendedKeyUsage(eku) if eku.code_signing)
    });
    checks.push(CheckItem {
        name: "code_signing_eku".to_string(),
        passed: eku_ok,
        detail: if eku_ok {
            "Signing certificate includes CodeSigning Extended Key Usage.".to_string()
        } else {
            "Signing certificate is missing required CodeSigning Extended Key Usage.".to_string()
        },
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
                let body_bytes = entry
                    .get("canonicalizedBody")
                    .and_then(Value::as_str)
                    .and_then(|b| STANDARD.decode(b).ok())
                    .unwrap_or_default();
                let (bind_ok, bind_detail) = if body_bytes.is_empty() {
                    (
                        false,
                        "Rekor entry is missing canonicalizedBody.".to_string(),
                    )
                } else {
                    verify_rekor_body_binding(&body_bytes, &leaf_der, &bundle, &artifact_sha256_hex)
                };
                checks.push(CheckItem {
                    name: "rekor_body_binding".to_string(),
                    passed: bind_ok,
                    detail: bind_detail,
                });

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
                if !entry_authenticated || !bind_ok {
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

    let valid = chain_ok && eku_ok && digest_ok && sig_ok && tlog_ok;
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
