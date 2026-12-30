use ::time::format_description::well_known::Rfc3339;
use ::time::OffsetDateTime;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use cael_core::storage::read_bytes_capped;
use cael_core::util::strip_bidi_controls;
use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12ImportPolicy, Pkcs12Limits};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::Path;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::*;
use zeroize::Zeroizing;

pub const MAX_CERT_INPUT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CERTS_IN_BUNDLE: usize = 64;
pub const MAX_P12_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct CertInfo {
    pub index: usize,
    pub label: String,
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub version: u32,
    pub not_before: String,
    pub not_after: String,
    pub not_before_epoch: i64,
    pub not_after_epoch: i64,
    pub days_remaining: i64,
    pub expiry_status: String,
    pub is_ca: bool,
    pub is_self_signed: bool,
    pub signature_algorithm: String,
    pub public_key_algorithm: String,
    pub public_key_bits: Option<usize>,
    pub quantum_status: String,
    pub sha256_fingerprint: String,
    pub subject_key_id: Option<String>,
    pub authority_key_id: Option<String>,
    pub sans: Vec<String>,
    pub key_usage: Vec<String>,
    pub extended_key_usage: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CsrInfo {
    pub subject: String,
    pub public_key_algorithm: String,
    pub public_key_bits: Option<usize>,
    pub signature_algorithm: String,
    pub signature_valid: bool,
    pub quantum_status: String,
    pub sans: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChainLink {
    pub cert_index: usize,
    pub role: String,
    pub subject: String,
    pub issued_by_index: Option<usize>,
    pub signature_verified: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InspectionReport {
    pub format: String,
    pub certificates: Vec<CertInfo>,
    pub csrs: Vec<CsrInfo>,
    pub chain: Vec<ChainLink>,
    pub has_private_key: bool,
    pub private_key_labels: Vec<String>,
    pub warnings: Vec<String>,
}

fn format_epoch(ts: i64) -> String {
    OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|dt| dt.format(&Rfc3339).ok())
        .unwrap_or_else(|| ts.to_string())
}

fn pqc_oid_name(oid_str: &str) -> Option<&'static str> {
    match oid_str {
        "2.16.840.1.101.3.4.3.17" => Some("ML-DSA-44"),
        "2.16.840.1.101.3.4.3.18" => Some("ML-DSA-65"),
        "2.16.840.1.101.3.4.3.19" => Some("ML-DSA-87"),
        "2.16.840.1.101.3.4.3.20" => Some("SLH-DSA-SHA2-128s"),
        "2.16.840.1.101.3.4.3.21" => Some("SLH-DSA-SHA2-128f"),
        "2.16.840.1.101.3.4.3.22" => Some("SLH-DSA-SHA2-192s"),
        "2.16.840.1.101.3.4.3.23" => Some("SLH-DSA-SHA2-192f"),
        "2.16.840.1.101.3.4.3.24" => Some("SLH-DSA-SHA2-256s"),
        "2.16.840.1.101.3.4.3.25" => Some("SLH-DSA-SHA2-256f"),
        "2.16.840.1.101.3.4.3.26" => Some("SLH-DSA-SHAKE-128s"),
        "2.16.840.1.101.3.4.3.27" => Some("SLH-DSA-SHAKE-128f"),
        "2.16.840.1.101.3.4.3.28" => Some("SLH-DSA-SHAKE-192s"),
        "2.16.840.1.101.3.4.3.29" => Some("SLH-DSA-SHAKE-192f"),
        "2.16.840.1.101.3.4.3.30" => Some("SLH-DSA-SHAKE-256s"),
        "2.16.840.1.101.3.4.3.31" => Some("SLH-DSA-SHAKE-256f"),
        "2.16.840.1.101.3.4.4.1" => Some("ML-KEM-512"),
        "2.16.840.1.101.3.4.4.2" => Some("ML-KEM-768"),
        "2.16.840.1.101.3.4.4.3" => Some("ML-KEM-1024"),
        _ => None,
    }
}

fn classify_sig_alg(oid_str: &str) -> (String, Option<&'static str>) {
    if let Some(pqc) = pqc_oid_name(oid_str) {
        return (pqc.to_string(), None);
    }
    match oid_str {
        "1.2.840.113549.1.1.4" => (
            "md5WithRSAEncryption".to_string(),
            Some("Weak signature algorithm: MD5 is cryptographically broken."),
        ),
        "1.2.840.113549.1.1.5" => (
            "sha1WithRSAEncryption".to_string(),
            Some("Weak signature algorithm: SHA-1 is deprecated and unsafe."),
        ),
        "1.2.840.10045.4.1" => (
            "ecdsa-with-SHA1".to_string(),
            Some("Weak signature algorithm: SHA-1 is deprecated and unsafe."),
        ),
        "1.2.840.10040.4.3" => (
            "dsa-with-sha1".to_string(),
            Some("Weak signature algorithm: DSA with SHA-1 is deprecated and unsafe."),
        ),
        "1.2.840.113549.1.1.11" => ("sha256WithRSAEncryption".to_string(), None),
        "1.2.840.113549.1.1.12" => ("sha384WithRSAEncryption".to_string(), None),
        "1.2.840.113549.1.1.13" => ("sha512WithRSAEncryption".to_string(), None),
        "1.2.840.113549.1.1.10" => ("RSASSA-PSS".to_string(), None),
        "1.2.840.10045.4.3.2" => ("ecdsa-with-SHA256".to_string(), None),
        "1.2.840.10045.4.3.3" => ("ecdsa-with-SHA384".to_string(), None),
        "1.2.840.10045.4.3.4" => ("ecdsa-with-SHA512".to_string(), None),
        "1.3.101.112" => ("Ed25519".to_string(), None),
        "1.3.101.113" => ("Ed448".to_string(), None),
        other => (other.to_string(), None),
    }
}

fn inspect_spki(spki: &SubjectPublicKeyInfo<'_>) -> (String, Option<usize>, Option<String>) {
    let alg_oid = spki.algorithm.algorithm.to_id_string();
    match spki.parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(rsa)) => {
            let bits = rsa.key_size();
            let warn = if bits < 2048 {
                Some(format!(
                    "Weak RSA key size ({bits} bits); minimum recommended is 2048 bits."
                ))
            } else {
                None
            };
            ("RSA".to_string(), Some(bits), warn)
        }
        Ok(x509_parser::public_key::PublicKey::EC(ec)) => {
            let bits = ec.key_size();
            let warn = if bits < 256 {
                Some(format!(
                    "Weak EC key size ({bits} bits); minimum recommended is 256 bits."
                ))
            } else {
                None
            };
            ("EC".to_string(), Some(bits), warn)
        }
        Ok(x509_parser::public_key::PublicKey::DSA(dsa)) => (
            "DSA".to_string(),
            Some(dsa.len().saturating_mul(8)),
            Some("Legacy DSA public key; prefer Ed25519, ECDSA P-256+, or RSA-2048+.".to_string()),
        ),
        Ok(x509_parser::public_key::PublicKey::Unknown(_)) | Ok(_) | Err(_) => {
            if let Some(pqc) = pqc_oid_name(&alg_oid) {
                return (pqc.to_string(), None, None);
            }
            match alg_oid.as_str() {
                "1.3.101.112" => ("Ed25519".to_string(), Some(256), None),
                "1.3.101.113" => ("Ed448".to_string(), Some(448), None),
                other => (other.to_string(), None, None),
            }
        }
    }
}

fn format_general_name(name: &GeneralName<'_>) -> String {
    match name {
        GeneralName::DNSName(d) => format!("DNS:{}", strip_bidi_controls(d)),
        GeneralName::URI(u) => format!("URI:{}", strip_bidi_controls(u)),
        GeneralName::RFC822Name(e) => format!("email:{}", strip_bidi_controls(e)),
        GeneralName::IPAddress(bytes) => match bytes.len() {
            4 => format!("IP:{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]),
            16 => {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(bytes);
                format!("IP:{}", std::net::Ipv6Addr::from(arr))
            }
            _ => format!("IP:{}", hex::encode(bytes)),
        },
        GeneralName::DirectoryName(dn) => {
            format!("DirName:{}", strip_bidi_controls(&dn.to_string()))
        }
        _ => "OtherName".to_string(),
    }
}

fn build_cert_info(
    index: usize,
    label: String,
    der: &[u8],
    now_epoch: i64,
) -> Result<CertInfo, String> {
    if der.len() > MAX_CERT_INPUT_BYTES {
        return Err("Certificate DER exceeds maximum size.".to_string());
    }
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|e| format!("Malformed X.509 certificate ASN.1/DER: {e}"))?;

    let subject = strip_bidi_controls(&cert.subject().to_string());
    let issuer = strip_bidi_controls(&cert.issuer().to_string());
    let is_self_signed = cert.subject() == cert.issuer();
    let serial_hex = cert.raw_serial_as_string();
    let version = cert.version().0.saturating_add(1);

    let nb = cert.validity().not_before.timestamp();
    let na = cert.validity().not_after.timestamp();
    let days_remaining = (na - now_epoch) / 86_400;
    let expiry_status = if now_epoch < nb {
        "not_yet_valid"
    } else if now_epoch > na {
        "expired"
    } else if days_remaining <= 30 {
        "expiring_soon"
    } else {
        "valid"
    }
    .to_string();

    let mut warnings = Vec::new();
    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let spki_oid = cert.public_key().algorithm.algorithm.to_id_string();
    let quantum_status = if pqc_oid_name(&sig_oid).is_some() || pqc_oid_name(&spki_oid).is_some() {
        "post_quantum"
    } else {
        "classical"
    }
    .to_string();
    let (sig_alg, sig_warn) = classify_sig_alg(&sig_oid);
    if let Some(w) = sig_warn {
        warnings.push(w.to_string());
    }
    let (pk_alg, pk_bits, pk_warn) = inspect_spki(cert.public_key());
    if let Some(w) = pk_warn {
        warnings.push(w);
    }

    let mut is_ca = false;
    let mut sans = Vec::new();
    let mut key_usage = Vec::new();
    let mut extended_key_usage = Vec::new();
    let mut subject_key_id = None;
    let mut authority_key_id = None;

    for ext in cert.extensions() {
        match ext.parsed_extension() {
            ParsedExtension::BasicConstraints(bc) => {
                is_ca = bc.ca;
            }
            ParsedExtension::SubjectAlternativeName(san) => {
                for name in san.general_names.iter().take(128) {
                    sans.push(format_general_name(name));
                }
            }
            ParsedExtension::KeyUsage(ku) => {
                if ku.digital_signature() {
                    key_usage.push("Digital Signature".to_string());
                }
                if ku.non_repudiation() {
                    key_usage.push("Non Repudiation".to_string());
                }
                if ku.key_encipherment() {
                    key_usage.push("Key Encipherment".to_string());
                }
                if ku.data_encipherment() {
                    key_usage.push("Data Encipherment".to_string());
                }
                if ku.key_agreement() {
                    key_usage.push("Key Agreement".to_string());
                }
                if ku.key_cert_sign() {
                    key_usage.push("Certificate Sign".to_string());
                }
                if ku.crl_sign() {
                    key_usage.push("CRL Sign".to_string());
                }
            }
            ParsedExtension::ExtendedKeyUsage(eku) => {
                if eku.server_auth {
                    extended_key_usage.push("Server Auth".to_string());
                }
                if eku.client_auth {
                    extended_key_usage.push("Client Auth".to_string());
                }
                if eku.code_signing {
                    extended_key_usage.push("Code Signing".to_string());
                }
                if eku.email_protection {
                    extended_key_usage.push("Email Protection".to_string());
                }
                if eku.time_stamping {
                    extended_key_usage.push("Time Stamping".to_string());
                }
                if eku.ocsp_signing {
                    extended_key_usage.push("OCSP Signing".to_string());
                }
            }
            ParsedExtension::SubjectKeyIdentifier(ski) => {
                subject_key_id = Some(hex::encode(ski.0));
            }
            ParsedExtension::AuthorityKeyIdentifier(aki) => {
                if let Some(id) = aki.key_identifier.as_ref() {
                    authority_key_id = Some(hex::encode(id.0));
                }
            }
            _ => {}
        }
    }

    if expiry_status == "expired" {
        warnings.push("Certificate has expired.".to_string());
    } else if expiry_status == "not_yet_valid" {
        warnings.push("Certificate is not yet valid.".to_string());
    } else if expiry_status == "expiring_soon" {
        warnings.push(format!("Certificate expires in {days_remaining} day(s)."));
    }
    if !is_ca && is_self_signed {
        warnings.push("Self-signed leaf certificate (not issued by a CA).".to_string());
    }
    let validity_days = (na - nb) / 86_400;
    if !is_ca && validity_days > 398 {
        warnings.push(format!(
            "Leaf validity ({validity_days} days) exceeds the 398-day public TLS guideline."
        ));
    }

    let fp = Sha256::digest(der);
    let sha256_fingerprint = fp
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");

    Ok(CertInfo {
        index,
        label,
        subject,
        issuer,
        serial_hex,
        version,
        not_before: format_epoch(nb),
        not_after: format_epoch(na),
        not_before_epoch: nb,
        not_after_epoch: na,
        days_remaining,
        expiry_status,
        is_ca,
        is_self_signed,
        signature_algorithm: sig_alg,
        public_key_algorithm: pk_alg,
        public_key_bits: pk_bits,
        quantum_status,
        sha256_fingerprint,
        subject_key_id,
        authority_key_id,
        sans,
        key_usage,
        extended_key_usage,
        warnings,
    })
}

fn build_csr_info(der: &[u8]) -> Result<CsrInfo, String> {
    let (_, csr) = X509CertificationRequest::from_der(der)
        .map_err(|e| format!("Malformed CSR ASN.1/DER: {e}"))?;
    let info = &csr.certification_request_info;
    let subject = strip_bidi_controls(&info.subject.to_string());
    let sig_oid = csr.signature_algorithm.algorithm.to_id_string();
    let spki_oid = info.subject_pki.algorithm.algorithm.to_id_string();
    let quantum_status = if pqc_oid_name(&sig_oid).is_some() || pqc_oid_name(&spki_oid).is_some() {
        "post_quantum"
    } else {
        "classical"
    }
    .to_string();
    let (pk_alg, pk_bits, pk_warn) = inspect_spki(&info.subject_pki);
    let (sig_alg, sig_warn) = classify_sig_alg(&sig_oid);
    let signature_valid = csr.verify_signature().is_ok();

    let mut warnings = Vec::new();
    if let Some(w) = sig_warn {
        warnings.push(w.to_string());
    }
    if let Some(w) = pk_warn {
        warnings.push(w);
    }
    if !signature_valid {
        warnings.push("CSR self-signature verification FAILED.".to_string());
    }

    let mut sans = Vec::new();
    if let Some(exts) = csr.requested_extensions() {
        for ext in exts {
            if let ParsedExtension::SubjectAlternativeName(san) = ext {
                for name in san.general_names.iter().take(128) {
                    sans.push(format_general_name(name));
                }
            }
        }
    }

    Ok(CsrInfo {
        subject,
        public_key_algorithm: pk_alg,
        public_key_bits: pk_bits,
        signature_algorithm: sig_alg,
        signature_valid,
        quantum_status,
        sans,
        warnings,
    })
}

fn verify_cert_der_sig(child_der: &[u8], issuer_der: &[u8]) -> bool {
    let (Ok((_, child)), Ok((_, issuer))) = (
        X509Certificate::from_der(child_der),
        X509Certificate::from_der(issuer_der),
    ) else {
        return false;
    };
    child.verify_signature(Some(issuer.public_key())).is_ok()
}

fn build_chain_order(
    certs: &[CertInfo],
    cert_ders: &[Vec<u8>],
    global_warnings: &mut Vec<String>,
) -> Vec<ChainLink> {
    let mut issued_by: Vec<Option<usize>> = vec![None; certs.len()];
    let mut sig_verified: Vec<Option<bool>> = vec![None; certs.len()];
    let mut is_issuer_of_any = vec![false; certs.len()];

    for (i, child) in certs.iter().enumerate() {
        if child.is_self_signed {
            if let Some(der) = cert_ders.get(i) {
                let ok = verify_cert_der_sig(der, der);
                sig_verified[i] = Some(ok);
                if !ok {
                    global_warnings.push(format!(
                        "Self-signed certificate '{}' failed self-signature verification.",
                        child.subject
                    ));
                }
            }
            continue;
        }
        let mut fallback_cand: Option<usize> = None;
        for (j, cand) in certs.iter().enumerate() {
            if i == j {
                continue;
            }
            let dn_match = child.issuer == cand.subject;
            let aki_match = match (&child.authority_key_id, &cand.subject_key_id) {
                (Some(aki), Some(ski)) => aki == ski,
                _ => true,
            };
            if dn_match && aki_match {
                let sig_ok = match (cert_ders.get(i), cert_ders.get(j)) {
                    (Some(cd), Some(id)) => verify_cert_der_sig(cd, id),
                    _ => false,
                };
                if sig_ok {
                    issued_by[i] = Some(j);
                    sig_verified[i] = Some(true);
                    is_issuer_of_any[j] = true;
                    fallback_cand = None;
                    break;
                }
                if fallback_cand.is_none() {
                    fallback_cand = Some(j);
                }
            }
        }
        if issued_by[i].is_none() {
            if let Some(j) = fallback_cand {
                issued_by[i] = Some(j);
                sig_verified[i] = Some(false);
                is_issuer_of_any[j] = true;
                global_warnings.push(format!(
                    "Chain signature FAILED: '{}' matched DN/AKI of '{}' but signature verification failed.",
                    child.subject, certs[j].subject
                ));
            }
        }
    }

    let mut order = Vec::with_capacity(certs.len());
    let mut visited = HashSet::new();

    // Start from leaves (not an issuer of any other cert).
    for (i, &is_issuer) in is_issuer_of_any.iter().enumerate() {
        if !is_issuer {
            let mut cur = Some(i);
            let mut hops = 0usize;
            while let Some(idx) = cur {
                if !visited.insert(idx) {
                    global_warnings.push("Certificate chain contains a cycle.".to_string());
                    break;
                }
                let role = if certs[idx].is_self_signed && certs[idx].is_ca {
                    "root"
                } else if certs[idx].is_ca {
                    "intermediate"
                } else {
                    "leaf"
                }
                .to_string();
                order.push(ChainLink {
                    cert_index: idx,
                    role,
                    subject: certs[idx].subject.clone(),
                    issued_by_index: issued_by[idx],
                    signature_verified: sig_verified[idx],
                });
                if issued_by[idx].is_none() && !certs[idx].is_self_signed && certs.len() > 1 {
                    global_warnings.push(format!(
                        "Chain link '{}' is missing its issuer certificate.",
                        certs[idx].subject
                    ));
                }
                cur = issued_by[idx];
                hops += 1;
                if hops > MAX_CERTS_IN_BUNDLE {
                    break;
                }
            }
        }
    }

    // Include any isolated/cyclic certs not yet emitted.
    for (i, c) in certs.iter().enumerate() {
        if visited.insert(i) {
            let role = if c.is_self_signed && c.is_ca {
                "root"
            } else if c.is_ca {
                "intermediate"
            } else {
                "leaf"
            }
            .to_string();
            order.push(ChainLink {
                cert_index: i,
                role,
                subject: c.subject.clone(),
                issued_by_index: issued_by[i],
                signature_verified: sig_verified[i],
            });
        }
    }

    order
}

pub fn inspect_input_bytes(bytes: &[u8], now_epoch: i64) -> Result<InspectionReport, String> {
    if bytes.is_empty() {
        return Err("Input is empty.".to_string());
    }
    if bytes.len() > MAX_CERT_INPUT_BYTES {
        return Err(format!(
            "Input exceeds maximum certificate size ({MAX_CERT_INPUT_BYTES} bytes)."
        ));
    }

    let mut certificates = Vec::new();
    let mut cert_ders: Vec<Vec<u8>> = Vec::new();
    let mut csrs = Vec::new();
    let mut warnings = Vec::new();
    let mut has_private_key = false;
    let mut private_key_labels = Vec::new();

    if let Ok(text) = std::str::from_utf8(bytes) {
        if text.contains("-----BEGIN ") {
            let mut block_count = 0usize;
            for item in Pem::iter_from_buffer(bytes) {
                block_count += 1;
                if block_count > MAX_CERTS_IN_BUNDLE {
                    warnings.push(format!(
                        "Bundle exceeded {MAX_CERTS_IN_BUNDLE} PEM blocks; remaining blocks were skipped."
                    ));
                    break;
                }
                let pem = item.map_err(|e| format!("Malformed PEM block: {e}"))?;
                let label = pem.label.to_ascii_uppercase();
                if label.contains("PRIVATE KEY") {
                    has_private_key = true;
                    private_key_labels.push(strip_bidi_controls(&pem.label));
                    warnings.push("Input contains a private key block; contents are intentionally not displayed.".to_string());
                    continue;
                }
                if label.contains("CERTIFICATE REQUEST") {
                    csrs.push(build_csr_info(&pem.contents)?);
                    continue;
                }
                if label == "CERTIFICATE"
                    || label == "X509 CERTIFICATE"
                    || label == "TRUSTED CERTIFICATE"
                {
                    let info = build_cert_info(
                        certificates.len(),
                        strip_bidi_controls(&pem.label),
                        &pem.contents,
                        now_epoch,
                    )?;
                    certificates.push(info);
                    cert_ders.push(pem.contents.to_vec());
                } else {
                    warnings.push(format!(
                        "Skipped unsupported PEM block '{}'.",
                        strip_bidi_controls(&pem.label)
                    ));
                }
            }
            if certificates.is_empty() && csrs.is_empty() && !has_private_key {
                return Err("No supported certificate or CSR PEM blocks found.".to_string());
            }
            let chain = build_chain_order(&certificates, &cert_ders, &mut warnings);
            return Ok(InspectionReport {
                format: "PEM".to_string(),
                certificates,
                csrs,
                chain,
                has_private_key,
                private_key_labels,
                warnings,
            });
        }

        // Try raw single-line Base64 DER fallback for pasted blobs.
        let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if compact.len() >= 16
            && compact
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        {
            if let Ok(der) = STANDARD.decode(&compact) {
                if let Ok(info) = build_cert_info(0, "Base64 DER".to_string(), &der, now_epoch) {
                    certificates.push(info);
                    cert_ders.push(der);
                    let chain = build_chain_order(&certificates, &cert_ders, &mut warnings);
                    return Ok(InspectionReport {
                        format: "DER (Base64)".to_string(),
                        certificates,
                        csrs,
                        chain,
                        has_private_key: false,
                        private_key_labels: Vec::new(),
                        warnings,
                    });
                }
                if let Ok(csr) = build_csr_info(&der) {
                    csrs.push(csr);
                    return Ok(InspectionReport {
                        format: "CSR (Base64 DER)".to_string(),
                        certificates,
                        csrs,
                        chain: Vec::new(),
                        has_private_key: false,
                        private_key_labels: Vec::new(),
                        warnings,
                    });
                }
            }
        }
    }

    // Raw binary DER certificate or CSR.
    if let Ok(info) = build_cert_info(0, "DER Certificate".to_string(), bytes, now_epoch) {
        certificates.push(info);
        cert_ders.push(bytes.to_vec());
        let chain = build_chain_order(&certificates, &cert_ders, &mut warnings);
        return Ok(InspectionReport {
            format: "DER".to_string(),
            certificates,
            csrs,
            chain,
            has_private_key: false,
            private_key_labels: Vec::new(),
            warnings,
        });
    }
    if let Ok(csr) = build_csr_info(bytes) {
        csrs.push(csr);
        return Ok(InspectionReport {
            format: "CSR (DER)".to_string(),
            certificates,
            csrs,
            chain: Vec::new(),
            has_private_key: false,
            private_key_labels: Vec::new(),
            warnings,
        });
    }

    Err("Input is not a valid PEM, DER X.509 certificate, or PKCS#10 CSR.".to_string())
}

pub fn inspect_pkcs12_bytes(
    bytes: &[u8],
    password: &Zeroizing<String>,
    now_epoch: i64,
) -> Result<InspectionReport, String> {
    if bytes.is_empty() {
        return Err("PKCS#12 file is empty.".to_string());
    }
    if bytes.len() as u64 > MAX_P12_BYTES {
        return Err(format!(
            "PKCS#12 file exceeds maximum size ({MAX_P12_BYTES} bytes)."
        ));
    }

    let limits = Pkcs12Limits::default().max_kdf_cost(1_000_000);
    let ks = KeyStore::from_pkcs12_with_limits(
        bytes,
        password.as_str(),
        Pkcs12ImportPolicy::Strict,
        &limits,
    )
    .map_err(|_| {
        "Could not open PKCS#12 archive (invalid password, corrupted file, or unsupported cipher)."
            .to_string()
    })?;

    let mut certificates = Vec::new();
    let mut cert_ders: Vec<Vec<u8>> = Vec::new();
    let mut warnings = Vec::new();
    let mut has_private_key = false;
    let mut private_key_labels = Vec::new();

    for (alias, entry) in ks.entries() {
        if certificates.len() >= MAX_CERTS_IN_BUNDLE {
            warnings.push(format!(
                "PKCS#12 archive exceeded {MAX_CERTS_IN_BUNDLE} certificates; truncated."
            ));
            break;
        }
        let safe_alias = strip_bidi_controls(alias);
        match entry {
            KeyStoreEntry::Certificate(cert) => {
                let info =
                    build_cert_info(certificates.len(), safe_alias, cert.as_der(), now_epoch)?;
                certificates.push(info);
                cert_ders.push(cert.as_der().to_vec());
            }
            KeyStoreEntry::PrivateKeyChain(chain) => {
                has_private_key = true;
                private_key_labels.push(safe_alias.clone());
                for (i, cert) in chain.certs().iter().enumerate() {
                    if certificates.len() >= MAX_CERTS_IN_BUNDLE {
                        break;
                    }
                    let info = build_cert_info(
                        certificates.len(),
                        format!("{safe_alias}[{i}]"),
                        cert.as_der(),
                        now_epoch,
                    )?;
                    certificates.push(info);
                    cert_ders.push(cert.as_der().to_vec());
                }
            }
            KeyStoreEntry::Secret(_) => {
                warnings.push(format!(
                    "Skipped secret bag '{safe_alias}' (not displayed)."
                ));
            }
        }
    }

    if certificates.is_empty() && !has_private_key {
        return Err("PKCS#12 archive contained no certificates or private keys.".to_string());
    }
    if has_private_key {
        warnings.push(
            "Archive contains private key material; key bytes are never displayed.".to_string(),
        );
    }
    let chain = build_chain_order(&certificates, &cert_ders, &mut warnings);
    Ok(InspectionReport {
        format: "PKCS#12 (.pfx/.p12)".to_string(),
        certificates,
        csrs: Vec::new(),
        chain,
        has_private_key,
        private_key_labels,
        warnings,
    })
}

pub fn inspect_cert_file(
    path: &Path,
    password: Option<&Zeroizing<String>>,
    now_epoch: i64,
) -> Result<InspectionReport, String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let (bytes, _fp) = read_bytes_capped(path, MAX_P12_BYTES)
        .map_err(|e| format!("Could not read certificate file: {e}"))?;
    if matches!(ext.as_str(), "pfx" | "p12") {
        let empty = Zeroizing::new(String::new());
        let pw = password.unwrap_or(&empty);
        inspect_pkcs12_bytes(&bytes, pw, now_epoch)
    } else {
        inspect_input_bytes(&bytes, now_epoch)
    }
}
