use crate::vault::restrict_file_owner_only;
use cael_core::storage::atomic_write_file;
use cael_core::util::{ensure_safe_dir, strip_bidi_controls};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType, PKCS_ECDSA_P256_SHA256, PKCS_ED25519,
};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::Path;
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

pub const MAX_CA_VALIDITY_DAYS: u32 = 3650;
pub const MAX_LEAF_VALIDITY_DAYS: u32 = 825;
pub const MAX_SANS: usize = 64;

#[derive(Debug, Clone, Deserialize)]
pub struct LocalCaRequest {
    pub mode: String,
    pub common_name: String,
    #[serde(default)]
    pub organization: String,
    #[serde(default)]
    pub sans: Vec<String>,
    pub ca_days: u32,
    pub leaf_days: u32,
    #[serde(default = "default_alg")]
    pub key_alg: String,
}

fn default_alg() -> String {
    "ecdsa_p256".to_string()
}

#[derive(Debug, Clone, Serialize)]
pub struct TrustInstructions {
    pub windows_install: String,
    pub windows_uninstall: String,
    pub linux_debian_install: String,
    pub linux_debian_uninstall: String,
    pub macos_install: String,
    pub macos_uninstall: String,
}

#[derive(Debug, Serialize)]
pub struct GeneratedBundleMeta {
    pub mode: String,
    pub common_name: String,
    pub key_alg: String,
    pub ca_cert_pem: String,
    pub leaf_cert_pem: Option<String>,
    pub fullchain_pem: Option<String>,
    pub has_private_keys: bool,
    pub instructions: TrustInstructions,
}

pub struct GeneratedBundleSecret {
    pub meta: GeneratedBundleMeta,
    pub ca_key_pem: Zeroizing<String>,
    pub leaf_key_pem: Option<Zeroizing<String>>,
}

fn validate_cn(cn: &str) -> Result<String, String> {
    let trimmed = strip_bidi_controls(cn.trim());
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("Common Name (CN) must be 1–128 characters.".to_string());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("Common Name (CN) cannot contain control characters.".to_string());
    }
    Ok(trimmed)
}

fn parse_sans(raw_sans: &[String]) -> Result<Vec<SanType>, String> {
    if raw_sans.len() > MAX_SANS {
        return Err(format!(
            "At most {MAX_SANS} Subject Alternative Names are supported."
        ));
    }
    let mut out = Vec::new();
    for raw in raw_sans {
        let s = strip_bidi_controls(raw.trim());
        if s.is_empty() {
            continue;
        }
        if s.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(format!("Invalid SAN entry '{s}'."));
        }
        let cleaned = s
            .strip_prefix("DNS:")
            .or_else(|| s.strip_prefix("dns:"))
            .unwrap_or(&s);
        if let Some(ip_str) = s.strip_prefix("IP:").or_else(|| s.strip_prefix("ip:")) {
            let ip: IpAddr = ip_str
                .parse()
                .map_err(|_| format!("Invalid IP SAN '{ip_str}'."))?;
            out.push(SanType::IpAddress(ip));
        } else if let Ok(ip) = cleaned.parse::<IpAddr>() {
            out.push(SanType::IpAddress(ip));
        } else {
            let ia5 = cleaned
                .try_into()
                .map_err(|_| format!("Invalid DNS SAN '{cleaned}'."))?;
            out.push(SanType::DnsName(ia5));
        }
    }
    Ok(out)
}

fn generate_key(key_alg: &str) -> Result<(KeyPair, &'static str), String> {
    match key_alg {
        "ed25519" => KeyPair::generate_for(&PKCS_ED25519)
            .map(|k| (k, "ed25519"))
            .map_err(|e| format!("Ed25519 key generation failed: {e}")),
        "ecdsa_p256" | "" => KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map(|k| (k, "ecdsa_p256"))
            .map_err(|e| format!("ECDSA P-256 key generation failed: {e}")),
        _ => Err("Unsupported key algorithm (choose ecdsa_p256 or ed25519).".to_string()),
    }
}

fn make_instructions(filename: &str, cn: &str) -> TrustInstructions {
    let safe_file = strip_bidi_controls(filename);
    let safe_cn = strip_bidi_controls(cn).replace('"', "");
    TrustInstructions {
        windows_install: format!("certutil -addstore -user Root \"{safe_file}\""),
        windows_uninstall: format!("certutil -delstore -user Root \"{safe_cn}\""),
        linux_debian_install: format!(
            "sudo cp \"{safe_file}\" /usr/local/share/ca-certificates/ && sudo update-ca-certificates"
        ),
        linux_debian_uninstall: format!(
            "sudo rm \"/usr/local/share/ca-certificates/{safe_file}\" && sudo update-ca-certificates --fresh"
        ),
        macos_install: format!(
            "security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db \"{safe_file}\""
        ),
        macos_uninstall: format!(
            "security delete-certificate -c \"{safe_cn}\" ~/Library/Keychains/login.keychain-db"
        ),
    }
}

pub fn generate_local_ca_bundle(req: &LocalCaRequest) -> Result<GeneratedBundleSecret, String> {
    let cn = validate_cn(&req.common_name)?;
    let org = strip_bidi_controls(req.organization.trim());
    let ca_days = req.ca_days.clamp(1, MAX_CA_VALIDITY_DAYS);
    let leaf_days = req.leaf_days.clamp(1, MAX_LEAF_VALIDITY_DAYS);
    let sans = parse_sans(&req.sans)?;
    let now = OffsetDateTime::now_utc();

    let (ca_key, alg_label) = generate_key(&req.key_alg)?;
    let mut ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    let ca_cn = if req.mode == "self_signed" {
        cn.clone()
    } else {
        format!("{cn} Local Root CA")
    };
    ca_dn.push(DnType::CommonName, &ca_cn);
    if !org.is_empty() {
        ca_dn.push(DnType::OrganizationName, &org);
    }
    ca_params.distinguished_name = ca_dn;
    ca_params.not_before = now - Duration::minutes(5);

    if req.mode == "self_signed" {
        ca_params.is_ca = IsCa::NoCa;
        ca_params.not_after = now + Duration::days(i64::from(leaf_days));
        ca_params.subject_alt_names = if sans.is_empty() {
            vec![SanType::DnsName("localhost".try_into().unwrap())]
        } else {
            sans
        };
        ca_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        ca_params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let cert = ca_params
            .self_signed(&ca_key)
            .map_err(|e| format!("Self-signed certificate generation failed: {e}"))?;
        let ca_cert_pem = cert.pem();
        let ca_key_pem = Zeroizing::new(ca_key.serialize_pem());
        return Ok(GeneratedBundleSecret {
            meta: GeneratedBundleMeta {
                mode: "self_signed".to_string(),
                common_name: cn.clone(),
                key_alg: alg_label.to_string(),
                ca_cert_pem,
                leaf_cert_pem: None,
                fullchain_pem: None,
                has_private_keys: true,
                instructions: make_instructions("caelcert-dev.crt", &ca_cn),
            },
            ca_key_pem,
            leaf_key_pem: None,
        });
    }

    if req.mode != "root_and_leaf" {
        return Err("Mode must be 'root_and_leaf' or 'self_signed'.".to_string());
    }

    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.not_after = now + Duration::days(i64::from(ca_days));
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|e| format!("Root CA generation failed: {e}"))?;
    let ca_cert_pem = ca_cert.pem();
    let ca_key_pem = Zeroizing::new(ca_key.serialize_pem());

    let (leaf_key, _) = generate_key(alg_label)?;
    let mut leaf_params = CertificateParams::default();
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, &cn);
    if !org.is_empty() {
        leaf_dn.push(DnType::OrganizationName, &org);
    }
    leaf_params.distinguished_name = leaf_dn;
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.not_before = now - Duration::minutes(5);
    leaf_params.not_after = now + Duration::days(i64::from(leaf_days));
    leaf_params.subject_alt_names = if sans.is_empty() {
        vec![SanType::DnsName("localhost".try_into().unwrap())]
    } else {
        sans
    };
    leaf_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    leaf_params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];

    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .map_err(|e| format!("Leaf certificate signing failed: {e}"))?;
    let leaf_cert_pem = leaf_cert.pem();
    let fullchain_pem = format!("{leaf_cert_pem}{ca_cert_pem}");
    let leaf_key_pem = Zeroizing::new(leaf_key.serialize_pem());

    Ok(GeneratedBundleSecret {
        meta: GeneratedBundleMeta {
            mode: "root_and_leaf".to_string(),
            common_name: cn.clone(),
            key_alg: alg_label.to_string(),
            ca_cert_pem,
            leaf_cert_pem: Some(leaf_cert_pem),
            fullchain_pem: Some(fullchain_pem),
            has_private_keys: true,
            instructions: make_instructions("caelcert-root-ca.crt", &ca_cn),
        },
        ca_key_pem,
        leaf_key_pem: Some(leaf_key_pem),
    })
}

pub fn export_bundle_to_dir(
    dir: &Path,
    bundle: &GeneratedBundleSecret,
) -> Result<Vec<String>, String> {
    ensure_safe_dir(dir)?;
    let canon_dir = cael_core::util::canonical_local_path(dir)
        .map_err(|_| "Invalid export directory.".to_string())?;
    let max = 1024 * 1024u64;
    let mut written = Vec::new();

    if bundle.meta.mode == "self_signed" {
        let cert_path = canon_dir.join("caelcert-dev.crt");
        let key_path = canon_dir.join("caelcert-dev.key");
        atomic_write_file(
            &cert_path,
            Some(&canon_dir),
            bundle.meta.ca_cert_pem.as_bytes(),
            max,
        )
        .map_err(|e| format!("Failed writing certificate: {e}"))?;
        let kp = atomic_write_file(
            &key_path,
            Some(&canon_dir),
            bundle.ca_key_pem.as_bytes(),
            max,
        )
        .map_err(|e| format!("Failed writing private key: {e}"))?;
        restrict_file_owner_only(&kp);
        written.push("caelcert-dev.crt".to_string());
        written.push("caelcert-dev.key".to_string());
        return Ok(written);
    }

    let ca_cert = canon_dir.join("caelcert-root-ca.crt");
    let ca_key = canon_dir.join("caelcert-root-ca.key");
    atomic_write_file(
        &ca_cert,
        Some(&canon_dir),
        bundle.meta.ca_cert_pem.as_bytes(),
        max,
    )
    .map_err(|e| format!("Failed writing CA cert: {e}"))?;
    let ck = atomic_write_file(&ca_key, Some(&canon_dir), bundle.ca_key_pem.as_bytes(), max)
        .map_err(|e| format!("Failed writing CA key: {e}"))?;
    restrict_file_owner_only(&ck);
    written.push("caelcert-root-ca.crt".to_string());
    written.push("caelcert-root-ca.key".to_string());

    if let (Some(leaf_pem), Some(chain_pem), Some(leaf_key_pem)) = (
        &bundle.meta.leaf_cert_pem,
        &bundle.meta.fullchain_pem,
        &bundle.leaf_key_pem,
    ) {
        let lc = canon_dir.join("caelcert-leaf.crt");
        let fc = canon_dir.join("caelcert-fullchain.pem");
        let lk = canon_dir.join("caelcert-leaf.key");
        atomic_write_file(&lc, Some(&canon_dir), leaf_pem.as_bytes(), max)
            .map_err(|e| format!("Failed writing leaf cert: {e}"))?;
        atomic_write_file(&fc, Some(&canon_dir), chain_pem.as_bytes(), max)
            .map_err(|e| format!("Failed writing fullchain: {e}"))?;
        let lkp = atomic_write_file(&lk, Some(&canon_dir), leaf_key_pem.as_bytes(), max)
            .map_err(|e| format!("Failed writing leaf key: {e}"))?;
        restrict_file_owner_only(&lkp);
        written.push("caelcert-leaf.crt".to_string());
        written.push("caelcert-fullchain.pem".to_string());
        written.push("caelcert-leaf.key".to_string());
    }
    Ok(written)
}
