use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use caelcert::age_wb::{
    decrypt_bytes, encrypt_bytes, generate_age_keypair, generate_age_pq_keypair,
    validate_age_header_limits, MAX_AGE_RECIPIENTS,
};
use caelcert::cli::{list_profiles_with_vault, run_with_vault, RunOptions};
use caelcert::clipboard::{ClipboardBackend, SecretClipboard};
use caelcert::codecs::{run_codec, MAX_CODEC_INPUT_BYTES};
use caelcert::jwt::{decode_jwt, verify_jwt, JwtAlg};
use caelcert::local_ca::{generate_local_ca_bundle, LocalCaRequest};
use caelcert::sops::{
    create_new_session, open_sops_text, render_sops_encrypted, save_sops_file_atomic, SopsFormat,
};
use caelcert::ssh_audit::{
    audit_known_hosts_file, audit_known_hosts_text, audit_ssh_config_file, audit_ssh_config_text,
    classify_key_age,
};
use caelcert::vault::{parse_env_bytes, EnvVault, KeyStore, MIN_ARGON2_M_KIB};
use caelcert::verify::{verify_minisign, verify_sigstore_bundle, verify_sshsig};
use caelcert::x509::{inspect_input_bytes, inspect_pkcs12_bytes, MAX_CERT_INPUT_BYTES};
use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
use hmac::{Hmac, KeyInit, Mac};
use p12_keystore::{
    Certificate as P12Cert, KeyStore as P12KeyStore, KeyStoreEntry as P12Entry,
    PrivateKey as P12PrivKey, PrivateKeyChain as P12Chain,
};
use p256::ecdsa::{DerSignature as P256DerSig, Signature as P256Sig, SigningKey as P256SigningKey};
use p256::pkcs8::{
    EncodePrivateKey as P256EncodePrivateKey, EncodePublicKey as P256EncodePublicKey,
    LineEnding as Pkcs8LineEnding,
};
use p384::ecdsa::{Signature as P384Sig, SigningKey as P384SigningKey};
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rsa::sha2::{Digest, Sha256, Sha384, Sha512};
use rsa::traits::PublicKeyParts;
use rsa::PrivateKey as RsaPrivateKey;
use serde_json::json;
use ssh_key::private::{Ed25519Keypair, KeypairData};
use ssh_key::{HashAlg, LineEnding, PrivateKey as SshPrivateKey, SshSig};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use zeroize::Zeroizing;

// Official upstream vectors from minisign-verify-0.3.2
const MINISIGN_SLHDSA_PK: &str = "U0wBI0VniavN7yAhIiMkJSYnKCkqKywtLi+ZDOYph5KxKIRqjko6aJVM";
const MINISIGN_SLHDSA_SIG: &str = include_str!("vectors/slh-dsa-sha2-128s.minisig");
const MINISIGN_ED25519_PK: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
const MINISIGN_ED25519_PREHASHED_SIG: &str = "untrusted comment: signature from minisign secret key
RUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=
trusted comment: timestamp:1556193335\tfile:test
y/rUw2y8/hOUYjZU71eHp/Wo1KZ40fGy2VJEDl34XMJM+TX48Ss/17u3IvIfbVR1FkZZSNCisQbuQY+bHwhEBg==";
const MINISIGN_ED25519_LEGACY_SIG: &str = "untrusted comment: signature from minisign secret key
RWQf6LRCGA9i59SLOFxz6NxvASXDJeRtuZykwQepbDEGt87ig1BNpWaVWuNrm73YiIiJbq71Wi+dP9eKL8OC351vwIasSSbXxwA=
trusted comment: timestamp:1555779966\tfile:test
QtKMXWyYcwdpZAlPF7tE2ENJkRd1ujvKjlj1m9RtHTBnZPa5WKU5uWRs5GoP5M/VqE81QFuMKI5k/SfNQUaOAA==";

// --- Mock KeyStore & Clipboard ---

type KeyResult = Result<Option<Zeroizing<[u8; 32]>>, String>;

#[derive(Clone)]
struct MockKeyStore {
    key: Arc<Mutex<KeyResult>>,
}

impl KeyStore for MockKeyStore {
    fn get_master_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
        self.key.lock().unwrap().clone()
    }
    fn set_master_key(&self, key: &[u8; 32]) -> Result<(), String> {
        let mut guard = self.key.lock().unwrap();
        if let Err(ref e) = *guard {
            return Err(e.clone());
        }
        *guard = Ok(Some(Zeroizing::new(*key)));
        Ok(())
    }
}

#[derive(Default)]
struct MockClipboard {
    text: Mutex<Option<String>>,
    writes: Mutex<usize>,
    clears: Mutex<usize>,
}

impl ClipboardBackend for MockClipboard {
    fn write_secret(&self, text: &str) -> Result<(), String> {
        *self.text.lock().unwrap() = Some(text.to_string());
        *self.writes.lock().unwrap() += 1;
        Ok(())
    }
    fn read_text(&self) -> Result<Option<Zeroizing<String>>, String> {
        Ok(self.text.lock().unwrap().clone().map(Zeroizing::new))
    }
    fn clear(&self) -> Result<(), String> {
        *self.text.lock().unwrap() = None;
        *self.clears.lock().unwrap() += 1;
        Ok(())
    }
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

fn merkle_leaf_hash(body: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(body);
    h.finalize().into()
}

fn merkle_node_hash(left: &[u8], right: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_seq(items: &[&[u8]]) -> Vec<u8> {
    let mut inner = Vec::new();
    for item in items {
        inner.extend_from_slice(item);
    }
    der_tlv(0x30, &inner)
}

fn der_set(items: &[&[u8]]) -> Vec<u8> {
    let mut inner = Vec::new();
    for item in items {
        inner.extend_from_slice(item);
    }
    der_tlv(0x31, &inner)
}

fn der_rdn_cn(cn: &str) -> Vec<u8> {
    let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let val = der_tlv(0x0C, cn.as_bytes());
    let atv = der_seq(&[&oid_cn, &val]);
    let rdn = der_set(&[&atv]);
    der_seq(&[&rdn])
}

fn build_synthetic_pqc_x509_der(sig_oid_bytes: &[u8]) -> Vec<u8> {
    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02])); // v3
    let serial = der_tlv(0x02, &[0x01]);
    let sig_alg = der_seq(&[&der_tlv(0x06, sig_oid_bytes)]);
    let name = der_rdn_cn("pqc.example.test");
    let nb = der_tlv(0x17, b"260101000000Z");
    let na = der_tlv(0x17, b"270101000000Z");
    let validity = der_seq(&[&nb, &na]);
    let dummy_pk = der_tlv(0x03, &[0x00, 0xAA, 0xBB, 0xCC]);
    let spki = der_seq(&[&sig_alg, &dummy_pk]);
    let tbs = der_seq(&[&version, &serial, &sig_alg, &name, &validity, &name, &spki]);
    let sig_bits = der_tlv(0x03, &[0x00, 0x01, 0x02, 0x03]);
    der_seq(&[&tbs, &sig_alg, &sig_bits])
}

// --- X.509 & PKCS#12 ---

#[test]
fn test_x509_rejects_malformed_der_huge_pem_and_bad_p12() {
    let mut nested = Vec::new();
    for _ in 0..128 {
        nested.extend_from_slice(&[0x30, 0x80]);
    }
    assert!(inspect_input_bytes(&nested, 1_700_000_000).is_err());
    assert!(inspect_input_bytes(&[0x30, 0x05, 0x02, 0x01], 1_700_000_000).is_err());
    let huge = vec![b'A'; MAX_CERT_INPUT_BYTES + 10];
    assert!(inspect_input_bytes(&huge, 1_700_000_000).is_err());

    let pw = Zeroizing::new("TopSecretP12Password!@#".to_string());
    let err = inspect_pkcs12_bytes(b"not a real p12 archive", &pw, 1_700_000_000).unwrap_err();
    assert!(!err.contains("TopSecretP12Password"));
}

#[test]
fn test_x509_p12_csr_der_expired_forged_chain_and_pqc_oids() {
    let now = time::OffsetDateTime::now_utc();
    let now_ts = now.unix_timestamp();

    // 1. Valid CA + Leaf + PKCS#12 (right password opens, wrong fails with no leak)
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "Test Root CA");
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.not_before = now - time::Duration::minutes(5);
    ca_params.not_after = now + time::Duration::days(365);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut leaf_params = CertificateParams::new(vec!["p12.example.test".to_string()]).unwrap();
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, "p12.example.test");
    leaf_params.distinguished_name = leaf_dn;
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.not_before = now - time::Duration::minutes(5);
    leaf_params.not_after = now + time::Duration::days(60);
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_issuer).unwrap();

    let mut ks = P12KeyStore::new();
    let chain = P12Chain::new(
        b"test-local".to_vec(),
        P12PrivKey::from_der(leaf_key.serialized_der()).unwrap(),
        vec![
            P12Cert::from_der(leaf_cert.der().as_ref()).unwrap(),
            P12Cert::from_der(ca_cert.der().as_ref()).unwrap(),
        ],
    );
    ks.add_entry("svc", P12Entry::PrivateKeyChain(chain));
    let p12_bytes = ks.writer("GoodPass-42").write().unwrap();

    let ok_p12 = inspect_pkcs12_bytes(
        &p12_bytes,
        &Zeroizing::new("GoodPass-42".to_string()),
        now_ts,
    )
    .expect("valid p12 opens");
    assert!(ok_p12.has_private_key);
    assert_eq!(ok_p12.certificates.len(), 2);
    assert_eq!(ok_p12.chain[0].signature_verified, Some(true));
    assert_eq!(ok_p12.chain[1].signature_verified, Some(true));

    let bad_p12_err = inspect_pkcs12_bytes(
        &p12_bytes,
        &Zeroizing::new("WrongPass-99".to_string()),
        now_ts,
    )
    .unwrap_err();
    assert!(!bad_p12_err.contains("WrongPass-99"));

    // 2. Raw DER & Base64 DER inspection + expired cert warning
    let der_rep = inspect_input_bytes(leaf_cert.der().as_ref(), now_ts).unwrap();
    assert_eq!(der_rep.format, "DER");
    assert_eq!(der_rep.certificates[0].quantum_status, "classical");
    let b64_der = STANDARD.encode(leaf_cert.der().as_ref());
    let b64_rep = inspect_input_bytes(b64_der.as_bytes(), now_ts).unwrap();
    assert_eq!(b64_rep.format, "DER (Base64)");
    let future_ts = now_ts + 86_400 * 100;
    let exp_rep = inspect_input_bytes(leaf_cert.der().as_ref(), future_ts).unwrap();
    assert_eq!(exp_rep.certificates[0].expiry_status, "expired");
    assert!(exp_rep.certificates[0]
        .warnings
        .iter()
        .any(|w| w.contains("expired")));

    // 3. Valid CSR and tampered CSR
    let mut csr_params = CertificateParams::new(vec!["csr.example.test".to_string()]).unwrap();
    let mut csr_dn = DistinguishedName::new();
    csr_dn.push(DnType::CommonName, "csr.example.test");
    csr_params.distinguished_name = csr_dn;
    let csr = csr_params.serialize_request(&leaf_key).unwrap();
    let csr_ok = inspect_input_bytes(csr.pem().unwrap().as_bytes(), now_ts).unwrap();
    assert_eq!(csr_ok.csrs.len(), 1);
    assert!(csr_ok.csrs[0].signature_valid);

    let mut bad_csr_der = csr.der().to_vec();
    let last = bad_csr_der.len() - 1;
    bad_csr_der[last] ^= 0xFF;
    let csr_bad = inspect_input_bytes(&bad_csr_der, now_ts).unwrap();
    assert!(!csr_bad.csrs[0].signature_valid);

    // 4. Forged DN-match wrong signer must fail chain signature verification
    let fake_ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let fake_ca_cert = ca_params.self_signed(&fake_ca_key).unwrap();
    let forged_bundle = format!("{}\n{}", leaf_cert.pem(), fake_ca_cert.pem());
    let forged_rep = inspect_input_bytes(forged_bundle.as_bytes(), now_ts).unwrap();
    let leaf_link = forged_rep.chain.iter().find(|l| l.role == "leaf").unwrap();
    assert_eq!(leaf_link.signature_verified, Some(false));
    assert!(forged_rep
        .warnings
        .iter()
        .any(|w| w.contains("Chain signature FAILED")));

    // 5. NIST PQC OID classification (ML-DSA-65: 2.16.840.1.101.3.4.3.18)
    let ml_dsa_65_oid = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
    let pqc_der = build_synthetic_pqc_x509_der(&ml_dsa_65_oid);
    let pqc_rep = inspect_input_bytes(&pqc_der, 1_770_000_000).expect("parse synthetic PQC cert");
    assert_eq!(pqc_rep.certificates[0].signature_algorithm, "ML-DSA-65");
    assert_eq!(pqc_rep.certificates[0].public_key_algorithm, "ML-DSA-65");
    assert_eq!(pqc_rep.certificates[0].quantum_status, "post_quantum");
}

#[test]
fn test_local_ca_roundtrip_and_chain_order() {
    let bundle = generate_local_ca_bundle(&LocalCaRequest {
        mode: "root_and_leaf".to_string(),
        common_name: "dev.example.test".to_string(),
        organization: "CaelCert Tests".to_string(),
        sans: vec!["dev.example.test".to_string(), "127.0.0.1".to_string()],
        ca_days: 365,
        leaf_days: 90,
        key_alg: "ecdsa_p256".to_string(),
    })
    .expect("generate local CA bundle");

    let chain_pem = bundle.meta.fullchain_pem.as_deref().unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let report = inspect_input_bytes(chain_pem.as_bytes(), now).expect("inspect generated chain");
    assert_eq!(report.certificates.len(), 2);
    assert_eq!(report.chain.len(), 2);
    assert_eq!(report.chain[0].role, "leaf");
    assert_eq!(report.chain[0].signature_verified, Some(true));
    assert_eq!(report.chain[1].role, "root");
    assert_eq!(report.chain[1].signature_verified, Some(true));
    assert!(report.certificates[0]
        .sans
        .iter()
        .any(|s| s == "DNS:dev.example.test"));
    assert!(report.certificates[0]
        .sans
        .iter()
        .any(|s| s == "IP:127.0.0.1"));
}

// --- JWT / JWK ---

#[test]
fn test_jwt_all_algorithms_jwk_jwks_x509_and_attacks() {
    let now = 1_700_000_000;
    let payload_b64 = URL_SAFE_NO_PAD.encode(r#"{"sub":"alice","exp":1800000000}"#);

    let tamper = |tok: &str| -> String {
        let mut bytes = tok.as_bytes().to_vec();
        let idx = bytes.len() - 3;
        bytes[idx] = if bytes[idx] == b'A' { b'B' } else { b'A' };
        String::from_utf8(bytes).unwrap()
    };

    // 1. alg: none MUST always fail
    let none_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#);
    let none_tok = format!("{none_hdr}.{payload_b64}.");
    assert!(decode_jwt(&none_tok, now)
        .unwrap()
        .warnings
        .iter()
        .any(|w| w.contains("alg: none")));
    let ver = verify_jwt(&none_tok, "secret", &[JwtAlg::HS256], now);
    assert!(!ver.signature_valid);
    assert!(ver.error.unwrap().contains("none"));

    // 2. HS256/384/512 + JWK oct
    let secret = b"super-secret-symmetric-key-at-least-48-bytes-long!!";
    let secret_str = std::str::from_utf8(secret).unwrap();
    let oct_jwk = json!({ "kty": "oct", "k": URL_SAFE_NO_PAD.encode(secret) }).to_string();
    for (alg, wrong) in [
        (JwtAlg::HS256, JwtAlg::HS384),
        (JwtAlg::HS384, JwtAlg::HS512),
        (JwtAlg::HS512, JwtAlg::HS256),
    ] {
        let hdr = URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"{}","typ":"JWT"}}"#, alg.as_str()));
        let input = format!("{hdr}.{payload_b64}");
        let sig = match alg {
            JwtAlg::HS256 => {
                let mut m = Hmac::<Sha256>::new_from_slice(secret).unwrap();
                m.update(input.as_bytes());
                m.finalize().into_bytes().to_vec()
            }
            JwtAlg::HS384 => {
                let mut m = Hmac::<Sha384>::new_from_slice(secret).unwrap();
                m.update(input.as_bytes());
                m.finalize().into_bytes().to_vec()
            }
            JwtAlg::HS512 => {
                let mut m = Hmac::<Sha512>::new_from_slice(secret).unwrap();
                m.update(input.as_bytes());
                m.finalize().into_bytes().to_vec()
            }
            _ => unreachable!(),
        };
        let tok = format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig));
        assert!(verify_jwt(&tok, secret_str, &[alg], now).signature_valid);
        assert!(verify_jwt(&tok, &oct_jwk, &[alg], now).signature_valid);
        assert!(!verify_jwt(&tamper(&tok), secret_str, &[alg], now).signature_valid);
        assert!(!verify_jwt(&tok, secret_str, &[wrong], now).signature_valid);
    }

    // 3. RSA RS256/384/512 + PS256/384/512 + JWK + JWKS kid hit/miss (single 2048-bit key)
    let rsa_sk = RsaPrivateKey::new(&mut getrandom::SysRng, 2048).expect("generate RSA-2048");
    let rsa_pk = rsa_sk.to_public_key();
    let rsa_n_b64 = URL_SAFE_NO_PAD.encode(rsa_pk.n().to_be_bytes_trimmed_vartime());
    let rsa_e_b64 = URL_SAFE_NO_PAD.encode(rsa_pk.e().to_be_bytes_trimmed_vartime());
    let rsa_jwk = json!({
        "kty": "RSA",
        "kid": "rsa-key-1",
        "n": rsa_n_b64,
        "e": rsa_e_b64
    })
    .to_string();
    let rsa_jwks =
        json!({ "keys": [serde_json::from_str::<serde_json::Value>(&rsa_jwk).unwrap()] })
            .to_string();
    for (alg, wrong) in [
        (JwtAlg::RS256, JwtAlg::PS256),
        (JwtAlg::RS384, JwtAlg::RS256),
        (JwtAlg::RS512, JwtAlg::RS256),
        (JwtAlg::PS256, JwtAlg::RS256),
        (JwtAlg::PS384, JwtAlg::PS256),
        (JwtAlg::PS512, JwtAlg::PS256),
    ] {
        let hdr = URL_SAFE_NO_PAD.encode(format!(
            r#"{{"alg":"{}","typ":"JWT","kid":"rsa-key-1"}}"#,
            alg.as_str()
        ));
        let input = format!("{hdr}.{payload_b64}");
        let sig = match alg {
            JwtAlg::RS256 => rsa_sk.pkcs1v15_sign::<Sha256>(input.as_bytes()).unwrap(),
            JwtAlg::RS384 => rsa_sk.pkcs1v15_sign::<Sha384>(input.as_bytes()).unwrap(),
            JwtAlg::RS512 => rsa_sk.pkcs1v15_sign::<Sha512>(input.as_bytes()).unwrap(),
            JwtAlg::PS256 => rsa_sk.pss_sign::<Sha256>(input.as_bytes()).unwrap(),
            JwtAlg::PS384 => rsa_sk.pss_sign::<Sha384>(input.as_bytes()).unwrap(),
            JwtAlg::PS512 => rsa_sk.pss_sign::<Sha512>(input.as_bytes()).unwrap(),
            _ => unreachable!(),
        };
        let tok = format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig));
        assert!(verify_jwt(&tok, &rsa_jwk, &[alg], now).signature_valid);
        assert!(verify_jwt(&tok, &rsa_jwks, &[alg], now).signature_valid);
        assert!(!verify_jwt(&tamper(&tok), &rsa_jwk, &[alg], now).signature_valid);
        assert!(!verify_jwt(&tok, &rsa_jwk, &[wrong], now).signature_valid);
    }
    // kid miss
    let miss_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","kid":"missing"}"#);
    let miss_tok = format!("{miss_hdr}.{payload_b64}.c2ln");
    assert!(!verify_jwt(&miss_tok, &rsa_jwks, &[JwtAlg::RS256], now).signature_valid);

    // 4. ES256 (PEM + JWK + X.509 cert extraction + HS/ES confusion attack)
    let mut p256_seed = [0u8; 32];
    getrandom::fill(&mut p256_seed).unwrap();
    let p256_sk = P256SigningKey::from_bytes(&p256_seed.into()).unwrap();
    let p256_vk = p256_sk.verifying_key();
    let p256_pem = p256_vk.to_public_key_pem(Pkcs8LineEnding::LF).unwrap();
    let p256_pt = p256_vk.to_sec1_point(false);
    let p256_jwk = json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(p256_pt.x().unwrap()),
        "y": URL_SAFE_NO_PAD.encode(p256_pt.y().unwrap())
    })
    .to_string();
    let es256_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"JWT"}"#);
    let es256_in = format!("{es256_hdr}.{payload_b64}");
    let es256_sig: P256Sig = p256_sk.sign(es256_in.as_bytes());
    let es256_tok = format!(
        "{es256_in}.{}",
        URL_SAFE_NO_PAD.encode(es256_sig.to_bytes())
    );
    assert!(verify_jwt(&es256_tok, &p256_pem, &[JwtAlg::ES256], now).signature_valid);
    assert!(verify_jwt(&es256_tok, &p256_jwk, &[JwtAlg::ES256], now).signature_valid);
    assert!(!verify_jwt(&tamper(&es256_tok), &p256_pem, &[JwtAlg::ES256], now).signature_valid);
    assert!(!verify_jwt(&es256_tok, &p256_pem, &[JwtAlg::ES384], now).signature_valid);

    // X.509 cert PEM extraction
    let p256_pkcs8 = p256_sk.to_pkcs8_pem(Pkcs8LineEnding::LF).unwrap();
    let rcgen_kp = KeyPair::from_pem(&p256_pkcs8).unwrap();
    let cert_params = CertificateParams::new(vec!["jwt.example.test".to_string()]).unwrap();
    let x509_pem = cert_params.self_signed(&rcgen_kp).unwrap().pem();
    assert!(verify_jwt(&es256_tok, &x509_pem, &[JwtAlg::ES256], now).signature_valid);

    // HS/RS confusion attack blocked even when HS256 is in allowlist
    let hs_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let hs_in = format!("{hs_hdr}.{payload_b64}");
    let mut conf_mac = Hmac::<Sha256>::new_from_slice(p256_pem.as_bytes()).unwrap();
    conf_mac.update(hs_in.as_bytes());
    let forged = format!(
        "{hs_in}.{}",
        URL_SAFE_NO_PAD.encode(conf_mac.finalize().into_bytes())
    );
    let confused = verify_jwt(&forged, &p256_pem, &[JwtAlg::HS256, JwtAlg::ES256], now);
    assert!(!confused.signature_valid);
    assert!(confused.error.unwrap().contains("confusion"));

    // 5. ES384 (PEM + JWK)
    let mut p384_seed = [0u8; 48];
    getrandom::fill(&mut p384_seed).unwrap();
    let p384_sk = P384SigningKey::from_bytes(&p384_seed.into()).unwrap();
    let p384_vk = p384_sk.verifying_key();
    let p384_pem = p384_vk.to_public_key_pem(Pkcs8LineEnding::LF).unwrap();
    let p384_pt = p384_vk.to_sec1_point(false);
    let p384_jwk = json!({
        "kty": "EC",
        "crv": "P-384",
        "x": URL_SAFE_NO_PAD.encode(p384_pt.x().unwrap()),
        "y": URL_SAFE_NO_PAD.encode(p384_pt.y().unwrap())
    })
    .to_string();
    let es384_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES384","typ":"JWT"}"#);
    let es384_in = format!("{es384_hdr}.{payload_b64}");
    let es384_sig: P384Sig = p384_sk.sign(es384_in.as_bytes());
    let es384_tok = format!(
        "{es384_in}.{}",
        URL_SAFE_NO_PAD.encode(es384_sig.to_bytes())
    );
    assert!(verify_jwt(&es384_tok, &p384_pem, &[JwtAlg::ES384], now).signature_valid);
    assert!(verify_jwt(&es384_tok, &p384_jwk, &[JwtAlg::ES384], now).signature_valid);
    assert!(!verify_jwt(&tamper(&es384_tok), &p384_pem, &[JwtAlg::ES384], now).signature_valid);

    // 6. EdDSA (PEM + JWK OKP Ed25519)
    let mut ed_seed = [0u8; 32];
    getrandom::fill(&mut ed_seed).unwrap();
    let ed_sk = EdSigningKey::from_bytes(&ed_seed);
    let ed_vk = ed_sk.verifying_key();
    let mut ed_spki_der = vec![
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    ed_spki_der.extend_from_slice(&ed_vk.to_bytes());
    let ed_pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        STANDARD.encode(&ed_spki_der)
    );
    let ed_jwk = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": URL_SAFE_NO_PAD.encode(ed_vk.to_bytes())
    })
    .to_string();
    let ed_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA","typ":"JWT"}"#);
    let ed_in = format!("{ed_hdr}.{payload_b64}");
    let ed_sig = ed_sk.sign(ed_in.as_bytes());
    let ed_tok = format!("{ed_in}.{}", URL_SAFE_NO_PAD.encode(ed_sig.to_bytes()));
    assert!(verify_jwt(&ed_tok, &ed_pem, &[JwtAlg::EdDSA], now).signature_valid);
    assert!(verify_jwt(&ed_tok, &ed_jwk, &[JwtAlg::EdDSA], now).signature_valid);
    assert!(!verify_jwt(&tamper(&ed_tok), &ed_pem, &[JwtAlg::EdDSA], now).signature_valid);
    assert!(!verify_jwt(&ed_tok, &ed_pem, &[JwtAlg::ES256], now).signature_valid);

    // 7. Remote jku/x5u warning + huge RSA modulus rejected
    let jku_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","jku":"https://evil.test/jwks"}"#);
    assert!(decode_jwt(&format!("{jku_hdr}.{payload_b64}.sig"), now)
        .unwrap()
        .warnings
        .iter()
        .any(|w| w.contains("jku")));

    let big_n = URL_SAFE_NO_PAD.encode(vec![0xFFu8; 1025]);
    let big_jwk = format!(r#"{{"kty":"RSA","n":"{big_n}","e":"AQAB"}}"#);
    let rs_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256"}"#);
    let big_ver = verify_jwt(
        &format!("{rs_hdr}.{payload_b64}.c2ln"),
        &big_jwk,
        &[JwtAlg::RS256],
        now,
    );
    assert!(!big_ver.signature_valid);
    assert!(big_ver.error.unwrap().contains("bounds"));
}

// --- SSH Auditor ---

#[test]
fn test_ssh_config_include_loop_pq_kex_and_weak_algs() {
    let dir = TempDir::new().unwrap();
    let cfg_a = dir.path().join("config_a");
    let cfg_b = dir.path().join("config_b");
    std::fs::write(
        &cfg_a,
        format!(
            "Include {}\nHost prod\n  HostName example.com\n  ForwardAgent yes\n  StrictHostKeyChecking no\n  KexAlgorithms mlkem768x25519-sha256,diffie-hellman-group1-sha1,-sntrup761x25519-sha512@openssh.com\nHost prod\n  IdentityFile {}\n",
            cfg_b.display(),
            dir.path().join("missing_key").display()
        ),
    )
    .unwrap();
    std::fs::write(&cfg_b, format!("Include {}\n", cfg_a.display())).unwrap();

    let rep = audit_ssh_config_file(&cfg_a).expect("should break include loop without hanging");
    assert!(rep.read_only);
    assert!(rep.warnings.iter().any(|w| w.contains("loop")));
    assert_eq!(rep.duplicate_hosts, vec!["prod".to_string()]);
    assert_eq!(
        rep.pq_kex_detected,
        vec!["mlkem768x25519-sha256".to_string()]
    );
    assert!(rep.hosts[0]
        .warnings
        .iter()
        .any(|w| w.contains("ForwardAgent")));
    assert!(rep.hosts[0]
        .warnings
        .iter()
        .any(|w| w.contains("StrictHostKeyChecking")));
    assert!(rep.hosts[0]
        .warnings
        .iter()
        .any(|w| w.contains("diffie-hellman-group1-sha1")));

    // Hostile UNC IdentityFile blocked
    let unc_cfg = audit_ssh_config_text(
        "Host evil\n  IdentityFile \\\\attacker\\share\\key\n",
        "",
        "",
    );
    assert!(unc_cfg.hosts[0]
        .warnings
        .iter()
        .any(|w| w.contains("Blocked UNC")));

    // Malformed pubkey warning
    let pasted =
        audit_ssh_config_text("Host x\n  User bob\n", "ssh-ed25519 NOT_VALID_BASE64\n", "");
    assert!(!pasted.warnings.is_empty());
}

// --- .env AEAD Vault ---

#[test]
fn test_vault_aead_roundtrip_tamper_and_no_plaintext_fallback() {
    let dir = TempDir::new().unwrap();
    let vault_path = dir.path().join("env-vault.cael");

    let broken = EnvVault::new(
        vault_path.clone(),
        MockKeyStore {
            key: Arc::new(Mutex::new(Err("Keyring locked".to_string()))),
        },
    );
    assert!(broken
        .set_entry("dev", "API_KEY", "super_secret_value")
        .is_err());
    assert!(!vault_path.exists());

    let ks = MockKeyStore {
        key: Arc::new(Mutex::new(Ok(None))),
    };
    let vault = EnvVault::new(vault_path.clone(), ks.clone());
    vault
        .set_entry("dev", "API_KEY", "TOP_SECRET_ALPHA_99")
        .unwrap();
    let raw_disk = std::fs::read(&vault_path).unwrap();
    assert!(!String::from_utf8_lossy(&raw_disk).contains("TOP_SECRET_ALPHA_99"));

    let profiles = vault.list_profiles_redacted().unwrap();
    assert_eq!(profiles[0].keys, vec!["API_KEY"]);
    let diff = vault
        .diff_against_example("dev", b"API_KEY=\nDATABASE_URL=\n")
        .unwrap();
    assert_eq!(diff.missing_in_profile, vec!["DATABASE_URL"]);
    assert_eq!(diff.present_in_both, vec!["API_KEY"]);

    let parsed = parse_env_bytes(b"GOOD_KEY=value1\nBAD=\xff\xfe\nEXPORT_OK=yes\n").unwrap();
    assert_eq!(parsed.skipped_non_utf8_lines, 1);
    assert_eq!(parsed.entries.len(), 2);

    let mut tampered = raw_disk.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xAA;
    std::fs::write(&vault_path, &tampered).unwrap();
    assert!(vault.list_profiles_redacted().is_err());

    std::fs::write(&vault_path, &raw_disk).unwrap();
    let wrong_ks = EnvVault::new(
        vault_path,
        MockKeyStore {
            key: Arc::new(Mutex::new(Ok(Some(Zeroizing::new([0x42u8; 32]))))),
        },
    );
    assert!(wrong_ks.list_profiles_redacted().is_err());
}

// --- SOPS v3 & age (classic + PQ X-Wing + SSH) ---

#[test]
fn test_sops_v3_multirecipient_pq_lists_scalars_mac_only_and_attacks() {
    let kp1 = generate_age_keypair();
    let kp2 = generate_age_keypair();
    let kp_pq = generate_age_pq_keypair();
    let id1 = Zeroizing::new(kp1.secret_key.clone());
    let id2 = Zeroizing::new(kp2.secret_key.clone());
    let id_pq = Zeroizing::new(kp_pq.secret_key.clone());

    // 1. All 4 formats with mixed multi-recipient (classic + classic + PQ age1pq1!)
    for fmt in [
        SopsFormat::Yaml,
        SopsFormat::Json,
        SopsFormat::Env,
        SopsFormat::Ini,
    ] {
        let session = create_new_session(
            fmt,
            vec![
                kp1.public_key.clone(),
                kp2.public_key.clone(),
                kp_pq.public_key.clone(),
            ],
            vec![
                ("db.password".to_string(), "ultra_secret_pw_123".to_string()),
                ("app_mode_unencrypted".to_string(), "prod".to_string()),
            ],
            None,
        )
        .unwrap();
        let rendered = render_sops_encrypted(&session).unwrap();
        assert!(!rendered.contains("ultra_secret_pw_123"));
        assert!(rendered.contains("prod"));

        // Recipient #1, #2, and PQ recipient #3 can ALL decrypt independently!
        for id in [&id1, &id2, &id_pq] {
            let reopened = open_sops_text(&rendered, Some(fmt), id).unwrap();
            assert!(reopened.mac_valid);
            let pw_entry = reopened
                .entries
                .iter()
                .find(|(p, _, _, _)| p == "db.password")
                .expect("db.password present");
            assert_eq!(pw_entry.2.as_str(), "ultra_secret_pw_123");
        }

        let dir = TempDir::new().unwrap();
        let out_file = dir.path().join("secret.sops");
        let reopened = open_sops_text(&rendered, Some(fmt), &id2).unwrap();
        save_sops_file_atomic(&reopened, &out_file).unwrap();
        assert!(!std::fs::read_to_string(&out_file)
            .unwrap()
            .contains("ultra_secret_pw_123"));
    }

    // 2. YAML lists (inheriting parent key AAD) + typed scalars + mac_only_encrypted
    let mut list_session = create_new_session(
        SopsFormat::Yaml,
        vec![kp1.public_key.clone()],
        vec![
            ("items[0]".to_string(), "secret-a".to_string()),
            ("items[1]".to_string(), "secret-b".to_string()),
            ("public_unencrypted".to_string(), "initial".to_string()),
        ],
        None,
    )
    .unwrap();
    list_session.entries.push((
        "enabled".to_string(),
        "bool".to_string(),
        Zeroizing::new("true".to_string()),
        true,
    ));
    list_session.entries.push((
        "count".to_string(),
        "int".to_string(),
        Zeroizing::new("42".to_string()),
        true,
    ));
    list_session.mac_only_encrypted = true;
    let list_yaml = render_sops_encrypted(&list_session).unwrap();
    assert!(list_yaml.contains("mac_only_encrypted: true"));
    let opened_list = open_sops_text(&list_yaml, Some(SopsFormat::Yaml), &id1).unwrap();
    assert!(opened_list.mac_valid);
    assert!(opened_list.mac_only_encrypted);
    assert_eq!(
        opened_list
            .entries
            .iter()
            .find(|(p, _, _, _)| p == "items[1]")
            .unwrap()
            .2
            .as_str(),
        "secret-b"
    );

    // Modifying unencrypted field succeeds when mac_only_encrypted: true
    let modified_plain = list_yaml.replace("\"initial\"", "\"updated\"");
    let reopened_plain = open_sops_text(&modified_plain, Some(SopsFormat::Yaml), &id1).unwrap();
    assert!(reopened_plain.mac_valid);

    // 3. encrypted_regex selective encryption
    let mut regex_session = create_new_session(
        SopsFormat::Json,
        vec![kp1.public_key.clone()],
        vec![
            ("api_secret".to_string(), "keep-me-hidden".to_string()),
            ("public_name".to_string(), "visible-name".to_string()),
        ],
        None,
    )
    .unwrap();
    regex_session.encrypted_regex = Some("^api_.*$".to_string());
    let regex_json = render_sops_encrypted(&regex_session).unwrap();
    assert!(!regex_json.contains("keep-me-hidden"));
    assert!(regex_json.contains("visible-name"));
    assert!(
        open_sops_text(&regex_json, Some(SopsFormat::Json), &id1)
            .unwrap()
            .mac_valid
    );

    // 3b. Start-anchored-only encrypted_regex ("^api_") + mac_only_encrypted: true
    let mut anchored_session = create_new_session(
        SopsFormat::Json,
        vec![kp1.public_key.clone()],
        vec![
            ("api_token".to_string(), "hide-this-token".to_string()),
            ("other_field".to_string(), "leave-plain".to_string()),
        ],
        None,
    )
    .unwrap();
    anchored_session.encrypted_regex = Some("^api_".to_string());
    anchored_session.mac_only_encrypted = true;
    let anchored_json = render_sops_encrypted(&anchored_session).unwrap();
    assert!(!anchored_json.contains("hide-this-token"));
    assert!(anchored_json.contains("leave-plain"));
    let anchored_open = open_sops_text(&anchored_json, Some(SopsFormat::Json), &id1).unwrap();
    assert!(anchored_open.mac_valid);
    assert!(anchored_open.mac_only_encrypted);

    // 4. Moved key AAD mismatch detection
    let s_aad = create_new_session(
        SopsFormat::Json,
        vec![kp1.public_key.clone()],
        vec![
            ("a".to_string(), "val-a".to_string()),
            ("b".to_string(), "val-b".to_string()),
        ],
        None,
    )
    .unwrap();
    let mut moved: serde_json::Value =
        serde_json::from_str(&render_sops_encrypted(&s_aad).unwrap()).unwrap();
    let enc_a = moved["a"].clone();
    moved["a"] = moved["b"].clone();
    moved["b"] = enc_a;
    assert!(open_sops_text(&moved.to_string(), Some(SopsFormat::Json), &id1).is_err());

    // 5. Tampered MAC, YAML alias bomb, merge key, custom tag, key-path injection
    let mut bad_json: serde_json::Value =
        serde_json::from_str(&render_sops_encrypted(&s_aad).unwrap()).unwrap();
    bad_json["sops"]["mac"] = json!("ENC[AES256_GCM,data:AA==,iv:AA==,tag:AA==,type:str]");
    assert!(open_sops_text(&bad_json.to_string(), Some(SopsFormat::Json), &id1).is_err());

    let alias_bomb = "a: &a [\"lol\",\"lol\"]\nb: &b [*a,*a]\n<<: *b\n";
    assert!(open_sops_text(alias_bomb, Some(SopsFormat::Yaml), &id1).is_err());
    assert!(open_sops_text("k: !custom val\n", Some(SopsFormat::Yaml), &id1).is_err());
    assert!(open_sops_text("<<: other\n", Some(SopsFormat::Yaml), &id1).is_err());
    assert!(caelcert::sops::validate_sops_key_path("bad\n<<: *bomb").is_err());
    assert!(caelcert::sops::validate_sops_key_path("a..b").is_err());
    assert!(caelcert::sops::validate_sops_key_path("sec]evil=1").is_err());
    assert!(caelcert::sops::validate_sops_key_path("sec]evil").is_err());
    assert!(caelcert::sops::validate_sops_key_path("items[999999]").is_err());
    assert!(caelcert::sops::validate_sops_key_path("items[foo]").is_err());
}

#[test]
fn test_age_classic_pq_ssh_passphrase_and_flood() {
    // 1. Classic x25519
    let kp = generate_age_keypair();
    assert_eq!(kp.kind, "classic_x25519");
    assert!(kp.public_key.starts_with("age1") && !kp.public_key.starts_with("age1pq1"));
    let id = Zeroizing::new(kp.secret_key.clone());
    let ct = encrypt_bytes(
        b"offline-secret-payload",
        std::slice::from_ref(&kp.public_key),
        None,
        true,
    )
    .unwrap();
    assert_eq!(
        decrypt_bytes(&ct, Some(&id), None).unwrap().as_slice(),
        b"offline-secret-payload"
    );

    // 2. Post-quantum hybrid X-Wing (ML-KEM-768 + X25519)
    let pq = generate_age_pq_keypair();
    assert_eq!(pq.kind, "pq_mlkem768x25519");
    assert!(pq.public_key.starts_with("age1pq1"));
    assert!(pq.secret_key.starts_with("AGE-SECRET-KEY-PQ-1"));
    let pq_id = Zeroizing::new(pq.secret_key.clone());
    let pq_ct = encrypt_bytes(
        b"quantum-safe-secret",
        std::slice::from_ref(&pq.public_key),
        None,
        true,
    )
    .unwrap();
    assert_eq!(
        decrypt_bytes(&pq_ct, Some(&pq_id), None)
            .unwrap()
            .as_slice(),
        b"quantum-safe-secret"
    );
    // Classic identity cannot decrypt PQ ciphertext
    assert!(decrypt_bytes(&pq_ct, Some(&id), None).is_err());
    // Mixing classic + PQ in a single age file is cleanly rejected by age spec
    assert!(encrypt_bytes(b"mixed", &[kp.public_key, pq.public_key], None, true).is_err());

    // 3. SSH ssh-ed25519 recipient roundtrip
    let mut ssh_seed = [0u8; 32];
    getrandom::fill(&mut ssh_seed).unwrap();
    let ssh_ed = Ed25519Keypair::from_seed(&ssh_seed);
    let ssh_priv = SshPrivateKey::new(KeypairData::Ed25519(ssh_ed), "age-ssh-test").unwrap();
    let ssh_pub = ssh_priv.public_key().to_openssh().unwrap();
    let ssh_priv_pem = Zeroizing::new(ssh_priv.to_openssh(LineEnding::LF).unwrap().to_string());
    let ssh_ct = encrypt_bytes(b"ssh-recipient-secret", &[ssh_pub], None, true).unwrap();
    assert_eq!(
        decrypt_bytes(&ssh_ct, Some(&ssh_priv_pem), None)
            .unwrap()
            .as_slice(),
        b"ssh-recipient-secret"
    );

    // 4. Passphrase & hostile inputs
    let pw = Zeroizing::new("correct horse battery staple".to_string());
    let ct_pw = encrypt_bytes(b"pw-secret", &[], Some(&pw), false).unwrap();
    assert_eq!(
        decrypt_bytes(&ct_pw, None, Some(&pw)).unwrap().as_slice(),
        b"pw-secret"
    );
    assert!(decrypt_bytes(&ct_pw, None, Some(&Zeroizing::new("wrong".to_string()))).is_err());

    let mut flood = b"age-encryption.org/v1\n".to_vec();
    for _ in 0..(MAX_AGE_RECIPIENTS + 5) {
        flood.extend_from_slice(b"-> X25519 AAAA\nBBBB\n");
    }
    flood.extend_from_slice(b"--- AAAA\n");
    assert!(validate_age_header_limits(&flood).is_err());
    assert!(validate_age_header_limits(b"-----BEGIN AGE ENCRYPTED FILE-----\nAAAA\n").is_err());
    assert!(decrypt_bytes(&ct, Some(&Zeroizing::new("A".repeat(70 * 1024))), None).is_err());
}

// --- Offline Artifact Verifier ---

#[test]
fn test_verify_minisign_upstream_vectors_ed25519_and_slhdsa() {
    // 1. Prehashed Ed25519 passes
    let ed_ok = verify_minisign(b"test", MINISIGN_ED25519_PK, MINISIGN_ED25519_PREHASHED_SIG);
    assert!(ed_ok.valid);
    assert!(ed_ok.scheme.contains("Ed25519"));
    assert_eq!(
        ed_ok.trusted_comment.as_deref(),
        Some("timestamp:1556193335\tfile:test")
    );

    // 2. Legacy Ed25519 is rejected when allow_legacy=false
    assert!(!verify_minisign(b"test", MINISIGN_ED25519_PK, MINISIGN_ED25519_LEGACY_SIG).valid);

    // 3. Flipped artifact byte & wrong key fail
    assert!(!verify_minisign(b"Test", MINISIGN_ED25519_PK, MINISIGN_ED25519_PREHASHED_SIG).valid);
    assert!(!verify_minisign(b"test", MINISIGN_SLHDSA_PK, MINISIGN_ED25519_PREHASHED_SIG).valid);

    // 4. Post-quantum FIPS 205 SLH-DSA-SHA2-128s passes!
    let pq_pk =
        format!("untrusted comment: minisign public key EFCDAB8967452301\n{MINISIGN_SLHDSA_PK}\n");
    let pq_ok = verify_minisign(b"test", &pq_pk, MINISIGN_SLHDSA_SIG);
    assert!(pq_ok.valid, "SLH-DSA error: {:?}", pq_ok.error);
    assert!(pq_ok.scheme.contains("SLH-DSA-SHA2-128s"));
    assert!(pq_ok.scheme.contains("Post-Quantum"));
    assert!(!verify_minisign(b"Test", &pq_pk, MINISIGN_SLHDSA_SIG).valid);
    assert!(!verify_minisign(b"test", MINISIGN_ED25519_PK, MINISIGN_SLHDSA_SIG).valid);
    assert!(!verify_minisign(b"hello", "invalid-pk", "invalid-sig").valid);
}

#[test]
fn test_verify_sshsig_valid_and_failures() {
    let mut seed1 = [0u8; 32];
    let mut seed2 = [0u8; 32];
    getrandom::fill(&mut seed1).unwrap();
    getrandom::fill(&mut seed2).unwrap();
    let sk1 = SshPrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&seed1)),
        "k1",
    )
    .unwrap();
    let sk2 = SshPrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&seed2)),
        "k2",
    )
    .unwrap();
    let pk1 = sk1.public_key().to_openssh().unwrap();
    let pk2 = sk2.public_key().to_openssh().unwrap();
    let sig_pem = SshSig::sign(&sk1, "release", HashAlg::Sha256, b"artifact-v1")
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap();

    assert!(verify_sshsig(b"artifact-v1", &pk1, "release", &sig_pem).valid);
    assert!(!verify_sshsig(b"artifact-v1", &pk1, "wrong-ns", &sig_pem).valid);
    assert!(!verify_sshsig(b"artifact-v2", &pk1, "release", &sig_pem).valid);
    assert!(!verify_sshsig(b"artifact-v1", &pk2, "release", &sig_pem).valid);
}

#[test]
fn test_verify_sigstore_two_hop_fulcio_rekor_checkpoint_set_and_attacks() {
    let now = time::OffsetDateTime::now_utc();
    let integrated_time = now.unix_timestamp();

    // Root CA -> Intermediate CA -> CodeSigning Leaf (with Fulcio OIDC issuer v2 ext)
    let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut root_params = CertificateParams::default();
    let mut root_dn = DistinguishedName::new();
    root_dn.push(DnType::CommonName, "Sigstore Test Root CA");
    root_params.distinguished_name = root_dn;
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.not_before = now - time::Duration::minutes(10);
    root_params.not_after = now + time::Duration::days(365);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root_cert = root_params.self_signed(&root_key).unwrap();
    let root_issuer = Issuer::from_params(&root_params, &root_key);

    let int_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut int_params = CertificateParams::default();
    let mut int_dn = DistinguishedName::new();
    int_dn.push(DnType::CommonName, "Sigstore Test Intermediate CA");
    int_params.distinguished_name = int_dn;
    int_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    int_params.not_before = now - time::Duration::minutes(10);
    int_params.not_after = now + time::Duration::days(180);
    int_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let int_cert = int_params.signed_by(&int_key, &root_issuer).unwrap();
    let int_issuer = Issuer::from_params(&int_params, &int_key);

    let mut leaf_seed = [0u8; 32];
    getrandom::fill(&mut leaf_seed).unwrap();
    let leaf_sk = P256SigningKey::from_bytes(&leaf_seed.into()).unwrap();
    let leaf_rcgen =
        KeyPair::from_pem(&leaf_sk.to_pkcs8_pem(Pkcs8LineEnding::LF).unwrap()).unwrap();
    let mut leaf_params = CertificateParams::default();
    leaf_params.subject_alt_names = vec![rcgen::SanType::URI(
        "https://github.com/cael-apps/caelcert"
            .to_string()
            .try_into()
            .unwrap(),
    )];
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, "builder.example.test");
    leaf_params.distinguished_name = leaf_dn;
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.not_before = now - time::Duration::minutes(10);
    leaf_params.not_after = now + time::Duration::days(30);
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
    // Fulcio OIDC issuer v2 extension: 1.3.6.1.4.1.57264.1.8 (DER UTF8String)
    let issuer_val = der_tlv(0x0C, b"https://token.actions.githubusercontent.com");
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 57264, 1, 8],
            issuer_val,
        ));
    let leaf_cert = leaf_params.signed_by(&leaf_rcgen, &int_issuer).unwrap();

    // Leaf WITHOUT CodeSigning EKU (must be rejected)
    let mut no_eku_params = CertificateParams::new(vec!["noeku.example.test".to_string()]).unwrap();
    no_eku_params.is_ca = IsCa::NoCa;
    no_eku_params.not_before = now - time::Duration::minutes(10);
    no_eku_params.not_after = now + time::Duration::days(30);
    let no_eku_cert = no_eku_params.signed_by(&leaf_rcgen, &int_issuer).unwrap();

    // Rekor log keypair (P-256)
    let mut tlog_seed = [0u8; 32];
    getrandom::fill(&mut tlog_seed).unwrap();
    let tlog_sk = P256SigningKey::from_bytes(&tlog_seed.into()).unwrap();
    let tlog_spki_der = tlog_sk.verifying_key().to_public_key_der().unwrap();
    let log_id: [u8; 32] = Sha256::digest(tlog_spki_der.as_bytes()).into();
    let log_id_b64 = STANDARD.encode(log_id);
    let log_id_hex = hex::encode(log_id);

    // DSSE statement + signature
    let artifact = b"sigstore-verified-artifact";
    let artifact_sha256 = hex::encode(Sha256::digest(artifact));
    let dsse_type = "application/vnd.in-toto+json";
    let statement = serde_json::to_vec(&json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{ "name": "artifact.bin", "digest": { "sha256": artifact_sha256 } }],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {}
    }))
    .unwrap();
    let payload_sha256 = hex::encode(Sha256::digest(&statement));
    let pae = dsse_pae(dsse_type, &statement);
    let dsse_sig: P256DerSig = leaf_sk.sign(&pae);
    let dsse_sig_b64 = STANDARD.encode(dsse_sig.to_bytes());

    // Rekor canonicalizedBody (kind: dsse) bound to leaf cert, sig, and payloadHash
    let rekor_body = serde_json::to_vec(&json!({
        "apiVersion": "0.0.1",
        "kind": "dsse",
        "spec": {
            "payloadHash": { "algorithm": "sha256", "value": payload_sha256 },
            "signatures": [{
                "signature": dsse_sig_b64,
                "verifier": STANDARD.encode(leaf_cert.der().as_ref())
            }]
        }
    }))
    .unwrap();
    let rekor_body_b64 = STANDARD.encode(&rekor_body);

    // Merkle tree of size 2 (leaf 0 = our entry, leaf 1 = sibling)
    let h0 = merkle_leaf_hash(&rekor_body);
    let h1 = merkle_leaf_hash(b"other-log-entry");
    let merkle_root = merkle_node_hash(&h0, &h1);
    let merkle_root_b64 = STANDARD.encode(merkle_root);
    let cp_body = format!("rekor.example.test - 123\n2\n{merkle_root_b64}");
    let cp_sig: P256DerSig = tlog_sk.sign(format!("{cp_body}\n").as_bytes());
    let mut cp_sig_prefixed = vec![0x01, 0x02, 0x03, 0x04];
    cp_sig_prefixed.extend_from_slice(&cp_sig.to_bytes());
    let cp_env = format!(
        "{cp_body}\n\n\u{2014} rekor.example.test {}\n",
        STANDARD.encode(cp_sig_prefixed)
    );

    let trusted_root = json!({
        "certificateAuthorities": [{
            "certChain": {
                "certificates": [
                    { "rawBytes": STANDARD.encode(int_cert.der().as_ref()) },
                    { "rawBytes": STANDARD.encode(root_cert.der().as_ref()) }
                ]
            }
        }],
        "tlogs": [{
            "logId": { "keyId": log_id_b64 },
            "publicKey": { "rawBytes": STANDARD.encode(tlog_spki_der.as_bytes()) }
        }]
    });

    let valid_bundle = json!({
        "verificationMaterial": {
            "x509CertificateChain": {
                "certificates": [
                    { "rawBytes": STANDARD.encode(leaf_cert.der().as_ref()) },
                    { "rawBytes": STANDARD.encode(int_cert.der().as_ref()) }
                ]
            },
            "tlogEntries": [{
                "logIndex": 0,
                "integratedTime": integrated_time,
                "logId": { "keyId": log_id_b64 },
                "canonicalizedBody": rekor_body_b64,
                "inclusionProof": {
                    "logIndex": 0,
                    "treeSize": 2,
                    "rootHash": merkle_root_b64,
                    "hashes": [STANDARD.encode(h1)],
                    "checkpoint": { "envelope": cp_env }
                }
            }]
        },
        "dsseEnvelope": {
            "payloadType": dsse_type,
            "payload": STANDARD.encode(&statement),
            "signatures": [{ "sig": dsse_sig_b64 }]
        }
    });

    // 1. Valid 2-hop + Fulcio OIDC issuer + Merkle + checkpoint + Rekor body binding!
    let ok = verify_sigstore_bundle(
        artifact,
        &valid_bundle.to_string(),
        &trusted_root.to_string(),
        integrated_time,
    );
    assert!(ok.valid, "checks: {:?}", ok.checks);
    let signer = ok.signer.unwrap();
    assert!(signer.contains("https://github.com/cael-apps/caelcert"));
    assert!(signer.contains("https://token.actions.githubusercontent.com"));
    assert!(ok
        .checks
        .iter()
        .any(|c| c.name == "rekor_body_binding" && c.passed));

    // 2. Valid Rekor SET (signedEntryTimestamp) fallback without inclusionProof
    let body_json = serde_json::to_string(&rekor_body_b64).unwrap();
    let canonical_set = format!(
        r#"{{"body":{body_json},"integratedTime":{integrated_time},"logID":"{log_id_hex}","logIndex":0}}"#
    );
    let set_sig: P256DerSig = tlog_sk.sign(canonical_set.as_bytes());
    let mut set_bundle = valid_bundle.clone();
    set_bundle["verificationMaterial"]["tlogEntries"][0] = json!({
        "logIndex": 0,
        "integratedTime": integrated_time,
        "logId": { "keyId": log_id_b64 },
        "canonicalizedBody": rekor_body_b64,
        "inclusionPromise": { "signedEntryTimestamp": STANDARD.encode(set_sig.to_bytes()) }
    });
    let set_ok = verify_sigstore_bundle(
        artifact,
        &set_bundle.to_string(),
        &trusted_root.to_string(),
        integrated_time,
    );
    assert!(set_ok.valid, "SET checks: {:?}", set_ok.checks);
    assert!(set_ok
        .checks
        .iter()
        .any(|c| c.name == "rekor_set" && c.passed));

    // 3. Missing CodeSigning EKU fails
    let mut no_eku_bundle = valid_bundle.clone();
    no_eku_bundle["verificationMaterial"]["x509CertificateChain"]["certificates"][0]["rawBytes"] =
        json!(STANDARD.encode(no_eku_cert.der().as_ref()));
    let no_eku_rep = verify_sigstore_bundle(
        artifact,
        &no_eku_bundle.to_string(),
        &trusted_root.to_string(),
        integrated_time,
    );
    assert!(!no_eku_rep.valid);
    assert!(no_eku_rep
        .checks
        .iter()
        .any(|c| c.name == "code_signing_eku" && !c.passed));

    // 4. Grafted unrelated Rekor entry (valid inclusion+checkpoint, WRONG body!) MUST fail
    let other_body = serde_json::to_vec(&json!({
        "apiVersion": "0.0.1",
        "kind": "dsse",
        "spec": {
            "payloadHash": { "algorithm": "sha256", "value": "deadbeef" },
            "signatures": [{
                "signature": STANDARD.encode([0x11u8; 64]),
                "verifier": STANDARD.encode(root_cert.der().as_ref())
            }]
        }
    }))
    .unwrap();
    let other_body_b64 = STANDARD.encode(&other_body);
    let oh0 = merkle_leaf_hash(&other_body);
    let o_root = merkle_node_hash(&oh0, &h1);
    let o_root_b64 = STANDARD.encode(o_root);
    let o_cp_body = format!("rekor.example.test - 123\n2\n{o_root_b64}");
    let o_cp_sig: P256DerSig = tlog_sk.sign(format!("{o_cp_body}\n").as_bytes());
    let mut o_cp_pref = vec![0x01, 0x02, 0x03, 0x04];
    o_cp_pref.extend_from_slice(&o_cp_sig.to_bytes());
    let o_cp_env = format!(
        "{o_cp_body}\n\n\u{2014} rekor.example.test {}\n",
        STANDARD.encode(o_cp_pref)
    );
    let mut graft_bundle = valid_bundle.clone();
    graft_bundle["verificationMaterial"]["tlogEntries"][0]["canonicalizedBody"] =
        json!(other_body_b64);
    graft_bundle["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["rootHash"] =
        json!(o_root_b64);
    graft_bundle["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["checkpoint"]
        ["envelope"] = json!(o_cp_env);
    let graft_rep = verify_sigstore_bundle(
        artifact,
        &graft_bundle.to_string(),
        &trusted_root.to_string(),
        integrated_time,
    );
    assert!(!graft_rep.valid);
    assert!(graft_rep
        .checks
        .iter()
        .any(|c| c.name == "rekor_body_binding" && !c.passed));

    // 5. Tampered artifact fails digest
    assert!(
        !verify_sigstore_bundle(
            b"tampered-artifact",
            &valid_bundle.to_string(),
            &trusted_root.to_string(),
            integrated_time,
        )
        .valid
    );

    // 6. Bad checkpoint fails
    let mut bad_cp = valid_bundle.clone();
    bad_cp["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["checkpoint"]["envelope"] =
        json!("bad-checkpoint");
    let bad_cp_rep = verify_sigstore_bundle(
        artifact,
        &bad_cp.to_string(),
        &trusted_root.to_string(),
        integrated_time,
    );
    assert!(!bad_cp_rep.valid);
    assert!(bad_cp_rep
        .checks
        .iter()
        .any(|c| c.name == "rekor_checkpoint" && !c.passed));

    // 7. Expired cert at integratedTime fails
    let mut expired_tlog = valid_bundle.clone();
    expired_tlog["verificationMaterial"]["tlogEntries"][0]["integratedTime"] =
        json!(now.unix_timestamp() + 86_400 * 90);
    let exp_rep = verify_sigstore_bundle(
        artifact,
        &expired_tlog.to_string(),
        &trusted_root.to_string(),
        now.unix_timestamp() + 86_400 * 90,
    );
    assert!(!exp_rep.valid);
    assert!(exp_rep
        .checks
        .iter()
        .any(|c| c.name == "cert_chain" && !c.passed));

    // 8. Wrong root fails
    let other_root = json!({
        "certificateAuthorities": [{
            "certChain": { "certificates": [{ "rawBytes": STANDARD.encode(leaf_cert.der().as_ref()) }] }
        }],
        "tlogs": []
    });
    assert!(
        !verify_sigstore_bundle(
            artifact,
            &valid_bundle.to_string(),
            &other_root.to_string(),
            integrated_time,
        )
        .valid
    );
}

// --- Clipboard Hygiene ---

#[test]
fn test_clipboard_auto_clear_respects_hash_and_generation() {
    let mock = Arc::new(MockClipboard::default());
    let clip = SecretClipboard::new(mock.clone());

    let gen1 = clip
        .copy_with_auto_clear("secret-one", Duration::from_secs(60))
        .unwrap();
    mock.write_secret("user-unrelated-text").unwrap();
    assert!(!clip.clear_if_matching(gen1).unwrap());
    assert_eq!(
        mock.read_text().unwrap().unwrap().as_str(),
        "user-unrelated-text"
    );

    let gen2 = clip
        .copy_with_auto_clear("secret-two", Duration::from_secs(60))
        .unwrap();
    let gen3 = clip
        .copy_with_auto_clear("secret-three", Duration::from_secs(60))
        .unwrap();
    assert!(!clip.clear_if_matching(gen2).unwrap());
    assert_eq!(mock.read_text().unwrap().unwrap().as_str(), "secret-three");
    assert!(clip.clear_if_matching(gen3).unwrap());
    assert!(mock.read_text().unwrap().is_none());
}

// --- Codecs ---

#[test]
fn test_codecs_roundtrip_and_bounds() {
    let res = run_codec("b64_encode", "hello").unwrap();
    assert_eq!(res.output, "aGVsbG8=");
    assert_eq!(
        res.sha256,
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
    assert_eq!(run_codec("b64_decode", "aGVsbG8=").unwrap().output, "hello");
    assert_eq!(run_codec("b64url_encode", "?>?").unwrap().output, "Pz4_");
    assert_eq!(run_codec("hex_encode", "abc").unwrap().output, "616263");
    assert_eq!(run_codec("hex_decode", "61 62 63").unwrap().output, "abc");
    assert_eq!(run_codec("url_decode", "a%20b").unwrap().output, "a b");
    assert!(run_codec("b64_decode", "!!!not-base64!!!").is_err());
    assert!(run_codec("hex_decode", "zz").is_err());
    assert!(run_codec("hash", &"x".repeat(MAX_CODEC_INPUT_BYTES + 1)).is_err());
}

// --- v0.2.0: caelcert run CLI Helper ---

#[test]
fn test_cli_run_injects_env_and_respects_flags() {
    let dir = TempDir::new().unwrap();
    let vpath = dir.path().join("env-vault.cael");
    let ks = MockKeyStore {
        key: Arc::new(Mutex::new(Ok(None))),
    };
    let vault = EnvVault::new(vpath, ks);
    vault
        .set_entry("dev", "CAELCERT_TEST_SECRET", "s3cr3t-value-xyz")
        .unwrap();
    vault
        .set_entry("dev", "CAELCERT_TEST_EXISTING", "from-vault")
        .unwrap();

    // profiles output never leaks secret values
    let listed = list_profiles_with_vault(&vault).unwrap();
    assert!(listed.contains("dev (2 keys)"), "unexpected: {listed}");
    assert!(!listed.contains("s3cr3t-value-xyz"));

    // Fail-closed when profile missing and allow_missing is false
    #[cfg(windows)]
    let (shell_cmd, shell_args_echo): (&str, Vec<std::ffi::OsString>) =
        ("cmd", vec!["/C".into(), "exit 0".into()]);
    #[cfg(not(windows))]
    let (shell_cmd, shell_args_echo): (&str, Vec<std::ffi::OsString>) = (
        "sh",
        vec![
            "-c".into(),
            "printf '%s|%s' \"$CAELCERT_TEST_SECRET\" \"$CAELCERT_TEST_EXISTING\"".into(),
        ],
    );

    let missing_res = run_with_vault(
        &vault,
        &RunOptions {
            profile: "nope".to_string(),
            no_override: false,
            allow_missing: false,
            command: shell_cmd.into(),
            args: shell_args_echo.clone(),
        },
    );
    assert!(missing_res.is_err());

    // allow_missing lets command succeed
    let ok_missing = run_with_vault(
        &vault,
        &RunOptions {
            profile: "nope".to_string(),
            no_override: false,
            allow_missing: true,
            command: shell_cmd.into(),
            args: shell_args_echo,
        },
    )
    .unwrap();
    assert_eq!(ok_missing, 0);

    // Child exit code propagation & real env injection check via exit code
    #[cfg(windows)]
    let (check_cmd, check_args): (&str, Vec<std::ffi::OsString>) = (
        "cmd",
        vec![
            "/C".into(),
            "if \"%CAELCERT_TEST_SECRET%\"==\"s3cr3t-value-xyz\" (exit 0) else (exit 42)".into(),
        ],
    );
    #[cfg(not(windows))]
    let (check_cmd, check_args): (&str, Vec<std::ffi::OsString>) = (
        "sh",
        vec![
            "-c".into(),
            "[ \"$CAELCERT_TEST_SECRET\" = \"s3cr3t-value-xyz\" ] || exit 42".into(),
        ],
    );
    let injected = run_with_vault(
        &vault,
        &RunOptions {
            profile: "dev".to_string(),
            no_override: false,
            allow_missing: false,
            command: check_cmd.into(),
            args: check_args,
        },
    )
    .unwrap();
    assert_eq!(injected, 0);

    // --no-override preserves existing parent env var (PATH is always set)
    vault
        .set_entry("dev", "PATH", "SHOULD_NOT_OVERRIDE")
        .unwrap();
    #[cfg(windows)]
    let (path_cmd, path_args): (&str, Vec<std::ffi::OsString>) = (
        "cmd",
        vec![
            "/C".into(),
            "if \"%PATH%\"==\"SHOULD_NOT_OVERRIDE\" (exit 9) else (exit 0)".into(),
        ],
    );
    #[cfg(not(windows))]
    let (path_cmd, path_args): (&str, Vec<std::ffi::OsString>) = (
        "sh",
        vec![
            "-c".into(),
            "[ \"$PATH\" != \"SHOULD_NOT_OVERRIDE\" ] || exit 9".into(),
        ],
    );
    let preserved = run_with_vault(
        &vault,
        &RunOptions {
            profile: "dev".to_string(),
            no_override: true,
            allow_missing: false,
            command: path_cmd.into(),
            args: path_args,
        },
    )
    .unwrap();
    assert_eq!(preserved, 0);

    // Confirm no plaintext .env file was written
    let env_files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".env"))
        .collect();
    assert!(env_files.is_empty());
}

// --- v0.2.0: Argon2id Encrypted Vault Backup & Restore ---

#[test]
fn test_vault_argon2id_backup_roundtrip_and_hostile_inputs() {
    let dir = TempDir::new().unwrap();
    let ks1 = MockKeyStore {
        key: Arc::new(Mutex::new(Ok(None))),
    };
    let v1 = EnvVault::new(dir.path().join("v1.cael"), ks1);
    v1.set_entry("dev", "API_KEY", "alpha-secret").unwrap();
    v1.set_entry("prod", "DB_PASS", "omega-secret").unwrap();

    // Short passphrase rejected
    let short_pw = Zeroizing::new("too-short".to_string());
    assert!(v1
        .export_encrypted_backup_with_params(None, &short_pw, MIN_ARGON2_M_KIB, 1, 1)
        .is_err());

    let pw = Zeroizing::new("correct horse battery staple".to_string());
    let (backup_all, stats_all) = v1
        .export_encrypted_backup_with_params(None, &pw, MIN_ARGON2_M_KIB, 1, 1)
        .unwrap();
    assert_eq!(stats_all.profile_count, 2);
    assert_eq!(stats_all.key_count, 2);
    let raw_str = std::str::from_utf8(&backup_all).unwrap();
    assert!(!raw_str.contains("alpha-secret"));
    assert!(!raw_str.contains("omega-secret"));

    // Single profile export
    let (backup_one, stats_one) = v1
        .export_encrypted_backup_with_params(Some("dev"), &pw, MIN_ARGON2_M_KIB, 1, 1)
        .unwrap();
    assert_eq!(stats_one.profile_count, 1);
    assert_eq!(stats_one.key_count, 1);

    // Restore into a second independent vault
    let ks2 = MockKeyStore {
        key: Arc::new(Mutex::new(Ok(None))),
    };
    let v2 = EnvVault::new(dir.path().join("v2.cael"), ks2);
    v2.set_entry("dev", "API_KEY", "keep-me").unwrap();

    let merge_rep = v2.import_encrypted_backup(&backup_all, &pw, false).unwrap();
    assert_eq!(merge_rep.profiles_imported, 2);
    assert_eq!(merge_rep.keys_added, 1);
    assert_eq!(merge_rep.keys_skipped, 1);
    assert_eq!(
        v2.reveal_entry("dev", "API_KEY").unwrap().as_str(),
        "keep-me"
    );
    assert_eq!(
        v2.reveal_entry("prod", "DB_PASS").unwrap().as_str(),
        "omega-secret"
    );

    let ow_rep = v2.import_encrypted_backup(&backup_one, &pw, true).unwrap();
    assert_eq!(ow_rep.keys_updated, 1);
    assert_eq!(
        v2.reveal_entry("dev", "API_KEY").unwrap().as_str(),
        "alpha-secret"
    );

    // Wrong passphrase fails
    let wrong_pw = Zeroizing::new("wrong passphrase here 123".to_string());
    assert!(v2
        .import_encrypted_backup(&backup_all, &wrong_pw, false)
        .is_err());

    // Tampered KDF param rejected by AAD
    let mut tampered: serde_json::Value = serde_json::from_slice(&backup_all).unwrap();
    tampered["kdf"]["t_cost"] = json!(2);
    let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
    assert!(v2
        .import_encrypted_backup(&tampered_bytes, &pw, false)
        .is_err());

    // DoS KDF params rejected BEFORE running Argon2id
    let mut dos: serde_json::Value = serde_json::from_slice(&backup_all).unwrap();
    dos["kdf"]["m_cost_kib"] = json!(1_048_576);
    dos["kdf"]["t_cost"] = json!(999);
    let dos_bytes = serde_json::to_vec(&dos).unwrap();
    let dos_err = v2
        .import_encrypted_backup(&dos_bytes, &pw, false)
        .unwrap_err();
    assert!(
        dos_err.contains("memory cost"),
        "unexpected error: {dos_err}"
    );
}

// --- v0.2.0: Offline CRL & OCSP Response Inspector ---

fn der_wrap(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

#[test]
fn test_crl_and_ocsp_inspection_and_hostile_der() {
    use rcgen::{
        CertificateRevocationListParams, KeyIdMethod, RevocationReason, RevokedCertParams,
        SerialNumber,
    };

    let now = time::OffsetDateTime::now_utc();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Test CRL CA");
    ca_params.distinguished_name = dn;
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let mut leaf_params = CertificateParams::new(vec!["revoked.example.test".to_string()]).unwrap();
    leaf_params.serial_number = Some(SerialNumber::from(vec![0x0A, 0x0B, 0x0C, 0x0D]));
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_issuer).unwrap();

    let crl = CertificateRevocationListParams {
        this_update: now - time::Duration::hours(1),
        next_update: now + time::Duration::days(7),
        crl_number: SerialNumber::from(42u64),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: SerialNumber::from(vec![0x0A, 0x0B, 0x0C, 0x0D]),
            revocation_time: now - time::Duration::minutes(30),
            reason_code: Some(RevocationReason::KeyCompromise),
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&ca_issuer)
    .unwrap();

    // Bundle PEM: CA + leaf + CRL -> verifies CRL signature & flags revoked bundle cert
    let bundle_pem = format!(
        "{}\n{}\n{}",
        ca_cert.pem(),
        leaf_cert.pem(),
        crl.pem().unwrap()
    );
    let rep = inspect_input_bytes(bundle_pem.as_bytes(), now.unix_timestamp()).unwrap();
    assert_eq!(rep.certificates.len(), 2);
    assert_eq!(rep.crls.len(), 1);
    assert_eq!(rep.crls[0].version, 2);
    assert_eq!(rep.crls[0].freshness_status, "current");
    assert_eq!(rep.crls[0].crl_number.as_deref(), Some("42"));
    assert_eq!(rep.crls[0].signature_verified_by_bundle_issuer, Some(true));
    assert_eq!(rep.crls[0].total_revoked, 1);
    assert_eq!(rep.crls[0].matched_bundle_cert_serials.len(), 1);
    assert!(rep.crls[0].revoked_entries[0]
        .reason
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase()
        .contains("compromise"));

    // Standalone DER CRL
    let der_rep = inspect_input_bytes(crl.der().as_ref(), now.unix_timestamp()).unwrap();
    assert_eq!(der_rep.format, "CRL (DER)");
    assert_eq!(der_rep.crls.len(), 1);

    // Non-successful OCSPResponse (tryLater = 3)
    let ocsp_try_later = der_wrap(0x30, &der_wrap(0x0A, &[3]));
    let tl_rep = inspect_input_bytes(&ocsp_try_later, now.unix_timestamp()).unwrap();
    assert_eq!(tl_rep.ocsp_responses.len(), 1);
    assert_eq!(tl_rep.ocsp_responses[0].response_status, "tryLater");

    // Synthetic successful BasicOCSPResponse (revoked status with keyCompromise reason)
    let sha256_alg = der_wrap(
        0x30,
        &[
            der_wrap(
                0x06,
                &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
            ),
            der_wrap(0x05, &[]),
        ]
        .concat(),
    );
    let cert_id = der_wrap(
        0x30,
        &[
            sha256_alg,
            der_wrap(0x04, &[0x11; 32]),
            der_wrap(0x04, &[0x22; 32]),
            der_wrap(0x02, &[0x0A, 0x0B, 0x0C, 0x0D]),
        ]
        .concat(),
    );
    let gen_time = |s: &str| der_wrap(0x18, s.as_bytes());
    let revoked_info = der_wrap(
        0xA1,
        &[
            gen_time("20261229000000Z"),
            der_wrap(0xA0, &der_wrap(0x0A, &[1])),
        ]
        .concat(),
    );
    let single_resp = der_wrap(
        0x30,
        &[
            cert_id,
            revoked_info,
            gen_time("20261229120000Z"),
            der_wrap(0xA0, &gen_time("20270105120000Z")),
        ]
        .concat(),
    );
    let responder_id = der_wrap(0xA2, &der_wrap(0x04, &[0xAA; 20]));
    let tbs = der_wrap(
        0x30,
        &[
            responder_id,
            gen_time("20261229120000Z"),
            der_wrap(0x30, &single_resp),
        ]
        .concat(),
    );
    let sig_alg = der_wrap(
        0x30,
        &der_wrap(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]),
    );
    let basic_resp = der_wrap(
        0x30,
        &[tbs, sig_alg, der_wrap(0x03, &[0x00, 0x01, 0x02])].concat(),
    );
    let ocsp_oid = der_wrap(
        0x06,
        &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01],
    );
    let resp_bytes = der_wrap(
        0xA0,
        &der_wrap(0x30, &[ocsp_oid, der_wrap(0x04, &basic_resp)].concat()),
    );
    let ocsp_ok = der_wrap(0x30, &[der_wrap(0x0A, &[0]), resp_bytes].concat());

    let ocsp_rep = inspect_input_bytes(&ocsp_ok, now.unix_timestamp()).unwrap();
    assert_eq!(ocsp_rep.ocsp_responses.len(), 1);
    assert_eq!(ocsp_rep.ocsp_responses[0].response_status, "successful");
    assert_eq!(
        ocsp_rep.ocsp_responses[0].response_type.as_deref(),
        Some("id-pkix-ocsp-basic")
    );
    assert_eq!(ocsp_rep.ocsp_responses[0].single_responses.len(), 1);
    let sr = &ocsp_rep.ocsp_responses[0].single_responses[0];
    assert_eq!(sr.cert_status, "revoked");
    assert_eq!(sr.revocation_reason.as_deref(), Some("keyCompromise"));
    assert_eq!(sr.serial_hex, "0a:0b:0c:0d");

    // Truncated / malformed OCSP DER fails cleanly without panic
    assert!(inspect_input_bytes(&ocsp_ok[..12], now.unix_timestamp()).is_err());
    assert!(inspect_input_bytes(&[0x30, 0x82, 0xff, 0xff], now.unix_timestamp()).is_err());
}

// --- v0.2.0: SSH known_hosts Hygiene & Key-Age ---

#[test]
fn test_ssh_known_hosts_and_key_age_classification() {
    assert_eq!(classify_key_age(None).0, "unknown");
    assert_eq!(classify_key_age(Some(10)).0, "ok");
    assert_eq!(classify_key_age(Some(400)).0, "aging");
    assert_eq!(classify_key_age(Some(800)).0, "rotate_recommended");

    let mut s1 = [0u8; 32];
    let mut s2 = [0u8; 32];
    getrandom::fill(&mut s1).unwrap();
    getrandom::fill(&mut s2).unwrap();
    let pk1 = SshPrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&s1)),
        "host1",
    )
    .unwrap()
    .public_key()
    .to_openssh()
    .unwrap();
    let pk2 = SshPrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&s2)),
        "host2",
    )
    .unwrap()
    .public_key()
    .to_openssh()
    .unwrap();

    let kh_text = format!(
        "# comment line\n\
         example.com {pk1}\n\
         example.com {pk1}\n\
         example.com {pk2}\n\
         |1|Zm9vYmFy|YmF6cXV4 {pk1}\n\
         @cert-authority * {pk1}\n\
         @revoked revoked.example {pk2}\n\
         ,,, {pk1}\n\
         badline onlytwo\n"
    );
    let (entries, summary, warnings) = audit_known_hosts_text(&kh_text);
    assert_eq!(summary.total_entries, 6);
    assert_eq!(summary.hashed_count, 1);
    assert_eq!(summary.unhashed_count, 5);
    assert_eq!(summary.duplicate_count, 1);
    assert_eq!(summary.conflict_count, 1);
    assert_eq!(summary.cert_authority_count, 1);
    assert_eq!(summary.revoked_count, 1);
    assert!(entries
        .iter()
        .any(|e| e.warnings.iter().any(|w| w.contains("wildcard"))));
    assert!(entries
        .iter()
        .filter(|e| e.marker.is_some())
        .all(|e| !e.warnings.iter().any(|w| w.contains("Unhashed hostname"))));
    assert!(warnings.iter().any(|w| w.contains("empty host field")));
    assert!(warnings.iter().any(|w| w.contains("conflicting")));

    // File helper reads cleanly
    let dir = TempDir::new().unwrap();
    let kh_path = dir.path().join("known_hosts");
    std::fs::write(&kh_path, &kh_text).unwrap();
    let file_rep = audit_known_hosts_file(&kh_path).unwrap();
    assert_eq!(file_rep.known_hosts_summary.total_entries, 6);
}
