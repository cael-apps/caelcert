use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use caelcert::age_wb::{
    decrypt_bytes, encrypt_bytes, generate_age_keypair, validate_age_header_limits,
    MAX_AGE_RECIPIENTS,
};
use caelcert::clipboard::{ClipboardBackend, SecretClipboard};
use caelcert::codecs::{run_codec, MAX_CODEC_INPUT_BYTES};
use caelcert::jwt::{decode_jwt, verify_jwt, JwtAlg};
use caelcert::local_ca::{generate_local_ca_bundle, LocalCaRequest};
use caelcert::sops::{
    create_new_session, open_sops_text, render_sops_encrypted, save_sops_file_atomic, SopsFormat,
};
use caelcert::ssh_audit::{audit_ssh_config_file, audit_ssh_config_text};
use caelcert::vault::{parse_env_bytes, EnvVault, KeyStore};
use caelcert::verify::{verify_minisign, verify_sigstore_bundle, verify_sshsig};
use caelcert::x509::{inspect_input_bytes, inspect_pkcs12_bytes, MAX_CERT_INPUT_BYTES};
use hmac::{Hmac, KeyInit, Mac};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use sha2::Sha256;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use zeroize::Zeroizing;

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

// --- X.509 & PKCS#12 ---

#[test]
fn test_x509_rejects_malformed_der_huge_pem_and_bad_p12() {
    // Deeply nested ASN.1 SEQUENCE bomb
    let mut nested = Vec::new();
    for _ in 0..128 {
        nested.extend_from_slice(&[0x30, 0x80]);
    }
    assert!(inspect_input_bytes(&nested, 1_700_000_000).is_err());

    // Random truncated DER
    assert!(inspect_input_bytes(&[0x30, 0x05, 0x02, 0x01], 1_700_000_000).is_err());

    // Huge PEM (> MAX_CERT_INPUT_BYTES)
    let huge = vec![b'A'; MAX_CERT_INPUT_BYTES + 10];
    assert!(inspect_input_bytes(&huge, 1_700_000_000).is_err());

    // Invalid PKCS#12 — password must never appear in error output
    let pw = Zeroizing::new("TopSecretP12Password!@#".to_string());
    let err = inspect_pkcs12_bytes(b"not a real p12 archive", &pw, 1_700_000_000).unwrap_err();
    assert!(!err.contains("TopSecretP12Password"));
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
    assert_eq!(report.chain[1].role, "root");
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
fn test_jwt_rejects_alg_none_and_hs_rs_confusion() {
    let now = 1_700_000_000;
    let payload_b64 = URL_SAFE_NO_PAD.encode(r#"{"sub":"alice","exp":1800000000}"#);

    // 1. alg: none MUST always fail verification
    let none_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#);
    let none_tok = format!("{none_hdr}.{payload_b64}.");
    let dec = decode_jwt(&none_tok, now).unwrap();
    assert!(dec.warnings.iter().any(|w| w.contains("alg: none")));
    let ver = verify_jwt(&none_tok, "secret", &[JwtAlg::HS256], now);
    assert!(!ver.signature_valid);
    assert!(ver.error.unwrap().contains("none"));

    // 2. HS256-with-public-key-PEM algorithm confusion attack
    let kp = KeyPair::generate().unwrap();
    let pub_pem = kp.public_key_pem();
    let hs_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let signing_in = format!("{hs_hdr}.{payload_b64}");
    let mut mac = Hmac::<Sha256>::new_from_slice(pub_pem.as_bytes()).unwrap();
    mac.update(signing_in.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    let forged = format!("{signing_in}.{sig_b64}");

    // Even if caller puts HS256 in the allowlist, key-type mismatch MUST block it!
    let confused = verify_jwt(&forged, &pub_pem, &[JwtAlg::HS256, JwtAlg::ES256], now);
    assert!(!confused.signature_valid);
    assert!(confused.error.unwrap().contains("confusion"));

    // 3. Valid HS256 with symmetric secret passes when allowlisted, fails when not allowlisted
    let secret = "super-secret-symmetric-key-at-least-32-bytes";
    let mut mac2 = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac2.update(signing_in.as_bytes());
    let good_sig = URL_SAFE_NO_PAD.encode(mac2.finalize().into_bytes());
    let good_tok = format!("{signing_in}.{good_sig}");
    assert!(verify_jwt(&good_tok, secret, &[JwtAlg::HS256], now).signature_valid);
    assert!(!verify_jwt(&good_tok, secret, &[JwtAlg::RS256], now).signature_valid);

    // 4. Remote jku/x5u header warnings
    let jku_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","jku":"https://evil.test/jwks"}"#);
    let jku_rep = decode_jwt(&format!("{jku_hdr}.{payload_b64}.sig"), now).unwrap();
    assert!(jku_rep.warnings.iter().any(|w| w.contains("jku")));

    // 5. Huge RSA JWK modulus (> 8192 bits) rejected before arithmetic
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
fn test_ssh_config_include_loop_and_weak_algs() {
    let dir = TempDir::new().unwrap();
    let cfg_a = dir.path().join("config_a");
    let cfg_b = dir.path().join("config_b");
    std::fs::write(
        &cfg_a,
        format!(
            "Include {}\nHost prod\n  HostName example.com\n  ForwardAgent yes\n  StrictHostKeyChecking no\n  KexAlgorithms diffie-hellman-group1-sha1\nHost prod\n  IdentityFile {}\n",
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

    // Hostile UNC IdentityFile must be flagged & blocked (never probed over SMB)
    let unc_cfg = audit_ssh_config_text("Host evil\n  IdentityFile \\\\attacker\\share\\key\n", "");
    assert!(unc_cfg.hosts[0]
        .warnings
        .iter()
        .any(|w| w.contains("Blocked UNC")));

    // Hostile malformed pubkey text returns warning, no panic
    let pasted = audit_ssh_config_text("Host x\n  User bob\n", "ssh-ed25519 NOT_VALID_BASE64\n");
    assert!(!pasted.warnings.is_empty());
}

// --- .env AEAD Vault ---

#[test]
fn test_vault_aead_roundtrip_tamper_and_no_plaintext_fallback() {
    let dir = TempDir::new().unwrap();
    let vault_path = dir.path().join("env-vault.cael");

    // 1. Failing keychain MUST fail closed and write NO file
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

    // 2. Working mock keystore encrypts at rest (no plaintext on disk!)
    let ks = MockKeyStore {
        key: Arc::new(Mutex::new(Ok(None))),
    };
    let vault = EnvVault::new(vault_path.clone(), ks.clone());
    vault
        .set_entry("dev", "API_KEY", "TOP_SECRET_ALPHA_99")
        .unwrap();
    let raw_disk = std::fs::read(&vault_path).unwrap();
    assert!(!String::from_utf8_lossy(&raw_disk).contains("TOP_SECRET_ALPHA_99"));

    // 3. Redacted listing omits values; diff exposes keys only
    let profiles = vault.list_profiles_redacted().unwrap();
    assert_eq!(profiles[0].keys, vec!["API_KEY"]);
    let diff = vault
        .diff_against_example("dev", b"API_KEY=\nDATABASE_URL=\n")
        .unwrap();
    assert_eq!(diff.missing_in_profile, vec!["DATABASE_URL"]);
    assert_eq!(diff.present_in_both, vec!["API_KEY"]);

    // 4. Non-UTF-8 .env lines skipped safely
    let parsed = parse_env_bytes(b"GOOD_KEY=value1\nBAD=\xff\xfe\nEXPORT_OK=yes\n").unwrap();
    assert_eq!(parsed.skipped_non_utf8_lines, 1);
    assert_eq!(parsed.entries.len(), 2);

    // 5. Tampered ciphertext byte fails AEAD auth
    let mut tampered = raw_disk.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xAA;
    std::fs::write(&vault_path, &tampered).unwrap();
    assert!(vault.list_profiles_redacted().is_err());

    // 6. Wrong master key fails AEAD auth
    std::fs::write(&vault_path, &raw_disk).unwrap();
    let wrong_ks = EnvVault::new(
        vault_path,
        MockKeyStore {
            key: Arc::new(Mutex::new(Ok(Some(Zeroizing::new([0x42u8; 32]))))),
        },
    );
    assert!(wrong_ks.list_profiles_redacted().is_err());
}

// --- SOPS & age ---

#[test]
fn test_sops_yaml_json_env_ini_roundtrip_tamper_and_alias_bomb() {
    let kp = generate_age_keypair();
    let id = Zeroizing::new(kp.secret_key.clone());

    for fmt in [
        SopsFormat::Yaml,
        SopsFormat::Json,
        SopsFormat::Env,
        SopsFormat::Ini,
    ] {
        let session = create_new_session(
            fmt,
            vec![kp.public_key.clone()],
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

        let reopened = open_sops_text(&rendered, Some(fmt), &id).unwrap();
        assert!(reopened.mac_valid);
        let pw_entry = reopened
            .entries
            .iter()
            .find(|(p, _, _, _)| p == "db.password")
            .expect("db.password entry present");
        assert_eq!(pw_entry.2.as_str(), "ultra_secret_pw_123");

        // Atomic file save check
        let dir = TempDir::new().unwrap();
        let out_file = dir.path().join("secret.sops");
        save_sops_file_atomic(&reopened, &out_file).unwrap();
        let disk = std::fs::read_to_string(&out_file).unwrap();
        assert!(!disk.contains("ultra_secret_pw_123"));
    }

    // Tampered YAML MAC must fail
    let session = create_new_session(
        SopsFormat::Json,
        vec![kp.public_key.clone()],
        vec![("token".to_string(), "secret".to_string())],
        None,
    )
    .unwrap();
    let rendered = render_sops_encrypted(&session).unwrap();
    let mut bad_json: serde_json::Value = serde_json::from_str(&rendered).unwrap();
    bad_json["sops"]["mac"] = serde_json::Value::String(
        "ENC[AES256_GCM,data:AA==,iv:AA==,tag:AA==,type:str]".to_string(),
    );
    assert!(open_sops_text(&bad_json.to_string(), Some(SopsFormat::Json), &id).is_err());

    // YAML alias bomb must be rejected immediately
    let alias_bomb = "a: &a [\"lol\",\"lol\"]\nb: &b [*a,*a]\n<<: *b\n";
    assert!(open_sops_text(alias_bomb, Some(SopsFormat::Yaml), &id).is_err());

    // Hostile SOPS key path injection must be rejected
    assert!(caelcert::sops::validate_sops_key_path("bad\n<<: *bomb").is_err());
    assert!(caelcert::sops::validate_sops_key_path("a..b").is_err());
    assert!(caelcert::sops::validate_sops_key_path("sec]evil=1").is_err());
}

#[test]
fn test_age_roundtrip_and_header_flood() {
    let kp = generate_age_keypair();
    let id = Zeroizing::new(kp.secret_key.clone());
    let ct = encrypt_bytes(b"offline-secret-payload", &[kp.public_key], None, true).unwrap();
    let pt = decrypt_bytes(&ct, Some(&id), None).unwrap();
    assert_eq!(pt.as_slice(), b"offline-secret-payload");

    // Passphrase roundtrip
    let pw = Zeroizing::new("correct horse battery staple".to_string());
    let ct_pw = encrypt_bytes(b"pw-secret", &[], Some(&pw), false).unwrap();
    let pt_pw = decrypt_bytes(&ct_pw, None, Some(&pw)).unwrap();
    assert_eq!(pt_pw.as_slice(), b"pw-secret");

    // Wrong passphrase rejected
    let wrong_pw = Zeroizing::new("wrong-passphrase".to_string());
    assert!(decrypt_bytes(&ct_pw, None, Some(&wrong_pw)).is_err());

    // Recipient stanza flood (> MAX_AGE_RECIPIENTS) rejected before Decryptor
    let mut flood = b"age-encryption.org/v1\n".to_vec();
    for _ in 0..(MAX_AGE_RECIPIENTS + 5) {
        flood.extend_from_slice(b"-> X25519 AAAA\nBBBB\n");
    }
    flood.extend_from_slice(b"--- AAAA\n");
    assert!(validate_age_header_limits(&flood).is_err());

    // Truncated armored file rejected
    assert!(validate_age_header_limits(b"-----BEGIN AGE ENCRYPTED FILE-----\nAAAA\n").is_err());
}

// --- Offline Artifact Verifier ---

#[test]
fn test_verify_rejects_forged_minisign_sshsig_and_sigstore() {
    assert!(!verify_minisign(b"hello", "invalid-pk", "invalid-sig").valid);
    assert!(
        !verify_sshsig(
            b"hello",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
            "file",
            "-----BEGIN SSH SIGNATURE-----\nbad\n-----END SSH SIGNATURE-----"
        )
        .valid
    );

    // Build real CA + leaf + wrong CA for Sigstore offline test
    let ca1_key = KeyPair::generate().unwrap();
    let mut ca1_params = CertificateParams::new(vec![]).unwrap();
    ca1_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca1_cert = ca1_params.self_signed(&ca1_key).unwrap();
    let ca1_issuer = Issuer::from_params(&ca1_params, &ca1_key);

    let ca2_key = KeyPair::generate().unwrap();
    let mut ca2_params = CertificateParams::new(vec![]).unwrap();
    ca2_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca2_cert = ca2_params.self_signed(&ca2_key).unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let leaf_params = CertificateParams::new(vec!["builder.example.test".to_string()]).unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca1_issuer).unwrap();

    let wrong_root = serde_json::json!({
        "certificateAuthorities": [{
            "certChain": { "certificates": [{ "rawBytes": STANDARD.encode(ca2_cert.der().as_ref()) }] }
        }],
        "tlogs": []
    });
    let bundle = serde_json::json!({
        "verificationMaterial": {
            "certificate": { "rawBytes": STANDARD.encode(leaf_cert.der().as_ref()) }
        },
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": STANDARD.encode(r#"{"subject":[{"digest":{"sha256":"0000"}}]}"#),
            "signatures": [{ "sig": STANDARD.encode([0u8; 64]) }]
        }
    });
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let rep = verify_sigstore_bundle(
        b"artifact",
        &bundle.to_string(),
        &wrong_root.to_string(),
        now,
    );
    assert!(!rep.valid);
    assert!(rep
        .checks
        .iter()
        .any(|c| c.name == "cert_chain" && !c.passed));
    let _ = ca1_cert;
}

// --- Clipboard Hygiene ---

#[test]
fn test_clipboard_auto_clear_respects_hash_and_generation() {
    let mock = Arc::new(MockClipboard::default());
    let clip = SecretClipboard::new(mock.clone());

    let gen1 = clip
        .copy_with_auto_clear("secret-one", Duration::from_secs(60))
        .unwrap();
    // User overwrites clipboard with unrelated text -> must NOT be wiped!
    mock.write_secret("user-unrelated-text").unwrap();
    assert!(!clip.clear_if_matching(gen1).unwrap());
    assert_eq!(
        mock.read_text().unwrap().unwrap().as_str(),
        "user-unrelated-text"
    );

    // Matching secret IS cleared
    let gen2 = clip
        .copy_with_auto_clear("secret-two", Duration::from_secs(60))
        .unwrap();
    let gen3 = clip
        .copy_with_auto_clear("secret-three", Duration::from_secs(60))
        .unwrap();
    // Stale generation MUST NOT clear newer secret!
    assert!(!clip.clear_if_matching(gen2).unwrap());
    assert_eq!(mock.read_text().unwrap().unwrap().as_str(), "secret-three");
    // Current generation clears it cleanly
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
