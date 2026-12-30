use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use caelcert::age_wb::{encrypt_bytes, generate_age_keypair};
use caelcert::local_ca::{generate_local_ca_bundle, LocalCaRequest};
use caelcert::sops::{create_new_session, render_sops_encrypted, SopsFormat};
use hmac::{Hmac, KeyInit, Mac};
use p12_keystore::{
    Certificate as P12Cert, KeyStore, KeyStoreEntry, PrivateKey as P12PrivKey, PrivateKeyChain,
};
use p256::ecdsa::signature::Signer as P256Signer;
use p256::ecdsa::{DerSignature as P256DerSig, Signature as P256Sig, SigningKey as P256SigningKey};
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding as Pkcs8LineEnding};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rsa::sha2::{Digest, Sha256};
use serde_json::json;
use ssh_key::private::{Ed25519Keypair, KeypairData};
use ssh_key::{HashAlg, LineEnding, PrivateKey as SshPrivateKey, SshSig};
use std::fs;
use std::path::PathBuf;
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

fn write(base: &std::path::Path, rel: &str, bytes: &[u8]) {
    let p = base.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).expect("create fixture subdir");
    }
    fs::write(&p, bytes).expect("write fixture file");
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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out_root = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("fixtures").join("generated"));
    if out_root.exists() {
        fs::remove_dir_all(&out_root)?;
    }
    fs::create_dir_all(&out_root)?;

    // ------------------------------------------------------------------
    // 01-certs: chain.pem, self-signed.crt, request.csr, bundle.p12
    // ------------------------------------------------------------------
    let ca_bundle = generate_local_ca_bundle(&LocalCaRequest {
        mode: "root_and_leaf".to_string(),
        common_name: "dev.example.test".to_string(),
        organization: "CaelCert Demo".to_string(),
        sans: vec!["dev.example.test".to_string(), "127.0.0.1".to_string()],
        ca_days: 365,
        leaf_days: 90,
        key_alg: "ecdsa_p256".to_string(),
    })?;
    let fullchain = ca_bundle.meta.fullchain_pem.as_deref().unwrap();
    write(&out_root, "01-certs/chain.pem", fullchain.as_bytes());

    let self_bundle = generate_local_ca_bundle(&LocalCaRequest {
        mode: "self_signed".to_string(),
        common_name: "self.example.test".to_string(),
        organization: "CaelCert Demo".to_string(),
        sans: vec!["self.example.test".to_string(), "127.0.0.1".to_string()],
        ca_days: 90,
        leaf_days: 90,
        key_alg: "ed25519".to_string(),
    })?;
    write(
        &out_root,
        "01-certs/self-signed.crt",
        self_bundle.meta.ca_cert_pem.as_bytes(),
    );

    let csr_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut csr_params = CertificateParams::new(vec!["csr.example.test".to_string()])?;
    let mut csr_dn = DistinguishedName::new();
    csr_dn.push(DnType::CommonName, "csr.example.test");
    csr_params.distinguished_name = csr_dn;
    let csr = csr_params.serialize_request(&csr_key)?;
    write(&out_root, "01-certs/request.csr", csr.pem()?.as_bytes());

    // PKCS#12 (.p12) with password "test-p12-pass" containing private key + leaf + CA chain
    let p12_leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let now = OffsetDateTime::now_utc();
    let mut p12_ca_params = CertificateParams::default();
    let mut p12_ca_dn = DistinguishedName::new();
    p12_ca_dn.push(DnType::CommonName, "CaelCert PKCS12 Demo Root CA");
    p12_ca_params.distinguished_name = p12_ca_dn;
    p12_ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p12_ca_params.not_before = now - Duration::minutes(5);
    p12_ca_params.not_after = now + Duration::days(365);
    p12_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let p12_ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let p12_ca_cert = p12_ca_params.self_signed(&p12_ca_key)?;
    let p12_issuer = Issuer::from_params(&p12_ca_params, &p12_ca_key);

    let mut p12_leaf_params = CertificateParams::new(vec!["p12.example.test".to_string()])?;
    let mut p12_leaf_dn = DistinguishedName::new();
    p12_leaf_dn.push(DnType::CommonName, "p12.example.test");
    p12_leaf_params.distinguished_name = p12_leaf_dn;
    p12_leaf_params.is_ca = IsCa::NoCa;
    p12_leaf_params.not_before = now - Duration::minutes(5);
    p12_leaf_params.not_after = now + Duration::days(90);
    p12_leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let p12_leaf_cert = p12_leaf_params.signed_by(&p12_leaf_key, &p12_issuer)?;

    let mut ks = KeyStore::new();
    let chain = PrivateKeyChain::new(
        b"caelcert-demo".to_vec(),
        P12PrivKey::from_der(p12_leaf_key.serialized_der())?,
        vec![
            P12Cert::from_der(p12_leaf_cert.der().as_ref())?,
            P12Cert::from_der(p12_ca_cert.der().as_ref())?,
        ],
    );
    ks.add_entry("demo", KeyStoreEntry::PrivateKeyChain(chain));
    let p12_bytes = ks.writer("test-p12-pass").write()?;
    write(&out_root, "01-certs/bundle.p12", &p12_bytes);

    // ------------------------------------------------------------------
    // 02-jwt: valid HS256, valid ES256, forged alg:none, HS/RS confusion
    // ------------------------------------------------------------------
    let exp = now.unix_timestamp() + 86_400 * 30;
    let iat = now.unix_timestamp() - 60;
    let payload_json = serde_json::to_string(&json!({
        "sub": "demo-user",
        "iss": "https://auth.example.test",
        "aud": "caelcert-demo",
        "iat": iat,
        "exp": exp,
        "role": "developer"
    }))?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());

    let hs_secret = "caelcert-demo-hmac-secret-at-least-32-bytes";
    let hs_hdr_b64 = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let hs_input = format!("{hs_hdr_b64}.{payload_b64}");
    let mut mac = Hmac::<Sha256>::new_from_slice(hs_secret.as_bytes())?;
    mac.update(hs_input.as_bytes());
    let hs_sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    write(
        &out_root,
        "02-jwt/valid-hs256.jwt.txt",
        format!("{hs_input}.{hs_sig_b64}").as_bytes(),
    );
    write(&out_root, "02-jwt/hs256-secret.txt", hs_secret.as_bytes());

    let mut p256_seed = [0u8; 32];
    getrandom::fill(&mut p256_seed)?;
    let p256_sk = P256SigningKey::from_bytes(&p256_seed.into())?;
    let p256_vk = p256_sk.verifying_key();
    let es_pub_pem = p256_vk.to_public_key_pem(Pkcs8LineEnding::LF)?;
    let es_hdr_b64 = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"JWT","kid":"demo-es256"}"#);
    let es_input = format!("{es_hdr_b64}.{payload_b64}");
    let es_sig: P256Sig = p256_sk.sign(es_input.as_bytes());
    let es_sig_b64 = URL_SAFE_NO_PAD.encode(es_sig.to_bytes());
    write(
        &out_root,
        "02-jwt/valid-es256.jwt.txt",
        format!("{es_input}.{es_sig_b64}").as_bytes(),
    );
    write(&out_root, "02-jwt/es256-pub.pem", es_pub_pem.as_bytes());

    let none_hdr_b64 = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#);
    write(
        &out_root,
        "02-jwt/forged-alg-none.jwt.txt",
        format!("{none_hdr_b64}.{payload_b64}.").as_bytes(),
    );

    let mut conf_mac = Hmac::<Sha256>::new_from_slice(es_pub_pem.as_bytes())?;
    conf_mac.update(hs_input.as_bytes());
    let conf_sig_b64 = URL_SAFE_NO_PAD.encode(conf_mac.finalize().into_bytes());
    write(
        &out_root,
        "02-jwt/forged-hs256-confusion.jwt.txt",
        format!("{hs_input}.{conf_sig_b64}").as_bytes(),
    );

    // ------------------------------------------------------------------
    // 03-ssh: include loop, duplicate host, weak algs, ed25519 pubkey
    // ------------------------------------------------------------------
    let mut ssh_seed = [0u8; 32];
    getrandom::fill(&mut ssh_seed)?;
    let ssh_ed = Ed25519Keypair::from_seed(&ssh_seed);
    let ssh_priv = SshPrivateKey::new(KeypairData::Ed25519(ssh_ed), "caelcert-demo")?;
    let ssh_pub_openssh = ssh_priv.public_key().to_openssh()?;

    let ssh_config = "\
Include include-loop.conf

Host prod
  HostName prod.example.test
  User deploy
  Port 22
  ForwardAgent yes
  StrictHostKeyChecking no
  KexAlgorithms diffie-hellman-group1-sha1
  IdentityFile ~/.ssh/nonexistent_caelcert_key

Host prod
  HostName prod-backup.example.test
  User deploy
  Ciphers aes128-cbc
";
    let ssh_loop = "Include config\n";
    write(&out_root, "03-ssh/config", ssh_config.as_bytes());
    write(&out_root, "03-ssh/include-loop.conf", ssh_loop.as_bytes());
    write(
        &out_root,
        "03-ssh/demo_ed25519.pub",
        format!("{ssh_pub_openssh}\n").as_bytes(),
    );

    // ------------------------------------------------------------------
    // 04-env: sample.env & sample.env.example
    // ------------------------------------------------------------------
    let sample_env = "\
# CaelCert demo environment file
API_KEY=demo_live_token_replace_me
DATABASE_URL=postgres://app:demo@db.example.test:5432/appdb
STRIPE_WEBHOOK_SECRET=whsec_demo_example_value
FEATURE_FLAG=true
";
    let sample_env_example = "\
API_KEY=
DATABASE_URL=
STRIPE_WEBHOOK_SECRET=
REDIS_URL=
";
    write(&out_root, "04-env/sample.env", sample_env.as_bytes());
    write(
        &out_root,
        "04-env/sample.env.example",
        sample_env_example.as_bytes(),
    );

    // ------------------------------------------------------------------
    // 05-sops: age identity/recipient, YAML/JSON SOPS, tampered, alias bomb
    // ------------------------------------------------------------------
    let age_kp = generate_age_keypair();
    write(
        &out_root,
        "05-sops/age-identity.txt",
        format!("{}\n", age_kp.secret_key).as_bytes(),
    );
    write(
        &out_root,
        "05-sops/age-recipient.txt",
        format!("{}\n", age_kp.public_key).as_bytes(),
    );

    let sops_yaml_session = create_new_session(
        SopsFormat::Yaml,
        vec![age_kp.public_key.clone()],
        vec![
            (
                "db.password".to_string(),
                "demo-sops-db-password-42".to_string(),
            ),
            ("api.token".to_string(), "demo-api-token-xyz".to_string()),
            ("env_unencrypted".to_string(), "staging".to_string()),
        ],
        None,
    )?;
    let sops_yaml = render_sops_encrypted(&sops_yaml_session)?;
    write(&out_root, "05-sops/secrets.sops.yaml", sops_yaml.as_bytes());

    let sops_json_session = create_new_session(
        SopsFormat::Json,
        vec![age_kp.public_key.clone()],
        vec![
            (
                "service.secret".to_string(),
                "demo-json-secret-99".to_string(),
            ),
            ("region_unencrypted".to_string(), "us-east".to_string()),
        ],
        None,
    )?;
    let sops_json = render_sops_encrypted(&sops_json_session)?;
    write(&out_root, "05-sops/secrets.sops.json", sops_json.as_bytes());

    let mut tampered: serde_json::Value = serde_json::from_str(&sops_json)?;
    tampered["sops"]["mac"] = json!("ENC[AES256_GCM,data:AAAA,iv:AAAA,tag:AAAA,type:str]");
    write(
        &out_root,
        "05-sops/tampered-mac.sops.json",
        serde_json::to_string_pretty(&tampered)?.as_bytes(),
    );

    let alias_bomb = "\
a: &a [\"lol\", \"lol\", \"lol\"]
b: &b [*a, *a, *a]
c: &c [*b, *b, *b]
<<: *c
";
    write(
        &out_root,
        "05-sops/yaml-alias-bomb.yaml",
        alias_bomb.as_bytes(),
    );

    // ------------------------------------------------------------------
    // 06-age: armored recipient ciphertext & passphrase ciphertext
    // ------------------------------------------------------------------
    let age_ct_armor = encrypt_bytes(
        b"Hello from CaelCert pure-Rust age workbench!\n",
        std::slice::from_ref(&age_kp.public_key),
        None,
        true,
    )?;
    write(&out_root, "06-age/message.txt.age", &age_ct_armor);

    let age_pw = Zeroizing::new("caelcert-demo-passphrase".to_string());
    let age_ct_pw = encrypt_bytes(
        b"Decrypted via scrypt passphrase!\n",
        &[],
        Some(&age_pw),
        false,
    )?;
    write(&out_root, "06-age/passphrase.age", &age_ct_pw);

    // ------------------------------------------------------------------
    // 07-verify: SSHSIG + offline SLSA/Sigstore DSSE bundle
    // ------------------------------------------------------------------
    let artifact = b"CaelCert demo release artifact v0.1.0\n";
    let artifact_sha256 = hex::encode(Sha256::digest(artifact));
    write(&out_root, "07-verify/artifact.txt", artifact);

    let ssh_sig = SshSig::sign(&ssh_priv, "file", HashAlg::Sha256, artifact)?;
    write(
        &out_root,
        "07-verify/artifact.txt.sig",
        ssh_sig.to_pem(LineEnding::LF)?.as_bytes(),
    );
    write(
        &out_root,
        "07-verify/demo_ed25519.pub",
        format!("{ssh_pub_openssh}\n").as_bytes(),
    );

    // Valid offline Sigstore DSSE bundle using P-256 CA1 + leaf (and wrong CA2 root)
    let sg_ca1_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut sg_ca1_params = CertificateParams::default();
    let mut sg_ca1_dn = DistinguishedName::new();
    sg_ca1_dn.push(DnType::CommonName, "CaelCert Demo Trusted CA");
    sg_ca1_params.distinguished_name = sg_ca1_dn;
    sg_ca1_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    sg_ca1_params.not_before = now - Duration::minutes(5);
    sg_ca1_params.not_after = now + Duration::days(365);
    let sg_ca1_cert = sg_ca1_params.self_signed(&sg_ca1_key)?;
    let sg_ca1_issuer = Issuer::from_params(&sg_ca1_params, &sg_ca1_key);

    let sg_ca2_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut sg_ca2_params = CertificateParams::default();
    let mut sg_ca2_dn = DistinguishedName::new();
    sg_ca2_dn.push(DnType::CommonName, "CaelCert Demo Untrusted Other CA");
    sg_ca2_params.distinguished_name = sg_ca2_dn;
    sg_ca2_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    sg_ca2_params.not_before = now - Duration::minutes(5);
    sg_ca2_params.not_after = now + Duration::days(365);
    let sg_ca2_cert = sg_ca2_params.self_signed(&sg_ca2_key)?;

    let mut sg_leaf_seed = [0u8; 32];
    getrandom::fill(&mut sg_leaf_seed)?;
    let sg_leaf_sk = P256SigningKey::from_bytes(&sg_leaf_seed.into())?;
    let sg_leaf_pkcs8_pem = sg_leaf_sk.to_pkcs8_pem(Pkcs8LineEnding::LF)?;
    let sg_leaf_rcgen = KeyPair::from_pem(&sg_leaf_pkcs8_pem)?;
    let mut sg_leaf_params = CertificateParams::new(vec!["builder.example.test".to_string()])?;
    let mut sg_leaf_dn = DistinguishedName::new();
    sg_leaf_dn.push(DnType::CommonName, "builder.example.test");
    sg_leaf_params.distinguished_name = sg_leaf_dn;
    sg_leaf_params.is_ca = IsCa::NoCa;
    sg_leaf_params.not_before = now - Duration::minutes(5);
    sg_leaf_params.not_after = now + Duration::days(30);
    sg_leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
    let sg_leaf_cert = sg_leaf_params.signed_by(&sg_leaf_rcgen, &sg_ca1_issuer)?;

    let dsse_type = "application/vnd.in-toto+json";
    let statement = serde_json::to_vec(&json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{
            "name": "artifact.txt",
            "digest": { "sha256": artifact_sha256 }
        }],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": { "buildDefinition": { "buildType": "demo" } }
    }))?;
    let pae = dsse_pae(dsse_type, &statement);
    let dsse_sig: P256DerSig = sg_leaf_sk.sign(&pae);

    let sigstore_bundle = json!({
        "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.2",
        "verificationMaterial": {
            "certificate": {
                "rawBytes": STANDARD.encode(sg_leaf_cert.der().as_ref())
            }
        },
        "dsseEnvelope": {
            "payloadType": dsse_type,
            "payload": STANDARD.encode(&statement),
            "signatures": [{
                "sig": STANDARD.encode(dsse_sig.to_bytes())
            }]
        }
    });
    let trusted_root = json!({
        "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
        "certificateAuthorities": [{
            "certChain": {
                "certificates": [{ "rawBytes": STANDARD.encode(sg_ca1_cert.der().as_ref()) }]
            }
        }],
        "tlogs": []
    });
    let wrong_root = json!({
        "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
        "certificateAuthorities": [{
            "certChain": {
                "certificates": [{ "rawBytes": STANDARD.encode(sg_ca2_cert.der().as_ref()) }]
            }
        }],
        "tlogs": []
    });

    write(
        &out_root,
        "07-verify/sigstore-bundle.json",
        serde_json::to_string_pretty(&sigstore_bundle)?.as_bytes(),
    );
    write(
        &out_root,
        "07-verify/trusted_root.json",
        serde_json::to_string_pretty(&trusted_root)?.as_bytes(),
    );
    write(
        &out_root,
        "07-verify/wrong_root.json",
        serde_json::to_string_pretty(&wrong_root)?.as_bytes(),
    );

    // ------------------------------------------------------------------
    // 08-codecs & README-MANUAL-TEST.txt
    // ------------------------------------------------------------------
    write(
        &out_root,
        "08-codecs/sample.txt",
        b"CaelCert offline codec & hash test\n",
    );

    let readme = format!(
        "\
CaelCert Manual Test Fixtures
=============================
Generated strictly offline into fixtures/generated/ (gitignored).

Passwords & Keys:
- 01-certs/bundle.p12 password:  test-p12-pass
- 02-jwt/hs256-secret.txt:       {hs_secret}
- 05-sops/age-identity.txt:      {age_sec}
- 05-sops/age-recipient.txt:     {age_pub}
- 06-age/passphrase.age:         caelcert-demo-passphrase
- 07-verify SSHSIG namespace:    file
- 07-verify Sigstore CA1:        trusted_root.json (PASS)
- 07-verify Sigstore CA2:        wrong_root.json (FAIL cert_chain)

Expected Outcomes:
- 01-certs: chain.pem shows leaf -> root; bundle.p12 opens with test-p12-pass and hides private key bytes.
- 02-jwt: valid-hs256 passes only with HS256 allowlisted; valid-es256 passes with es256-pub.pem + ES256;
          forged-alg-none always fails; forged-hs256-confusion fails key-type mismatch even with HS256 checked.
- 03-ssh: config breaks Include loop cleanly and flags duplicate Host, ForwardAgent, StrictHostKeyChecking,
          weak Kex/Ciphers, and missing IdentityFile; demo_ed25519.pub shows SHA-256 fingerprint.
- 04-env: Import sample.env into Vault (stored encrypted via Windows Credential Manager master key),
          diff against sample.env.example (missing REDIS_URL, extra FEATURE_FLAG), test Reveal/Copy auto-clear.
- 05-sops: Open secrets.sops.yaml / secrets.sops.json with age-identity.txt (MAC VERIFIED);
           tampered-mac.sops.json and yaml-alias-bomb.yaml must be rejected.
- 06-age: Decrypt message.txt.age with 05-sops/age-identity.txt; decrypt passphrase.age with caelcert-demo-passphrase.
- 07-verify: SSHSIG artifact.txt + artifact.txt.sig + demo_ed25519.pub (namespace: file) -> VERIFIED;
             Sigstore sigstore-bundle.json + artifact.txt passes with trusted_root.json, fails with wrong_root.json.
",
        age_sec = age_kp.secret_key,
        age_pub = age_kp.public_key
    );
    write(&out_root, "README-MANUAL-TEST.txt", readme.as_bytes());

    println!(
        "Generated CaelCert manual test fixtures in {}",
        out_root.display()
    );
    Ok(())
}
