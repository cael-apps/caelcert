# Changelog

All notable changes to **CaelCert** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial **CaelCert** (`v0.1.0`) workbench built on `cael-kit v0.10.0` (`tao` + `wry` + vanilla JS/CSS).
- Zero-network dependency guard (`tests/integration/zero_network_test.rs`) enforcing zero third-party HTTP/socket/TLS client crates in `Cargo.lock`.
- X.509 & PKCS inspector (PEM, DER, CSR, `.pfx`/`.p12`) with chain ordering, SANs, KU/EKU, weak-crypto warnings, expiry timelines, and zeroized password handling.
- Offline JWT/JWK decoder and strict-allowlist verifier (`HS*`, `RS*`, `PS*`, `ES256/384`, `EdDSA`) unconditionally rejecting `alg: none` and HS/RS algorithm-confusion attacks.
- `rcgen` local dev CA generator (Root CA + Leaf and Self-Signed) with manual OS trust-store install/uninstall instructions.
- Strictly read-only `~/.ssh/config` and public-key auditor with `Include`-loop defense, duplicate host detection, and weak-algorithm findings.
- OS-keychain-keyed XChaCha20-Poly1305 AEAD `.env` vault (never downgrades to plaintext when keyring unavailable), redacted-by-default UI, and `.env.example` key-only diff.
- Clipboard hygiene with Windows monitor/history/cloud-sync exclusion and SHA-256 + generation-checked auto-clear.
- Zero-plaintext-temp pure-Rust SOPS v3 editor (`age` backend, YAML/JSON/ENV/INI, rejecting YAML anchors/aliases/merge keys, verifying path AAD and SHA-512 MAC).
- Pure-Rust `age` (`rage`) encryption/decryption workbench with header/stanza flood checks and capped `scrypt` work factor.
- Offline Minisign, SSHSIG, and SLSA/Sigstore bundle verifier (local `trusted_root.json`, DSSE PAE, Fulcio CA chain, Rekor RFC 6962 inclusion proof, signed checkpoint / SET).
- Offline codec & hash scratchpad (Base64, Base64URL, hex, URL-encode, SHA-256, SHA-512, BLAKE3).
- Bespoke emerald/teal shield-and-keyhole squircle application icons.
- Hostile-input integration test suite (`tests/integration/hostile_input_tests.rs`).
