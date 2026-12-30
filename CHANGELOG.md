# Changelog

All notable changes to **CaelCert** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-29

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

### Changed
- Upgraded SOPS editor to `getsops/sops` v3 traversal-order SHA-512 MAC, multi-recipient `sops.age[]` wrapping (including mixed `age1...` + `age1pq1...`), YAML/JSON lists inheriting parent key AAD, typed scalars, `mac_only_encrypted`, and `encrypted_regex`.
- Hardened offline Sigstore bundle verification with multi-hop `leaf -> intermediate(s) -> root` chain walking, `CodeSigning` EKU enforcement, Fulcio OIDC issuer extraction, and constant-time Rekor `canonicalizedBody` binding (blocking grafted unrelated Rekor entries).
- Added pure-Rust post-quantum (PQC) support: `age1pq1...` / X-Wing (`ML-KEM-768 + X25519`) in `age` & SOPS, NIST FIPS 203/204/205 OID recognition + `quantum_status` in X.509 inspector, cryptographic chain signature verification, FIPS 205 `SLH-DSA-SHA2-128s` Minisign verification/label, and OpenSSH PQ hybrid KEX detection (`mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`).
- Removed the static `Strictly Offline` sidebar badge and localized all workbench UI strings into `locales/en-US.json` under `caelcert.*`.
- Expanded integration tests (all 12 JWT algorithms + JWK/JWKS/X.509, `.p12`/CSR/DER/forged chain/PQC OIDs, SOPS v3 features, `age` classic/PQ/SSH, upstream Minisign Ed25519 & SLH-DSA vectors, SSHSIG, 2-hop Sigstore + Rekor checkpoint & SET + grafting attack) and Tier 2 Playwright E2E panel rendering checks.
- Aligned window geometry with HiDPI logical pixels and multi-monitor clamping, added `AppEvent::FocusWindow` for single-instance focus, synced WebView background/theme and live theme announcements, rebuilt `#pref-color-theme` on reload, and wired the `ram_metrics` status bar timer.
- Added the full **66-locale offline catalog baseline** (`locales/*.json` and `locales/README.md` AI-translation disclosure) and replaced `THIRD_PARTY_LICENSES.md` with CaelCert's actual `Cargo.toml` dependencies.
