# Changelog

All notable changes to **CaelCert** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2027-01-02

### Added
- **`caelcert run` & `caelcert profiles` CLI helper:** Inject OS-keychain `.env` vault secrets directly into a child process environment in memory without writing plaintext `.env` files to disk (`--profile|-p`, `--no-override`, `--allow-missing`, strict `--` separator so child flags pass verbatim, direct spawn with zero shell invocation, Windows parent-console attach on release builds). `caelcert profiles` lists profile names and key counts only.
- **Encrypted Vault Backup & Restore (Argon2id + XChaCha20-Poly1305):** Export all profiles or a single profile to a passphrase-protected `.caelvault` bundle (minimum 12-character passphrase, canonical AAD binding KDF parameters/version/salt/nonce, strict pre-KDF DoS parameter bounds) and restore with merge or overwrite modes.
- **Offline CRL & OCSP Response Inspector:** Parse X.509 v2 CRLs (PEM/DER, freshness status, CRL number, reason codes, issuer signature verification, bundle certificate serial cross-check) and RFC 6960 OCSP responses (PEM/DER, `BasicOCSPResponse` single statuses, responder ID, embedded certs, signature verification) directly inside the Certificates tab.
- **Read-Only SSH `known_hosts` Hygiene & Key-Age Auditor:** Parse `known_hosts` files or pasted text (hashed vs. unhashed hostnames, `@cert-authority`/`@revoked` markers, bare `*` wildcards, weak keys, duplicates, conflicting fingerprints) and show `.pub` key file age rotation guidance (365d / 730d thresholds).
- **README Screenshots:** Captured PII-free Light and Dark `docs/screenshots/{light,dark}.png` via `scripts/capture_screenshots.py`.
- **Preferences → Performance Category:** Exposed `show_ram_metrics` status-bar toggle (zero polling when off) and `gpu_acceleration` toggle (restart required) with full 66-locale translations and CLDR plural key `caelcert.count.entries`.

### Changed
- Bumped version to `0.2.0` (`Cargo.toml`, `build.rs`, `assets/app.js`, `ui-test/mock.js`).
- Updated `cael-kit` to `v0.11.0` and patched `zbus` in `Cargo.lock` (`RUSTSEC-2026-0752`).
- Aligned `src/config.rs` defaults with `cael-app-template` constants (`ACCENT_VALUE_DEFAULT`, `FONT_VALUE_DEFAULT`, `DEFAULT_ZOOM_PERCENT`).
- Hardened keyboard accessibility and RTL isolation: added `Home`/`End` navigation on `#tool-nav`, `F6`/`Shift+F6` landmark focus cycling, `>= 24×24px` `.btn-compact` hit targets, scrollable `.table-wrapper` containers and contextual `aria-label`s on Vault/SOPS row buttons, and explicit LTR isolation on `.field-textarea`, `.code-block`, and `.mono`.
- Updated CLI Tier 2B help output (`EXIT CODES`, `EXAMPLES`, `--no-color` acceptance) and enabled strict 66-locale validation (`--strict`) in GitHub Actions, Forgejo CI, and `README.md`.
- Adopted accessible `.table-wrapper` sticky-header table regions (`role="region"`, `<caption>`, `<th scope="col">`) and explicit form hint wiring (`aria-describedby`) across Certificates, SSH Audit, and `.env` Vault backup controls.
- Extended all 66 locale catalogs with the new `v0.2.0` `caelcert.*` keys.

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
