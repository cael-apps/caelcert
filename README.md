# CaelCert

Strictly offline crypto, X.509 certificate, JWT/JWK, `.env` vault, SOPS/`age`, and offline artifact-signing workbench for Windows and Linux, built in pure Rust + vanilla HTML/CSS/JS on [`cael-kit`](https://github.com/cael-apps/cael-kit).

## Capabilities (`v0.1.0`)

- **X.509 & PKCS Inspector:** Parse PEM, DER, CSR, and PKCS#12 (`.pfx`/`.p12`, password kept in zeroized memory); cryptographically verify certificate chain signatures (not just DN/AKI matching); inspect SANs, key usage / extended key usage, weak-crypto warnings (MD5, SHA-1, RSA < 2048, EC < 256), **NIST FIPS 203/204/205 post-quantum OIDs** (`ML-DSA`, `SLH-DSA`, `ML-KEM`) with quantum status indicators, and expiry timelines. Private key material is never displayed.
- **JWT / JWK Offline Workbench:** Decode headers/payloads/`exp`/`nbf`/`iat` claims (with clock-skew diagnostics) and verify signatures (`HS256/384/512`, `RS256/384/512`, `PS256/384/512`, `ES256/384`, `EdDSA`) against pasted HMAC secrets (`hex:`/`b64:`), PEM SPKI/certs, or JWK/JWKS using an explicit strict algorithm allowlist. Always rejects `alg: none` and HS/RS algorithm-confusion attacks, and flags remote `jku`/`x5u` headers.
- **Local Dev CA Generator:** Generate self-signed certificates or Root CA + Leaf certificate bundles with SANs (`rcgen`, exportable for `CaelTap` or local dev servers) plus manual OS trust-store install/uninstall instructions. Never modifies your OS trust store automatically. *(Note: local ML-DSA CA certificate generation is planned for `v0.2` to avoid pulling in the C/CMake `aws-lc-rs` backend during `v0.1.0`.)*
- **Read-Only SSH Config & Key Auditor:** Inspect `~/.ssh/config` (or chosen/pasted config) and `.pub` keys with `Include`-loop protection, duplicate host detection, missing `IdentityFile` checks (existence only — private keys are never read), **post-quantum hybrid KEX detection** (`mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`), weak-algorithm findings, and SHA-256 key fingerprints.
- **`.env` OS-Keychain Vault:** Store per-project `.env` profiles in a local XChaCha20-Poly1305 AEAD-sealed file (`env-vault.cael`) encrypted by a 256-bit random master key held in your OS keychain (Windows Credential Manager / Linux Secret Service). Handles Windows' 2.5 KiB per-entry cap cleanly and never downgrades to plaintext when the keyring is unavailable. Redacted-by-default UI, `.env.example` key-only diff, and ephemeral clipboard copy with Windows monitor/history/cloud-sync exclusion and SHA-256-verified auto-clear.
- **SOPS Encrypted File Editor (Zero Plaintext Temp Files):** Pure-Rust `getsops/sops` v3 editor (`age` recipient backend, including multi-recipient `sops.age[]` and mixed `age1...` / `age1pq1...` recipients) for YAML, JSON, ENV, and INI files. Supports YAML/JSON lists, typed scalars (`str`, `int`, `float`, `bool`), `mac_only_encrypted`, and `encrypted_regex`. Strictly rejects YAML anchors/aliases/merge keys/custom tags, verifies AES-256-GCM path AADs and the v3 traversal-order SHA-512 MAC before showing values, keeps decrypted secrets strictly in zeroized memory, and re-encrypts atomically on save.
- **Pure-Rust `age` (`rage`) Workbench:** Generate **post-quantum hybrid X-Wing (`age1pq1...`, ML-KEM-768 + X25519)** and classic `x25519` (`age1...`) keypairs, and encrypt/decrypt text or files for `age1pq1...` / `age1...` recipients, SSH public keys (`ssh-ed25519` / `ssh-rsa`), or `scrypt` passphrases (work-factor capped on decrypt) with header/stanza flood checks.
- **Offline Artifact Signature Verifier:** Verify **Minisign** (`.minisig`, supporting both `Ed25519` and post-quantum FIPS 205 `SLH-DSA-SHA2-128s`), **OpenSSH signatures** (`ssh-keygen -Y` / `SSHSIG` with required namespace), and **SLSA / Sigstore bundles** (`.sigstore.json` against a local `trusted_root.json`, including multi-hop `leaf -> intermediate(s) -> root` chain walk, `CodeSigning` EKU enforcement, Fulcio OIDC issuer extraction, DSSE PAE, Rekor `canonicalizedBody` binding, RFC 6962 inclusion proof, and signed checkpoint / SET verification).
- **Offline Codec & Hash Scratchpad:** Base64, Base64URL, hex, URL-encode/decode, and SHA-256 / SHA-512 / BLAKE3 digests.

## Building & Testing

```powershell
Set-Location <workspace>\caelcert
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

On Windows, run Cargo inside a VS 2022 `vcvars64.bat` shell so `rc.exe` embeds the application icon and version metadata. Release builds enable `windows_subsystem = "windows"`.

Frontend lint & localization checks:

```powershell
Set-Location <workspace>\caelcert
biome lint assets ui-test/mock.js
python -I scripts/ci/check_locales.py locales
python -I ui-test/run_ui_test.py
```

## Localization

CaelCert ships **66 offline built-in locales** compiled into the binary (no network fetches). Non-English built-in catalogs were initially AI-translated and validated against structural, placeholder, RTL/BiDi, and terminology checks; native-speaker corrections and local drop-in overrides are welcome — see [`locales/README.md`](locales/README.md).

## Privacy & Zero-Network Policy

CaelCert compiles **zero** third-party HTTP, TLS, or socket client crates (`tests/integration/zero_network_test.rs` asserts this against `Cargo.lock`). Pasted certificates, JWTs, private keys, `.env` secrets, and decrypted SOPS entries cannot leave your machine. Only explicit, user-triggered **Check for Updates…** in the About dialog invokes `cael_core::updater`'s OS HTTP stack (WinHTTP on Windows, `curl` on Linux).

## Code Signing Policy

Release binaries are built transparently in GitHub Actions with SLSA build-provenance attestations and SHA-256 checksums.

## License

MIT — see [`LICENSE`](LICENSE) and [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md).
