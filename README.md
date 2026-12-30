# CaelCert

Strictly offline crypto, X.509 certificate, JWT/JWK, `.env` vault, SOPS/`age`, and offline artifact-signing workbench for Windows and Linux, built in pure Rust + vanilla HTML/CSS/JS on [`cael-kit`](https://github.com/cael-apps/cael-kit).

## Capabilities (`v0.1.0`)

- **X.509 & PKCS Inspector:** Parse PEM, DER, CSR, and PKCS#12 (`.pfx`/`.p12`, password kept in zeroized memory); inspect chain order, SANs, key usage / extended key usage, weak-crypto warnings (MD5, SHA-1, RSA < 2048, EC < 256), and expiry timelines. Private key material is never displayed.
- **JWT / JWK Offline Workbench:** Decode headers/payloads/`exp`/`nbf`/`iat` claims (with clock-skew diagnostics) and verify signatures (`HS256/384/512`, `RS256/384/512`, `PS256/384/512`, `ES256/384`, `EdDSA`) against pasted HMAC secrets (`hex:`/`b64:`), PEM SPKI/certs, or JWK/JWKS using an explicit strict algorithm allowlist. Always rejects `alg: none` and HS/RS algorithm-confusion attacks, and flags remote `jku`/`x5u` headers.
- **Local Dev CA Generator:** Generate self-signed certificates or Root CA + Leaf certificate bundles with SANs (`rcgen`, exportable for `CaelTap` or local dev servers) plus manual OS trust-store install/uninstall instructions. Never modifies your OS trust store automatically.
- **Read-Only SSH Config & Key Auditor:** Inspect `~/.ssh/config` (or chosen/pasted config) and `.pub` keys with `Include`-loop protection, duplicate host detection, missing `IdentityFile` checks (existence only — private keys are never read), weak-algorithm findings, and SHA-256 key fingerprints.
- **`.env` OS-Keychain Vault:** Store per-project `.env` profiles in a local XChaCha20-Poly1305 AEAD-sealed file (`env-vault.cael`) encrypted by a 256-bit random master key held in your OS keychain (Windows Credential Manager / Linux Secret Service). Handles Windows' 2.5 KiB per-entry cap cleanly and never downgrades to plaintext when the keyring is unavailable. Redacted-by-default UI, `.env.example` key-only diff, and ephemeral clipboard copy with Windows monitor/history/cloud-sync exclusion and SHA-256-verified auto-clear.
- **SOPS Encrypted File Editor (Zero Plaintext Temp Files):** Pure-Rust SOPS v3 editor (`age` recipient backend) for YAML, JSON, ENV, and INI files. Strictly rejects YAML anchors/aliases/merge keys, verifies AES-256-GCM path AADs and the file-level SHA-512 MAC before showing values, keeps decrypted secrets strictly in zeroized memory, and re-encrypts atomically on save.
- **Pure-Rust `age` (`rage`) Workbench:** Generate `x25519` keypairs and encrypt/decrypt text or files for `age1...` recipients, SSH public keys (`ssh-ed25519` / `ssh-rsa`), or `scrypt` passphrases (work-factor capped on decrypt) with header/stanza flood checks.
- **Offline Artifact Signature Verifier:** Verify **Minisign** (`.minisig`), **OpenSSH signatures** (`ssh-keygen -Y` / `SSHSIG` with required namespace), and **SLSA / Sigstore bundles** (`.sigstore.json` against a local `trusted_root.json`, including DSSE PAE, Fulcio CA chain, Rekor RFC 6962 inclusion proof, and signed checkpoint / SET verification).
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

## Privacy & Zero-Network Policy

CaelCert compiles **zero** third-party HTTP, TLS, or socket client crates (`tests/integration/zero_network_test.rs` asserts this against `Cargo.lock`). Pasted certificates, JWTs, private keys, `.env` secrets, and decrypted SOPS entries cannot leave your machine. Only explicit, user-triggered **Check for Updates…** in the About dialog invokes `cael_core::updater`'s OS HTTP stack (WinHTTP on Windows, `curl` on Linux).

## Code Signing Policy

Release binaries are built transparently in GitHub Actions with SLSA build-provenance attestations and SHA-256 checksums.

## License

MIT — see [`LICENSE`](LICENSE) and [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md).
