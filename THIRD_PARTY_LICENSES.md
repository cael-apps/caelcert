# Third-Party Licenses & Notices

CaelCert is licensed under the MIT License (`LICENSE`). It embeds the following open-source font assets via `cael-kit` (`cael-ui`) and builds on open-source Rust crates.

## Bundled Font Assets (via `cael-kit` / `cael-ui`)

| Font Family | Format | License | Source |
| --- | --- | --- | --- |
| **Atkinson Hyperlegible Next** (upright + italic variable, weights `200 800`) | WOFF2 | SIL OFL 1.1 (`cael-kit`: `crates/cael-ui/assets/fonts/OFL.txt`, https://openfontlicense.org/) | https://github.com/googlefonts/atkinson-hyperlegible-next (`7925f50f`) |
| **Atkinson Hyperlegible Mono** (upright + italic variable, weights `200 800`) | WOFF2 | SIL OFL 1.1 (`cael-kit`: `crates/cael-ui/assets/fonts/OFL.txt`, https://openfontlicense.org/) | https://github.com/googlefonts/atkinson-hyperlegible-next-mono (`154d5036`) |

## Rust Crates (`Cargo.toml`)

| Crate | License | Purpose |
| --- | --- | --- |
| `cael-core` / `cael-shell` / `cael-ui` | MIT | Shared CaelApps runtime, localization, fonts, themes, CSP, and UI chrome |
| `tao` | Apache-2.0 | Native windowing and event loop |
| `wry` | Apache-2.0 OR MIT | WebView2 / WebKitGTK embedding and custom protocols |
| `serde` / `serde_json` | MIT OR Apache-2.0 | Configuration, SOPS/JWT/Sigstore JSON, and IPC serialization |
| `rfd` | MIT | Native OS file and folder dialogs |
| `percent-encoding` | MIT OR Apache-2.0 | Offline URL percent-encoding/decoding codec |
| `base64` | MIT OR Apache-2.0 | Offline Base64 / Base64URL encoding and decoding |
| `hex` | MIT OR Apache-2.0 | Hex encoding and decoding |
| `getrandom` | MIT OR Apache-2.0 | OS CSPRNG for keys, nonces, and IVs |
| `zeroize` | Apache-2.0 OR MIT | Explicit memory zeroization of secrets, passwords, and private keys |
| `subtle` | BSD-3-Clause | Constant-time equality checks for MACs, digests, and signatures |
| `sha2` | MIT OR Apache-2.0 | SHA-256 / SHA-384 / SHA-512 digests and Merkle proofs |
| `blake3` | CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception | Offline BLAKE3 hashing |
| `hmac` | MIT OR Apache-2.0 | JWT `HS256` / `HS384` / `HS512` MAC verification |
| `aes-gcm` | Apache-2.0 OR MIT | SOPS v3 AES-256-GCM value and MAC encryption/decryption |
| `chacha20poly1305` | Apache-2.0 OR MIT | XChaCha20-Poly1305 AEAD `.env` vault sealing |
| `argon2` | MIT OR Apache-2.0 | Argon2id key derivation for encrypted `.env` vault backup bundles |
| `time` | MIT OR Apache-2.0 | RFC 3339 and UTC timestamp formatting/checks |
| `x509-parser` | MIT OR Apache-2.0 | X.509 certificate, CSR, ASN.1 DER, and chain signature verification |
| `rcgen` | MIT OR Apache-2.0 | Local development Root CA and leaf certificate generation |
| `p12-keystore` | MIT/Apache-2.0 | PKCS#12 (`.pfx` / `.p12`) archive parsing with KDF caps |
| `ed25519-dalek` | BSD-3-Clause | Ed25519 signature verification (JWT `EdDSA`, Sigstore) |
| `p256` / `p384` | Apache-2.0 OR MIT | ECDSA P-256 / P-384 signature verification (JWT, Sigstore) |
| `rsa` | MIT OR Apache-2.0 | RSA `RS*` / `PS*` and PKCS#1 v1.5 signature verification |
| `ssh-key` | Apache-2.0 OR MIT | OpenSSH public-key fingerprinting and `SSHSIG` verification |
| `age` | MIT OR Apache-2.0 | Pure-Rust `age` (`rage`) classic X25519, post-quantum X-Wing (`age1pq1`), SSH, and scrypt encryption |
| `minisign-verify` | MIT | Pure-Rust Minisign verification (Ed25519 and FIPS 205 `SLH-DSA-SHA2-128s`) |
| `keyring` | MIT OR Apache-2.0 | OS keychain master-key storage (Windows Credential Manager / Linux Secret Service) |
| `glob` | MIT OR Apache-2.0 | Bounded `~/.ssh/config` `Include` glob resolution |
| `windows` | MIT OR Apache-2.0 | Windows clipboard history/monitor/cloud-sync exclusion APIs |
| `flate2` | MIT OR Apache-2.0 | Build-time gzip compression for embedded locale catalogs |
