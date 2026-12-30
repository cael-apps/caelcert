# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| Latest release | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through GitHub Security Advisories:
https://github.com/cael-apps/caelcert/security/advisories/new

Include a clear description of the issue, reproduction steps (or a minimal sample input), and the affected version.

## Security Architecture Summary

CaelCert inherits the shared `cael-kit` security, privacy, and desktop runtime baseline and adds strict cryptographic invariants:
- **Provably offline:** Zero third-party HTTP, TLS, or socket client crates appear in `Cargo.lock` (verified by `tests/integration/zero_network_test.rs`). Only explicit user-triggered **Check for Updates…** in the About dialog invokes `cael_core::updater`'s OS HTTP stack (WinHTTP on Windows, `curl` on Linux).
- **Zero plaintext downgrade:** The `.env` vault seals data with XChaCha20-Poly1305 under a 256-bit random master key stored in the OS keychain (Windows Credential Manager / Linux Secret Service). Unavailable or locked keyrings fail closed.
- **Zero plaintext temp files & memory hygiene:** Passwords, private keys, `.env` secrets, and decrypted SOPS entries live in `zeroize` buffers and are re-encrypted atomically on save after canonical path and symlink checks.
- **Clipboard hygiene:** Secret copies set Windows `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0`, and `CanUploadToCloudClipboard = 0`, and auto-clear only when the clipboard's SHA-256 hash and copy generation still match.
- **JWT & parser hardening:** Strict explicit algorithm allowlists reject `alg: none` and HS/RS confusion; YAML anchors/aliases/merge keys and excessive nesting are rejected; `age` recipient floods and `scrypt` work factors are bounded; PKCS#12 KDF cost is capped.
- **Pre-open path validation:** UNC shares, raw device paths, NTFS Alternate Data Stream colons, Windows reserved device names, and disallowed symlinks/reparse points are rejected before filesystem canonicalization or open calls.
- **Strict per-render CSP & escaping:** Fresh 128-bit cryptographic nonces (`default-src 'none'`; no `'unsafe-inline'` or `'unsafe-eval'` in `script-src`), BiDi control stripping, and safe script-tag JSON escaping.
- **Verified releases:** Official release binaries are built in GitHub Actions with host-path stripping (`--remap-path-prefix`), SHA-256 checksums, and SLSA build-provenance attestations.
