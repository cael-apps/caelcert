(() => {
  "use strict";

  const ALL_LOCALES = window.__MOCK_LOCALES || {};
  const THEMES = Array.isArray(window.__MOCK_THEMES) ? window.__MOCK_THEMES : [];

  const M = {
    calls: [],
    config: {
      theme_mode: "system",
      color_theme: "default",
      accent_light: "default",
      accent_dark: "default",
      language: "system",
      ui_font: "default",
      mono_font: "default",
      boost_contrast: false,
      backdrop_blur: false,
      match_titlebar_color: true,
      mica_backdrop: false,
      gpu_acceleration: false,
      show_ram_metrics: false,
      always_on_top: false,
      sidebar_open: true,
      zoom_percent: 100,
      clipboard_clear_secs: 30,
    },
    themes: THEMES.map((t) => ({ id: t.id, name: t.name, is_user: Boolean(t.is_user) })),
    themeWarnings: [],
    userFonts: { generation: 1, families: [], faces: [], warnings: [] },
    systemFonts: { all: ["Arial", "Georgia", "Segoe UI"], monospace: ["Consolas", "Courier New"] },
    systemDark: false,
  };
  window.__MOCK = M;

  function emit(msg) {
    setTimeout(() => {
      if (typeof window.__CAEL_HANDLE_MESSAGE__ === "function") {
        window.__CAEL_HANDLE_MESSAGE__(msg);
      }
    }, 0);
  }

  function themeCssFor(id) {
    const found = THEMES.find((t) => t.id === id) || THEMES[0];
    return found && typeof found.css === "string" ? found.css : "";
  }

  function resolveEffective() {
    if (M.config.theme_mode === "dark") return "dark";
    if (M.config.theme_mode === "light") return "light";
    return M.systemDark ? "dark" : "light";
  }

  function emitThemeApplied() {
    emit({
      type: "theme_applied",
      effective_theme: resolveEffective(),
      theme_mode: M.config.theme_mode,
      color_theme: M.config.color_theme,
      boost_contrast: M.config.boost_contrast,
      backdrop_blur: M.config.backdrop_blur,
      css: themeCssFor(M.config.color_theme),
    });
  }

  function localePayloadFor(lang) {
    const code = !lang || lang === "system" ? "en-US" : lang;
    const base = ALL_LOCALES[code] || ALL_LOCALES["en-US"];
    if (!base) return null;
    return { ...base, config_language: lang || "system" };
  }

  window.ipc = {
    postMessage: (raw) => {
      let msg = null;
      try {
        msg = JSON.parse(raw);
      } catch (_err) {
        return;
      }
      if (!msg || typeof msg.action !== "string") return;
      M.calls.push(msg);

      switch (msg.action) {
        case "ready":
        case "reload": {
          emit({ type: "config_updated", config: { ...M.config } });
          break;
        }
        case "set_pref": {
          const k = msg.key;
          M.config[k] = msg.value;
          emit({ type: "config_updated", config: { ...M.config } });
          if (
            k === "theme_mode" ||
            k === "color_theme" ||
            k === "accent_light" ||
            k === "accent_dark" ||
            k === "boost_contrast" ||
            k === "backdrop_blur"
          ) {
            emitThemeApplied();
          }
          break;
        }
        case "cycle_theme_mode": {
          M.config.theme_mode =
            M.config.theme_mode === "system"
              ? "light"
              : M.config.theme_mode === "light"
                ? "dark"
                : "system";
          emit({ type: "config_updated", config: { ...M.config } });
          emitThemeApplied();
          break;
        }
        case "toggle_always_on_top": {
          M.config.always_on_top = !M.config.always_on_top;
          emit({ type: "config_updated", config: { ...M.config } });
          break;
        }
        case "reload_themes": {
          emit({
            type: "themes_reloaded",
            themes: M.themes.map((t) => ({ ...t })),
            theme_warnings: M.themeWarnings.map((w) => ({ ...w })),
            css: themeCssFor(M.config.color_theme),
          });
          break;
        }
        case "list_fonts": {
          emit({ type: "system_fonts_listed", fonts: M.systemFonts });
          break;
        }
        case "reload_fonts": {
          emit({ type: "user_fonts_updated", user_fonts: M.userFonts });
          break;
        }
        case "set_language": {
          M.config.language = msg.language || "system";
          emit({ type: "config_updated", config: { ...M.config } });
          const i18n = localePayloadFor(M.config.language);
          if (i18n) emit({ type: "i18n_updated", i18n });
          break;
        }
        case "reload_locales": {
          const i18n = localePayloadFor(M.config.language);
          if (i18n) emit({ type: "i18n_updated", i18n });
          break;
        }
        case "check_updates": {
          emit({
            type: "update_result",
            result: {
              status: "up_to_date",
              message: "You are up to date (v0.2.0).",
              retry_after_secs: 30,
            },
          });
          break;
        }
        case "request_ram_metrics": {
          emit({
            type: "ram_metrics",
            metrics: {
              app_bytes: 12_000_000,
              webview_bytes: 28_000_000,
              total_bytes: 40_000_000,
              webview_processes: 1,
            },
          });
          break;
        }
        // --- Domain mocks for Tier 2 E2E panel rendering ---
        case "inspect_cert_text": {
          emit({
            type: "cert_report",
            report: {
              format: "PEM",
              certificates: [
                {
                  index: 0,
                  label: "CERTIFICATE",
                  subject: "CN=pqc.example.test",
                  issuer: "CN=Mock Root CA",
                  serial_hex: "01",
                  version: 3,
                  not_before: "2026-01-01T00:00:00Z",
                  not_after: "2027-01-01T00:00:00Z",
                  not_before_epoch: 1767225600,
                  not_after_epoch: 1798761600,
                  days_remaining: 300,
                  expiry_status: "valid",
                  is_ca: false,
                  is_self_signed: false,
                  signature_algorithm: "ML-DSA-65",
                  public_key_algorithm: "ML-DSA-65",
                  public_key_bits: null,
                  quantum_status: "post_quantum",
                  sha256_fingerprint: "AA:BB:CC",
                  subject_key_id: null,
                  authority_key_id: null,
                  sans: ["DNS:pqc.example.test"],
                  key_usage: ["Digital Signature"],
                  extended_key_usage: ["Code Signing"],
                  warnings: [],
                },
              ],
              csrs: [],
              crls: [
                {
                  index: 0,
                  label: "X509 CRL",
                  version: 2,
                  issuer: "CN=Mock Root CA",
                  this_update: "2026-12-29T00:00:00Z",
                  next_update: "2027-01-05T00:00:00Z",
                  freshness_status: "current",
                  crl_number: "42",
                  signature_algorithm: "ecdsa-with-SHA256",
                  quantum_status: "classical",
                  sha256_fingerprint: "11:22:33:44:55:66",
                  total_revoked: 1,
                  revoked_truncated: false,
                  revoked_entries: [
                    {
                      serial_hex: "0a:0b:0c:0d",
                      revocation_date: "2026-12-28T12:00:00Z",
                      reason: "keyCompromise",
                    },
                  ],
                  signature_verified_by_bundle_issuer: true,
                  matched_bundle_cert_serials: [],
                  warnings: [],
                },
              ],
              ocsp_responses: [
                {
                  index: 0,
                  label: "OCSP RESPONSE",
                  response_status: "successful",
                  response_type: "id-pkix-ocsp-basic",
                  responder_id: "CN=Mock OCSP Responder",
                  produced_at: "2026-12-29T12:00:00Z",
                  signature_algorithm: "ecdsa-with-SHA256",
                  quantum_status: "classical",
                  signature_verified: true,
                  single_responses: [
                    {
                      serial_hex: "01",
                      hash_algorithm: "SHA-256",
                      issuer_name_hash_hex: "abcd",
                      issuer_key_hash_hex: "ef01",
                      cert_status: "good",
                      revocation_time: null,
                      revocation_reason: null,
                      this_update: "2026-12-29T12:00:00Z",
                      next_update: "2027-01-05T12:00:00Z",
                      freshness_status: "current",
                      matches_bundle_cert: true,
                    },
                  ],
                  responder_certs: [],
                  warnings: [],
                },
              ],
              chain: [
                {
                  cert_index: 0,
                  role: "leaf",
                  subject: "CN=pqc.example.test",
                  issued_by_index: 1,
                  signature_verified: true,
                },
              ],
              has_private_key: false,
              private_key_labels: [],
              warnings: [],
            },
          });
          break;
        }
        case "decode_jwt": {
          emit({
            type: "jwt_result",
            report: {
              header_json: '{"alg":"ES256"}',
              payload_json: '{"sub":"demo"}',
              alg: "ES256",
              kid: null,
              time_claims: [],
              signature_checked: false,
              signature_valid: false,
              key_type_detected: null,
              error: null,
              warnings: [],
            },
          });
          break;
        }
        case "generate_local_ca": {
          emit({
            type: "local_ca_generated",
            bundle: {
              mode: "root_and_leaf",
              common_name: "localhost",
              key_alg: "ecdsa_p256",
              ca_cert_pem: "-----BEGIN CERTIFICATE-----\nMOCK\n-----END CERTIFICATE-----\n",
              leaf_cert_pem: null,
              fullchain_pem: "-----BEGIN CERTIFICATE-----\nMOCK\n-----END CERTIFICATE-----\n",
              has_private_keys: true,
              instructions: {
                windows_install: "certutil -addstore Root ca.pem",
                windows_uninstall: "certutil -delstore Root localhost",
                linux_debian_install: "sudo cp ca.pem /usr/local/share/ca-certificates/ca.crt",
                linux_debian_uninstall: "sudo rm /usr/local/share/ca-certificates/ca.crt",
                macos_install: "sudo security add-trusted-cert ca.pem",
                macos_uninstall: "sudo security delete-certificate -c localhost",
              },
            },
          });
          break;
        }
        case "audit_ssh_text": {
          emit({
            type: "ssh_report",
            report: {
              read_only: true,
              hosts: [
                {
                  patterns: ["prod"],
                  source_file: "pasted config",
                  line: 1,
                  hostname: "prod.example.test",
                  user: "deploy",
                  port: "22",
                  identity_files: [],
                  warnings: [],
                },
              ],
              duplicate_hosts: [],
              pq_kex_detected: ["mlkem768x25519-sha256"],
              public_keys: [
                {
                  source: "id_ed25519.pub",
                  algorithm: "ssh-ed25519",
                  fingerprint_sha256: "SHA256:mockfp123",
                  comment: "dev@example.test",
                  age_days: 410,
                  rotation_status: "aging",
                  warnings: ["Key file is ~410 days old (>= 365d); consider scheduling rotation."],
                },
              ],
              known_hosts: [
                {
                  line: 1,
                  marker: null,
                  hosts: ["prod.example.test"],
                  hashed: false,
                  algorithm: "ssh-ed25519",
                  fingerprint_sha256: "SHA256:mockhostfp",
                  warnings: [
                    "Unhashed hostname (consider HashKnownHosts yes to reduce metadata leakage).",
                  ],
                },
              ],
              known_hosts_summary: {
                total_entries: 1,
                hashed_count: 0,
                unhashed_count: 1,
                weak_key_count: 0,
                conflict_count: 0,
                duplicate_count: 0,
                revoked_count: 0,
                cert_authority_count: 0,
                truncated: false,
              },
              warnings: [],
              included_files_count: 1,
            },
          });
          break;
        }
        case "vault_list": {
          emit({
            type: "vault_profiles",
            profiles: [{ name: "default", keys: ["API_KEY"] }],
          });
          break;
        }
        case "vault_reveal_entry": {
          emit({
            type: "vault_revealed",
            profile: msg.profile,
            key: msg.key,
            value: "MOCK_REVEALED_SECRET_42",
          });
          break;
        }
        case "vault_export_backup": {
          emit({
            type: "vault_backup_exported",
            filename: "mock-vault.caelvault",
            profile_count: 1,
            key_count: 1,
          });
          break;
        }
        case "vault_import_backup": {
          emit({
            type: "vault_backup_imported",
            report: {
              profiles_imported: 1,
              keys_added: 1,
              keys_updated: 0,
              keys_skipped: 0,
            },
          });
          break;
        }
        case "sops_create_new": {
          emit({
            type: "sops_loaded",
            format: msg.format || "yaml",
            recipients: msg.recipients || ["age1pq1mock"],
            mac_valid: true,
            source_display: null,
            entries: [
              { path: "db.password", encrypted: true, value_type: "str", preview: "••••••••" },
            ],
          });
          break;
        }
        case "age_generate_pq_keypair": {
          emit({
            type: "age_keypair_generated",
            keypair: {
              kind: "pq_mlkem768x25519",
              public_key: "age1pq1mockpublicrecipient",
              secret_key: "AGE-SECRET-KEY-PQ-1MOCKSECRET",
            },
          });
          break;
        }
        case "verify_minisign": {
          emit({
            type: "verify_result",
            report: {
              scheme: "Minisign — SLH-DSA-SHA2-128s (Post-Quantum)",
              valid: true,
              signer: null,
              trusted_comment: "timestamp:1770197043\tfile:test\thashed",
              checks: [{ name: "minisign_signature", passed: true, detail: "Signature verified." }],
              error: null,
            },
          });
          break;
        }
        case "run_codec": {
          emit({
            type: "codec_output",
            result: {
              output: "aGVsbG8=",
              output_bytes: 8,
              lossy_utf8: false,
              sha256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
              sha512: "9b71d224bd62f3785d96d46ad3ea3d73",
              blake3: "ea8f163db38682925e4491c5e58d4bb3",
            },
          });
          break;
        }
        default:
          break;
      }
    },
  };
})();
