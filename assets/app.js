(() => {
  "use strict";

  const boot = window.__CAEL_BOOT__ || {};
  const UI = window.CaelUI;
  const I18n = window.CaelI18n;

  const TOOLS = [
    { id: "certs", labelKey: "caelcert.nav.certs", fallback: "Certificates" },
    { id: "jwt", labelKey: "caelcert.nav.jwt", fallback: "JWT / JWK" },
    { id: "local_ca", labelKey: "caelcert.nav.local_ca", fallback: "Local CA" },
    { id: "ssh", labelKey: "caelcert.nav.ssh", fallback: "SSH Audit" },
    { id: "vault", labelKey: "caelcert.nav.vault", fallback: ".env Vault" },
    { id: "sops", labelKey: "caelcert.nav.sops", fallback: "SOPS Editor" },
    { id: "age", labelKey: "caelcert.nav.age", fallback: "age Encrypt" },
    { id: "verify", labelKey: "caelcert.nav.verify", fallback: "Verify Sigs" },
    { id: "codecs", labelKey: "caelcert.nav.codecs", fallback: "Codecs & Hash" },
  ];

  function toolLabel(tool) {
    return tStr(tool.labelKey, tool.fallback);
  }

  const JWT_ALGS = [
    "HS256",
    "HS384",
    "HS512",
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "EdDSA",
  ];

  const state = {
    config: { ...(boot.config || {}) },
    effectiveTheme: boot.effective_theme || "dark",
    i18nPayload: boot.i18n || {},
    themes: Array.isArray(boot.themes) ? boot.themes : [],
    themeWarnings: Array.isArray(boot.theme_warnings) ? boot.theme_warnings : [],
    userFonts: boot.user_fonts || { families: [], faces: [], warnings: [] },
    systemFonts: null,
    loadingSystemFonts: false,
    activeAccentPrefsApi: null,
    activeThemeActionsApi: null,
    activeFontPrefsApi: null,
    updateResult: null,
    activeTab: TOOLS.some((t) => t.id === boot.config?.active_tab)
      ? boot.config.active_tab
      : "certs",
    findQuery: "",
    errors: {},
    certReport: null,
    jwtReport: null,
    localCaBundle: null,
    localCaExportedFiles: null,
    sshReport: null,
    vaultProfiles: [],
    vaultSelectedProfile: "default",
    vaultRevealed: {},
    vaultImported: null,
    vaultDiff: null,
    vaultBackupStatus: null,
    sops: null,
    sopsRevealed: {},
    sopsPreview: "",
    ageKeypair: null,
    ageOutput: null,
    ageFileDone: null,
    verifyScheme: "minisign",
    verifyReport: null,
    codecResult: null,
    lastThemeMode: boot.config?.theme_mode || "system",
    ramTimer: null,
    lastRamText: "",
  };

  if (I18n && boot.i18n) {
    I18n.init(boot.i18n);
  }

  function tStr(key, fallback, vars) {
    if (!I18n || typeof I18n.t !== "function") return fallback;
    const val = I18n.t(key, vars);
    return typeof val === "string" && val !== key ? val : fallback;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function postIpc(payload) {
    if (window.ipc && typeof window.ipc.postMessage === "function") {
      window.ipc.postMessage(JSON.stringify(payload));
    }
  }

  function setPref(key, value) {
    state.config[key] = value;
    postIpc({ action: "set_pref", key, value });
  }

  function clearError(section) {
    delete state.errors[section];
  }

  function themeModeLabel(mode) {
    if (mode === "light") return tStr("common.toolbar.theme_light", "Light");
    if (mode === "dark") return tStr("common.toolbar.theme_dark", "Dark");
    return tStr("common.toolbar.theme_system", "System");
  }

  function isFindOpen() {
    const bar = document.getElementById("find-bar");
    return Boolean(bar && !bar.classList.contains("hidden"));
  }

  function toggleFindBar(forceState) {
    const bar = document.getElementById("find-bar");
    if (!bar) return;
    const open = typeof forceState === "boolean" ? forceState : !isFindOpen();
    bar.classList.toggle("hidden", !open);
    if (open) {
      const input = document.getElementById("find-input");
      if (input) {
        input.focus();
        input.select();
      }
    } else {
      state.findQuery = "";
      applyFindFilter();
    }
    renderToolbar();
  }

  function applyFindFilter() {
    const q = state.findQuery.trim().toLowerCase();
    document.querySelectorAll("#panel-root [data-filter-text]").forEach((node) => {
      if (!q) {
        node.classList.remove("find-match-hidden");
        return;
      }
      const hay = (node.getAttribute("data-filter-text") || "").toLowerCase();
      node.classList.toggle("find-match-hidden", !hay.includes(q));
    });
  }

  function applySidebar() {
    const elNode = document.getElementById("sidebar");
    if (!elNode) return;
    elNode.classList.toggle("hidden", state.config.sidebar_open === false);
  }

  function applyZoom() {
    const pct = Math.max(50, Math.min(250, Math.round(Number(state.config.zoom_percent) || 100)));
    state.config.zoom_percent = pct;
    document.documentElement.style.setProperty("--zoom-scale", String(pct / 100));
  }

  function stepZoom(delta) {
    const next = Math.max(50, Math.min(250, (Number(state.config.zoom_percent) || 100) + delta));
    setPref("zoom_percent", next);
    applyZoom();
    renderToolbar();
  }

  function resetZoom() {
    setPref("zoom_percent", 100);
    applyZoom();
    renderToolbar();
  }

  function applyFonts() {
    if (!UI) return;
    UI.syncUserFontFaces(state.userFonts.faces || [], { urlPrefix: "" });
    UI.applyFontPreferences({
      uiFont: state.config.ui_font || "default",
      monoFont: state.config.mono_font || "default",
    });
  }

  function selectTab(tabId) {
    if (!TOOLS.some((t) => t.id === tabId)) return;
    if (state.activeTab !== tabId) {
      state.vaultRevealed = {};
      state.sopsRevealed = {};
    }
    state.activeTab = tabId;
    setPref("active_tab", tabId);
    renderNav();
    renderPanel();
    if (tabId === "vault") {
      postIpc({ action: "vault_list" });
    }
  }

  function renderNav() {
    const nav = document.getElementById("tool-nav");
    if (!nav) return;
    nav.textContent = "";
    TOOLS.forEach((tool, idx) => {
      const btn = el("button", "nav-tab", toolLabel(tool));
      btn.type = "button";
      btn.id = `tab-${tool.id}`;
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-controls", "panel-root");
      const active = state.activeTab === tool.id;
      btn.setAttribute("aria-selected", active ? "true" : "false");
      btn.tabIndex = active ? 0 : -1;
      btn.addEventListener("click", () => selectTab(tool.id));
      btn.addEventListener("keydown", (e) => {
        if (e.key === "ArrowDown" || e.key === "ArrowUp" || e.key === "Home" || e.key === "End") {
          e.preventDefault();
          let nextIdx = idx;
          if (e.key === "ArrowDown") {
            nextIdx = (idx + 1) % TOOLS.length;
          } else if (e.key === "ArrowUp") {
            nextIdx = (idx - 1 + TOOLS.length) % TOOLS.length;
          } else if (e.key === "Home") {
            nextIdx = 0;
          } else if (e.key === "End") {
            nextIdx = TOOLS.length - 1;
          }
          const nextTool = TOOLS[nextIdx];
          selectTab(nextTool.id);
          document.getElementById(`tab-${nextTool.id}`)?.focus();
        }
      });
      nav.appendChild(btn);
    });
  }

  function makeHeader(title, desc) {
    const hdr = el("div", "panel-header");
    hdr.appendChild(el("h1", "panel-title", title));
    hdr.appendChild(el("p", "panel-desc", desc));
    return hdr;
  }

  function makeErrorBanner(section) {
    const msg = state.errors[section];
    if (!msg) return null;
    const banner = el("div", "status-banner err", msg);
    banner.setAttribute("role", "alert");
    return banner;
  }

  function makeField(labelText, control) {
    const grp = el("div", "field-group");
    const lbl = el("label", "field-label", labelText);
    if (control.id) lbl.htmlFor = control.id;
    grp.appendChild(lbl);
    grp.appendChild(control);
    return grp;
  }

  function makeInput(id, type, placeholder, value) {
    const input = document.createElement("input");
    input.id = id;
    input.className = "field-input";
    input.type = type || "text";
    input.autocomplete = "off";
    input.spellcheck = false;
    if (placeholder) input.placeholder = placeholder;
    if (value !== undefined && value !== null) input.value = String(value);
    return input;
  }

  function makeTextarea(id, placeholder, tall) {
    const ta = document.createElement("textarea");
    ta.id = id;
    ta.className = tall ? "field-textarea mono-tall" : "field-textarea";
    ta.autocomplete = "off";
    ta.spellcheck = false;
    if (placeholder) ta.placeholder = placeholder;
    return ta;
  }

  function makeBtn(label, cls, onClick) {
    const b = el("button", cls, label);
    b.type = "button";
    b.addEventListener("click", onClick);
    return b;
  }

  function addKv(dl, k, v, mono) {
    dl.appendChild(el("dt", "", k));
    dl.appendChild(el("dd", mono ? "mono" : "", v));
  }

  function makeTableRegion(captionId, captionText, columns, rows) {
    const wrap = el("div", "table-wrapper");
    wrap.tabIndex = 0;
    wrap.setAttribute("role", "region");
    wrap.setAttribute("aria-labelledby", captionId);
    const tbl = el("table", "data-table");
    const cap = el("caption", "table-caption", captionText);
    cap.id = captionId;
    tbl.appendChild(cap);
    const thead = el("thead");
    const hr = el("tr");
    columns.forEach((h) => {
      const th = el("th", "", h);
      th.setAttribute("scope", "col");
      hr.appendChild(th);
    });
    thead.appendChild(hr);
    tbl.appendChild(thead);
    const tbody = el("tbody");
    rows.forEach((r) => {
      tbody.appendChild(r);
    });
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
    return wrap;
  }

  function renderCertsPanel(root) {
    root.appendChild(
      makeHeader(
        tStr("caelcert.certs.title", "X.509 & PKCS Inspector"),
        tStr(
          "caelcert.certs.desc",
          "Inspect PEM, DER, CSR, CRL, OCSP responses, and PKCS#12 (.pfx/.p12) bundles locally with chain signature verification and NIST PQC OID detection. Private key contents are never displayed.",
        ),
      ),
    );
    const err = makeErrorBanner("certs");
    if (err) root.appendChild(err);

    const card = el("section", "card");
    const ta = makeTextarea(
      "cert-input",
      tStr(
        "caelcert.certs.input_placeholder",
        "Paste PEM certificate chain, CSR, CRL, OCSP response, or Base64 DER…",
      ),
      true,
    );
    const pw = makeInput(
      "cert-p12-pass",
      "password",
      tStr("caelcert.certs.p12_placeholder", "PKCS#12 password (optional, zeroized in memory)"),
    );
    const actions = el("div", "row-wrap");
    actions.appendChild(
      makeBtn(tStr("caelcert.certs.inspect_text", "Inspect Text"), "btn-primary", () => {
        clearError("certs");
        postIpc({ action: "inspect_cert_text", text: ta.value });
      }),
    );
    actions.appendChild(
      makeBtn(
        tStr("caelcert.certs.open_file", "Open File (.pem/.der/.csr/.crl/.ocsp/.pfx/.p12)…"),
        "btn-secondary",
        () => {
          clearError("certs");
          postIpc({ action: "inspect_cert_file", password: pw.value });
          pw.value = "";
        },
      ),
    );
    card.appendChild(
      makeField(tStr("caelcert.certs.input_label", "Certificate / CSR / CRL / OCSP Input"), ta),
    );
    card.appendChild(makeField(tStr("caelcert.certs.p12_label", "PKCS#12 Password"), pw));
    card.appendChild(actions);
    root.appendChild(card);

    const rep = state.certReport;
    if (!rep) return;

    const crls = Array.isArray(rep.crls) ? rep.crls : [];
    const ocsps = Array.isArray(rep.ocsp_responses) ? rep.ocsp_responses : [];

    const sum = el("section", "card");
    sum.appendChild(
      el(
        "h2",
        "card-title",
        tStr(
          "caelcert.certs.report_title_ext",
          "Report — {format} ({certs} cert(s), {csrs} CSR(s), {crls} CRL(s), {ocsps} OCSP)",
          {
            format: rep.format,
            certs: rep.certificates.length,
            csrs: rep.csrs.length,
            crls: crls.length,
            ocsps: ocsps.length,
          },
        ),
      ),
    );
    if (rep.warnings && rep.warnings.length > 0) {
      const ul = el("ul", "warn-list");
      rep.warnings.forEach((w) => {
        ul.appendChild(el("li", "", w));
      });
      sum.appendChild(ul);
    }
    if (rep.chain && rep.chain.length > 0) {
      const chainWrap = el("div", "row-wrap");
      rep.chain.forEach((link, idx) => {
        if (idx > 0) chainWrap.appendChild(el("span", "", "→"));
        let sigTag = "";
        if (link.signature_verified === true) {
          sigTag = ` (${tStr("caelcert.certs.chain_sig_ok", "sig verified")})`;
        } else if (link.signature_verified === false) {
          sigTag = ` (${tStr("caelcert.certs.chain_sig_fail", "sig FAILED")})`;
        }
        chainWrap.appendChild(
          el("span", "pill", `${link.role.toUpperCase()}: ${link.subject}${sigTag}`),
        );
      });
      sum.appendChild(chainWrap);
    }
    root.appendChild(sum);

    rep.certificates.forEach((c) => {
      const cc = el("section", "card");
      cc.setAttribute(
        "data-filter-text",
        `${c.subject} ${c.issuer} ${c.sans.join(" ")} ${c.sha256_fingerprint}`,
      );
      cc.appendChild(
        el(
          "h3",
          "card-title",
          `#${c.index + 1} ${c.subject} [${c.expiry_status.replace(/_/g, " ").toUpperCase()}]`,
        ),
      );
      const track = el("div", "expiry-track");
      const fill = el("div", "expiry-fill");
      const total = Math.max(1, c.not_after_epoch - c.not_before_epoch);
      const rem = Math.max(0, Math.min(total, c.days_remaining * 86400));
      fill.style.width = `${Math.round((rem / total) * 100)}%`;
      track.appendChild(fill);
      cc.appendChild(track);

      const qLabel =
        c.quantum_status === "post_quantum"
          ? tStr("caelcert.common.quantum_pq", "Post-Quantum (NIST PQC)")
          : tStr("caelcert.common.quantum_classical", "Classical");

      const dl = el("dl", "kv-list");
      addKv(dl, tStr("caelcert.certs.issuer", "Issuer"), c.issuer);
      addKv(dl, tStr("caelcert.certs.serial", "Serial"), c.serial_hex, true);
      addKv(
        dl,
        tStr("caelcert.certs.validity", "Validity"),
        `${c.not_before} → ${c.not_after} (${c.days_remaining}d)`,
      );
      addKv(dl, tStr("caelcert.certs.sig_alg", "Signature Alg"), c.signature_algorithm);
      addKv(
        dl,
        tStr("caelcert.certs.pub_key", "Public Key"),
        `${c.public_key_algorithm}${c.public_key_bits ? ` (${c.public_key_bits} bits)` : ""}`,
      );
      addKv(dl, tStr("caelcert.common.quantum_status", "Quantum Status"), qLabel);
      addKv(dl, tStr("caelcert.certs.sha256", "SHA-256"), c.sha256_fingerprint, true);
      if (c.sans.length) addKv(dl, tStr("caelcert.certs.sans", "SANs"), c.sans.join(", "), true);
      if (c.key_usage.length) {
        addKv(dl, tStr("caelcert.certs.key_usage", "Key Usage"), c.key_usage.join(", "));
      }
      if (c.extended_key_usage.length) {
        addKv(
          dl,
          tStr("caelcert.certs.ext_key_usage", "Extended KU"),
          c.extended_key_usage.join(", "),
        );
      }
      cc.appendChild(dl);

      if (c.warnings.length > 0) {
        const ul = el("ul", "warn-list");
        c.warnings.forEach((w) => {
          ul.appendChild(
            el("li", "", tStr("caelcert.common.warning_prefix", "Warning: {msg}", { msg: w })),
          );
        });
        cc.appendChild(ul);
      }
      root.appendChild(cc);
    });

    rep.csrs.forEach((csr) => {
      const cc = el("section", "card");
      cc.appendChild(
        el(
          "h3",
          "card-title",
          tStr("caelcert.certs.csr_title", "CSR — {subject}", { subject: csr.subject }),
        ),
      );
      const qLabel =
        csr.quantum_status === "post_quantum"
          ? tStr("caelcert.common.quantum_pq", "Post-Quantum (NIST PQC)")
          : tStr("caelcert.common.quantum_classical", "Classical");
      const dl = el("dl", "kv-list");
      addKv(
        dl,
        tStr("caelcert.certs.pub_key", "Public Key"),
        `${csr.public_key_algorithm}${csr.public_key_bits ? ` (${csr.public_key_bits} bits)` : ""}`,
      );
      addKv(dl, tStr("caelcert.certs.sig_alg", "Signature Alg"), csr.signature_algorithm);
      addKv(dl, tStr("caelcert.common.quantum_status", "Quantum Status"), qLabel);
      addKv(
        dl,
        tStr("caelcert.certs.self_sig", "Self-Signature"),
        csr.signature_valid
          ? tStr("caelcert.common.valid", "VALID")
          : tStr("caelcert.common.invalid", "INVALID"),
      );
      if (csr.sans.length) {
        addKv(
          dl,
          tStr("caelcert.certs.requested_sans", "Requested SANs"),
          csr.sans.join(", "),
          true,
        );
      }
      cc.appendChild(dl);
      if (csr.warnings.length > 0) {
        const ul = el("ul", "warn-list");
        csr.warnings.forEach((w) => {
          ul.appendChild(
            el("li", "", tStr("caelcert.common.warning_prefix", "Warning: {msg}", { msg: w })),
          );
        });
        cc.appendChild(ul);
      }
      root.appendChild(cc);
    });

    crls.forEach((crl) => {
      const cc = el("section", "card");
      cc.setAttribute("data-filter-text", `${crl.issuer} ${crl.crl_number || ""}`);
      cc.appendChild(
        el(
          "h3",
          "card-title",
          tStr("caelcert.certs.crl_title", "CRL #{num} — {issuer} [{status}]", {
            num: crl.index + 1,
            issuer: crl.issuer,
            status: crl.freshness_status.replace(/_/g, " ").toUpperCase(),
          }),
        ),
      );
      const qLabel =
        crl.quantum_status === "post_quantum"
          ? tStr("caelcert.common.quantum_pq", "Post-Quantum (NIST PQC)")
          : tStr("caelcert.common.quantum_classical", "Classical");
      const dl = el("dl", "kv-list");
      addKv(dl, tStr("caelcert.certs.issuer", "Issuer"), crl.issuer);
      addKv(dl, tStr("caelcert.certs.crl_version", "CRL Version"), `v${crl.version}`);
      if (crl.crl_number) {
        addKv(dl, tStr("caelcert.certs.crl_number", "CRL Number"), crl.crl_number, true);
      }
      addKv(
        dl,
        tStr("caelcert.certs.validity", "Validity"),
        `${crl.this_update} → ${crl.next_update || "—"}`,
      );
      addKv(dl, tStr("caelcert.certs.sig_alg", "Signature Alg"), crl.signature_algorithm);
      addKv(dl, tStr("caelcert.common.quantum_status", "Quantum Status"), qLabel);
      if (crl.signature_verified_by_bundle_issuer !== null) {
        addKv(
          dl,
          tStr("caelcert.certs.issuer_sig", "Issuer Signature"),
          crl.signature_verified_by_bundle_issuer
            ? tStr("caelcert.common.verified", "VERIFIED")
            : tStr("caelcert.common.failed", "FAILED"),
        );
      }
      addKv(dl, tStr("caelcert.certs.sha256", "SHA-256"), crl.sha256_fingerprint, true);
      cc.appendChild(dl);
      if (crl.matched_bundle_cert_serials && crl.matched_bundle_cert_serials.length > 0) {
        cc.appendChild(
          el(
            "div",
            "status-banner err",
            tStr(
              "caelcert.certs.crl_match_warn",
              "Revokes certificate(s) in this bundle: {serials}",
              {
                serials: crl.matched_bundle_cert_serials.join(", "),
              },
            ),
          ),
        );
      }
      if (crl.warnings && crl.warnings.length > 0) {
        const ul = el("ul", "warn-list");
        crl.warnings.forEach((w) => {
          ul.appendChild(
            el("li", "", tStr("caelcert.common.warning_prefix", "Warning: {msg}", { msg: w })),
          );
        });
        cc.appendChild(ul);
      }
      if (crl.revoked_entries && crl.revoked_entries.length > 0) {
        const rows = crl.revoked_entries.map((entry) => {
          const tr = el("tr");
          tr.appendChild(el("td", "mono", entry.serial_hex));
          tr.appendChild(el("td", "mono", entry.revocation_date));
          tr.appendChild(el("td", "", entry.reason || "—"));
          return tr;
        });
        cc.appendChild(
          makeTableRegion(
            `crl-cap-${crl.index}`,
            tStr("caelcert.certs.crl_revoked_caption", "Revoked certificates ({count})", {
              count: crl.total_revoked,
            }),
            [
              tStr("caelcert.certs.serial", "Serial"),
              tStr("caelcert.certs.col_revoked_at", "Revocation Date"),
              tStr("caelcert.certs.col_reason", "Reason"),
            ],
            rows,
          ),
        );
      }
      root.appendChild(cc);
    });

    ocsps.forEach((ocsp) => {
      const cc = el("section", "card");
      cc.appendChild(
        el(
          "h3",
          "card-title",
          tStr("caelcert.certs.ocsp_title", "OCSP Response #{num} [{status}]", {
            num: ocsp.index + 1,
            status: ocsp.response_status.toUpperCase(),
          }),
        ),
      );
      const dl = el("dl", "kv-list");
      if (ocsp.response_type) {
        addKv(dl, tStr("caelcert.certs.ocsp_type", "Response Type"), ocsp.response_type, true);
      }
      if (ocsp.responder_id) {
        addKv(dl, tStr("caelcert.certs.ocsp_responder", "Responder ID"), ocsp.responder_id, true);
      }
      if (ocsp.produced_at) {
        addKv(dl, tStr("caelcert.certs.ocsp_produced", "Produced At"), ocsp.produced_at);
      }
      if (ocsp.signature_algorithm) {
        addKv(dl, tStr("caelcert.certs.sig_alg", "Signature Alg"), ocsp.signature_algorithm);
      }
      if (ocsp.signature_verified !== null) {
        addKv(
          dl,
          tStr("caelcert.certs.ocsp_sig", "Response Signature"),
          ocsp.signature_verified
            ? tStr("caelcert.common.verified", "VERIFIED")
            : tStr("caelcert.common.failed", "FAILED"),
        );
      }
      cc.appendChild(dl);
      if (ocsp.warnings && ocsp.warnings.length > 0) {
        const ul = el("ul", "warn-list");
        ocsp.warnings.forEach((w) => {
          ul.appendChild(
            el("li", "", tStr("caelcert.common.warning_prefix", "Warning: {msg}", { msg: w })),
          );
        });
        cc.appendChild(ul);
      }
      if (ocsp.single_responses && ocsp.single_responses.length > 0) {
        const rows = ocsp.single_responses.map((sr) => {
          const tr = el("tr");
          tr.appendChild(el("td", "mono", sr.serial_hex));
          const stCell = el("td");
          const pillCls =
            sr.cert_status === "good"
              ? "pill ok"
              : sr.cert_status === "revoked"
                ? "pill err"
                : "pill warn";
          stCell.appendChild(el("span", pillCls, sr.cert_status.toUpperCase()));
          tr.appendChild(stCell);
          tr.appendChild(el("td", "mono", sr.this_update));
          tr.appendChild(el("td", "mono", sr.next_update || "—"));
          tr.appendChild(el("td", "", sr.revocation_reason || "—"));
          return tr;
        });
        cc.appendChild(
          makeTableRegion(
            `ocsp-cap-${ocsp.index}`,
            tStr("caelcert.certs.ocsp_table_caption", "OCSP single responses ({count})", {
              count: ocsp.single_responses.length,
            }),
            [
              tStr("caelcert.certs.serial", "Serial"),
              tStr("caelcert.certs.col_status", "Status"),
              tStr("caelcert.certs.col_this_update", "This Update"),
              tStr("caelcert.certs.col_next_update", "Next Update"),
              tStr("caelcert.certs.col_reason", "Reason"),
            ],
            rows,
          ),
        );
      }
      root.appendChild(cc);
    });
  }

  function renderJwtPanel(root) {
    root.appendChild(
      makeHeader(
        tStr("caelcert.jwt.title", "JWT / JWK Offline Workbench"),
        tStr(
          "caelcert.jwt.desc",
          "Decode headers/claims and verify with an explicit strict algorithm allowlist. 'alg: none' and HS/RS confusion are always rejected.",
        ),
      ),
    );
    const err = makeErrorBanner("jwt");
    if (err) root.appendChild(err);

    const card = el("section", "card");
    const tokenTa = makeTextarea(
      "jwt-token",
      tStr("caelcert.jwt.token_placeholder", "eyJhbGciOi..."),
      false,
    );
    const keyTa = makeTextarea(
      "jwt-key",
      tStr(
        "caelcert.jwt.key_placeholder",
        "HMAC secret (or hex:/b64:...), PEM SPKI / X.509 cert, or JWK / JWKS JSON…",
      ),
      false,
    );
    const algGrid = el("div", "alg-grid");
    const algChecks = [];
    JWT_ALGS.forEach((alg) => {
      const lbl = el("label", "alg-check");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.value = alg;
      cb.checked = alg === "RS256" || alg === "ES256" || alg === "EdDSA";
      algChecks.push(cb);
      lbl.appendChild(cb);
      lbl.appendChild(el("span", "", alg));
      algGrid.appendChild(lbl);
    });
    const actions = el("div", "row-wrap");
    actions.appendChild(
      makeBtn(tStr("caelcert.jwt.decode_only", "Decode Only"), "btn-secondary", () => {
        clearError("jwt");
        postIpc({ action: "decode_jwt", token: tokenTa.value });
      }),
    );
    actions.appendChild(
      makeBtn(tStr("caelcert.jwt.verify_btn", "Verify with Allowlist"), "btn-primary", () => {
        clearError("jwt");
        const allowed = algChecks.filter((c) => c.checked).map((c) => c.value);
        postIpc({
          action: "verify_jwt",
          token: tokenTa.value,
          key: keyTa.value,
          allowed_algs: allowed,
        });
      }),
    );
    card.appendChild(makeField(tStr("caelcert.jwt.token_label", "JWT Token"), tokenTa));
    card.appendChild(
      makeField(tStr("caelcert.jwt.key_label", "Trusted Verification Key / Secret"), keyTa),
    );
    card.appendChild(
      makeField(
        tStr("caelcert.jwt.algs_label", "Explicit Algorithm Allowlist (none is never permitted)"),
        algGrid,
      ),
    );
    card.appendChild(actions);
    root.appendChild(card);

    const r = state.jwtReport;
    if (!r) return;
    if (r.signature_checked) {
      const cls = r.signature_valid ? "status-banner ok" : "status-banner err";
      const detail = `${r.alg}${r.key_type_detected ? ` / ${r.key_type_detected}` : ""}`;
      const txt = r.signature_valid
        ? tStr("caelcert.jwt.valid_banner", "VALID signature ({detail})", { detail })
        : r.error || tStr("caelcert.jwt.fail_default", "Signature verification FAILED.");
      root.appendChild(el("div", cls, txt));
    }
    if (r.warnings && r.warnings.length > 0) {
      const wc = el("section", "card");
      wc.appendChild(
        el("h3", "card-title", tStr("caelcert.jwt.warnings_title", "Security & Timing Warnings")),
      );
      const ul = el("ul", "warn-list");
      r.warnings.forEach((w) => {
        ul.appendChild(el("li", "", w));
      });
      wc.appendChild(ul);
      root.appendChild(wc);
    }
    const grid = el("div", "grid-2");
    const hCard = el("section", "card");
    hCard.appendChild(el("h3", "card-title", tStr("caelcert.jwt.header_title", "Header")));
    hCard.appendChild(el("pre", "code-block", r.header_json));
    const pCard = el("section", "card");
    pCard.appendChild(el("h3", "card-title", tStr("caelcert.jwt.payload_title", "Payload")));
    pCard.appendChild(el("pre", "code-block", r.payload_json));
    grid.appendChild(hCard);
    grid.appendChild(pCard);
    root.appendChild(grid);

    if (r.time_claims && r.time_claims.length > 0) {
      const tc = el("section", "card");
      tc.appendChild(el("h3", "card-title", tStr("caelcert.jwt.time_claims", "Time Claims")));
      const tbl = el("table", "data-table");
      const thead = el("thead");
      const hr = el("tr");
      [
        tStr("caelcert.jwt.col_claim", "Claim"),
        tStr("caelcert.jwt.col_timestamp", "Timestamp (UTC)"),
        tStr("caelcert.jwt.col_epoch", "Epoch"),
        tStr("caelcert.jwt.col_status", "Status"),
      ].forEach((h) => {
        hr.appendChild(el("th", "", h));
      });
      thead.appendChild(hr);
      tbl.appendChild(thead);
      const tbody = el("tbody");
      r.time_claims.forEach((c) => {
        const tr = el("tr");
        tr.appendChild(el("td", "mono", c.claim));
        tr.appendChild(el("td", "mono", c.rfc3339));
        tr.appendChild(el("td", "mono", String(c.epoch)));
        tr.appendChild(el("td", "", c.status.replace(/_/g, " ")));
        tbody.appendChild(tr);
      });
      tbl.appendChild(tbody);
      tc.appendChild(tbl);
      root.appendChild(tc);
    }
  }

  function renderLocalCaPanel(root) {
    root.appendChild(
      makeHeader(
        tStr("caelcert.local_ca.title", "Local Dev CA Generator"),
        tStr(
          "caelcert.local_ca.desc",
          "Generate local Root/Leaf CAs or self-signed certificates with SANs (exportable for CaelTap). Never mutates your OS trust store automatically.",
        ),
      ),
    );
    const err = makeErrorBanner("local_ca");
    if (err) root.appendChild(err);

    const card = el("section", "card");
    const modeSel = el("select", "field-select");
    modeSel.id = "ca-mode";
    [
      ["root_and_leaf", tStr("caelcert.local_ca.mode_root_leaf", "Root CA + Leaf Certificate")],
      ["self_signed", tStr("caelcert.local_ca.mode_self", "Self-Signed Certificate")],
    ].forEach(([v, l]) => {
      const o = el("option", "", l);
      o.value = v;
      modeSel.appendChild(o);
    });
    const algSel = el("select", "field-select");
    algSel.id = "ca-alg";
    [
      ["ecdsa_p256", "ECDSA P-256"],
      ["ed25519", "Ed25519"],
    ].forEach(([v, l]) => {
      const o = el("option", "", l);
      o.value = v;
      algSel.appendChild(o);
    });
    const cn = makeInput("ca-cn", "text", "localhost", "localhost");
    const org = makeInput(
      "ca-org",
      "text",
      tStr("caelcert.local_ca.org_default", "CaelCert Local Dev"),
      tStr("caelcert.local_ca.org_default", "CaelCert Local Dev"),
    );
    const sans = makeInput(
      "ca-sans",
      "text",
      "localhost, 127.0.0.1, *.example.test",
      "localhost, 127.0.0.1",
    );
    const caDays = makeInput("ca-days", "number", "365", "365");
    const leafDays = makeInput("ca-leaf-days", "number", "90", "90");

    const grid = el("div", "grid-2");
    grid.appendChild(makeField(tStr("caelcert.local_ca.mode", "Mode"), modeSel));
    grid.appendChild(makeField(tStr("caelcert.local_ca.key_alg", "Key Algorithm"), algSel));
    grid.appendChild(makeField(tStr("caelcert.local_ca.cn", "Common Name (CN)"), cn));
    grid.appendChild(makeField(tStr("caelcert.local_ca.org", "Organization"), org));
    grid.appendChild(makeField(tStr("caelcert.local_ca.ca_days", "CA Validity (days)"), caDays));
    grid.appendChild(
      makeField(tStr("caelcert.local_ca.leaf_days", "Leaf Validity (days)"), leafDays),
    );
    card.appendChild(grid);
    card.appendChild(
      makeField(tStr("caelcert.local_ca.sans", "SANs (comma-separated DNS or IP)"), sans),
    );

    const actions = el("div", "row-wrap");
    actions.appendChild(
      makeBtn(tStr("caelcert.local_ca.generate", "Generate Bundle"), "btn-primary", () => {
        clearError("local_ca");
        postIpc({
          action: "generate_local_ca",
          request: {
            mode: modeSel.value,
            common_name: cn.value,
            organization: org.value,
            sans: sans.value
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean),
            ca_days: Math.max(1, Number(caDays.value) || 365),
            leaf_days: Math.max(1, Number(leafDays.value) || 90),
            key_alg: algSel.value,
          },
        });
      }),
    );
    actions.appendChild(
      makeBtn(
        tStr("caelcert.local_ca.export", "Export Certs & Keys to Folder…"),
        "btn-secondary",
        () => {
          clearError("local_ca");
          postIpc({ action: "export_local_ca" });
        },
      ),
    );
    card.appendChild(actions);
    root.appendChild(card);

    if (state.localCaExportedFiles) {
      root.appendChild(
        el(
          "div",
          "status-banner ok",
          tStr("caelcert.local_ca.exported", "Exported: {files}", {
            files: state.localCaExportedFiles.join(", "),
          }),
        ),
      );
    }
    const b = state.localCaBundle;
    if (!b) return;
    const out = el("section", "card");
    out.appendChild(
      el(
        "h3",
        "card-title",
        tStr(
          "caelcert.local_ca.generated_title",
          "Generated {cn} ({alg}) — private keys kept in zeroized Rust memory until export",
          { cn: b.common_name, alg: b.key_alg },
        ),
      ),
    );
    out.appendChild(el("pre", "code-block", b.fullchain_pem || b.ca_cert_pem));
    out.appendChild(
      el(
        "h3",
        "card-title",
        tStr("caelcert.local_ca.instructions", "Manual OS Trust-Store Instructions"),
      ),
    );
    const dl = el("dl", "kv-list");
    addKv(
      dl,
      tStr("caelcert.local_ca.win_install", "Windows Install"),
      b.instructions.windows_install,
      true,
    );
    addKv(
      dl,
      tStr("caelcert.local_ca.win_remove", "Windows Remove"),
      b.instructions.windows_uninstall,
      true,
    );
    addKv(
      dl,
      tStr("caelcert.local_ca.linux_install", "Linux (Debian)"),
      b.instructions.linux_debian_install,
      true,
    );
    addKv(
      dl,
      tStr("caelcert.local_ca.linux_remove", "Linux Remove"),
      b.instructions.linux_debian_uninstall,
      true,
    );
    addKv(
      dl,
      tStr("caelcert.local_ca.macos_install", "macOS Install"),
      b.instructions.macos_install,
      true,
    );
    addKv(
      dl,
      tStr("caelcert.local_ca.macos_remove", "macOS Remove"),
      b.instructions.macos_uninstall,
      true,
    );
    out.appendChild(dl);
    root.appendChild(out);
  }

  function renderSshPanel(root) {
    root.appendChild(
      makeHeader(
        tStr("caelcert.ssh.title", "SSH Config & Public-Key Auditor (Read-Only)"),
        tStr(
          "caelcert.ssh.desc",
          "Inspect ~/.ssh/config and .pub files safely without modifying configs or reading private keys. Include loops are detected and blocked.",
        ),
      ),
    );
    const err = makeErrorBanner("ssh");
    if (err) root.appendChild(err);

    const card = el("section", "card");
    const actions = el("div", "row-wrap");
    actions.appendChild(
      makeBtn(tStr("caelcert.ssh.audit_default", "Audit ~/.ssh/config"), "btn-primary", () => {
        clearError("ssh");
        postIpc({ action: "audit_default_ssh" });
      }),
    );
    actions.appendChild(
      makeBtn(tStr("caelcert.ssh.open_file", "Open Config File…"), "btn-secondary", () => {
        clearError("ssh");
        postIpc({ action: "audit_ssh_file" });
      }),
    );
    actions.appendChild(
      makeBtn(
        tStr("caelcert.ssh.open_known_hosts", "Open known_hosts File…"),
        "btn-secondary",
        () => {
          clearError("ssh");
          postIpc({ action: "audit_known_hosts_file" });
        },
      ),
    );
    card.appendChild(actions);

    const cfgTa = makeTextarea(
      "ssh-config-text",
      tStr("caelcert.ssh.config_placeholder", "Or paste SSH config snippet…"),
      false,
    );
    const pubTa = makeTextarea(
      "ssh-pub-text",
      tStr(
        "caelcert.ssh.pubkey_placeholder",
        "Or paste OpenSSH public key line(s) (ssh-ed25519 …)",
      ),
      false,
    );
    const khTa = makeTextarea(
      "ssh-known-hosts-text",
      tStr("caelcert.ssh.known_hosts_placeholder", "Or paste known_hosts line(s)…"),
      false,
    );
    card.appendChild(makeField(tStr("caelcert.ssh.config_label", "SSH Config Text"), cfgTa));
    card.appendChild(makeField(tStr("caelcert.ssh.pubkey_label", "Public Key(s)"), pubTa));
    card.appendChild(makeField(tStr("caelcert.ssh.known_hosts_label", "known_hosts Text"), khTa));
    card.appendChild(
      makeBtn(tStr("caelcert.ssh.audit_text", "Audit Pasted Text"), "btn-secondary", () => {
        clearError("ssh");
        postIpc({
          action: "audit_ssh_text",
          config_text: cfgTa.value,
          pubkeys_text: pubTa.value,
          known_hosts_text: khTa.value,
        });
      }),
    );
    root.appendChild(card);

    const r = state.sshReport;
    if (!r) return;
    if (r.pq_kex_detected && r.pq_kex_detected.length > 0) {
      root.appendChild(
        el(
          "div",
          "status-banner ok",
          tStr("caelcert.ssh.pq_kex_banner", "Post-Quantum Hybrid KEX detected: {algs}", {
            algs: r.pq_kex_detected.join(", "),
          }),
        ),
      );
    }
    if (r.duplicate_hosts.length > 0 || r.warnings.length > 0) {
      const wc = el("section", "card");
      wc.appendChild(el("h3", "card-title", tStr("caelcert.ssh.warnings_title", "Audit Warnings")));
      const ul = el("ul", "warn-list");
      if (r.duplicate_hosts.length > 0) {
        ul.appendChild(
          el(
            "li",
            "",
            tStr("caelcert.ssh.dup_hosts", "Duplicate Host entries: {hosts}", {
              hosts: r.duplicate_hosts.join(", "),
            }),
          ),
        );
      }
      r.warnings.forEach((w) => {
        ul.appendChild(el("li", "", w));
      });
      wc.appendChild(ul);
      root.appendChild(wc);
    }

    if (r.hosts.length > 0) {
      const hc = el("section", "card");
      hc.appendChild(
        el(
          "h3",
          "card-title",
          tStr("caelcert.ssh.hosts_title", "Hosts ({count}, {files} file(s))", {
            count: r.hosts.length,
            files: r.included_files_count,
          }),
        ),
      );
      const tbl = el("table", "data-table");
      const thead = el("thead");
      const hr = el("tr");
      [
        tStr("caelcert.ssh.col_host", "Host"),
        tStr("caelcert.ssh.col_target", "Target"),
        tStr("caelcert.ssh.col_identity", "IdentityFile(s)"),
        tStr("caelcert.common.warnings", "Warnings"),
      ].forEach((h) => {
        hr.appendChild(el("th", "", h));
      });
      thead.appendChild(hr);
      tbl.appendChild(thead);
      const tbody = el("tbody");
      r.hosts.forEach((h) => {
        const tr = el("tr");
        tr.setAttribute(
          "data-filter-text",
          `${h.patterns.join(" ")} ${h.hostname || ""} ${h.user || ""}`,
        );
        tr.appendChild(el("td", "mono", h.patterns.join(" ")));
        tr.appendChild(
          el(
            "td",
            "mono",
            `${h.user ? `${h.user}@` : ""}${h.hostname || ""}${h.port ? `:${h.port}` : ""}`,
          ),
        );
        tr.appendChild(el("td", "mono", h.identity_files.join(", ") || "—"));
        tr.appendChild(el("td", "", h.warnings.join(" | ") || tStr("caelcert.common.ok", "OK")));
        tbody.appendChild(tr);
      });
      tbl.appendChild(tbody);
      hc.appendChild(tbl);
      root.appendChild(hc);
    }

    if (r.public_keys.length > 0) {
      const kc = el("section", "card");
      const kTitle = tStr("caelcert.ssh.pubkeys_title", "Public Keys ({count})", {
        count: r.public_keys.length,
      });
      kc.appendChild(el("h3", "card-title", kTitle));
      const rows = r.public_keys.map((k) => {
        const tr = el("tr");
        tr.setAttribute(
          "data-filter-text",
          `${k.source} ${k.algorithm} ${k.fingerprint_sha256} ${k.comment}`,
        );
        tr.appendChild(el("td", "mono", k.source));
        tr.appendChild(el("td", "mono", k.algorithm));
        tr.appendChild(el("td", "mono", k.fingerprint_sha256));
        const ageText =
          typeof k.age_days === "number"
            ? `${k.age_days}d (${k.rotation_status || "ok"})`
            : tStr("caelcert.ssh.age_unknown", "unknown");
        tr.appendChild(el("td", "", ageText));
        tr.appendChild(el("td", "", k.warnings.join(" | ") || tStr("caelcert.common.ok", "OK")));
        return tr;
      });
      kc.appendChild(
        makeTableRegion(
          "ssh-pubkeys-cap",
          kTitle,
          [
            tStr("caelcert.ssh.col_source", "Source"),
            tStr("caelcert.ssh.col_alg", "Algorithm"),
            tStr("caelcert.ssh.col_fp", "SHA-256 Fingerprint"),
            tStr("caelcert.ssh.col_age", "Age / Rotation"),
            tStr("caelcert.ssh.col_findings", "Findings"),
          ],
          rows,
        ),
      );
      root.appendChild(kc);
    }

    const khList = Array.isArray(r.known_hosts) ? r.known_hosts : [];
    const khSum = r.known_hosts_summary;
    if (khList.length > 0 && khSum) {
      const khc = el("section", "card");
      const khTitle = tStr(
        "caelcert.ssh.known_hosts_title",
        "known_hosts Hygiene ({total} entries)",
        { total: khSum.total_entries },
      );
      khc.appendChild(el("h3", "card-title", khTitle));
      khc.appendChild(
        el(
          "div",
          khSum.conflict_count > 0 || khSum.weak_key_count > 0
            ? "status-banner warn"
            : "status-banner ok",
          tStr(
            "caelcert.ssh.known_hosts_summary",
            "Hashed: {hashed} | Unhashed: {unhashed} | Weak: {weak} | Conflicts: {conflicts} | Duplicates: {dups}",
            {
              hashed: khSum.hashed_count,
              unhashed: khSum.unhashed_count,
              weak: khSum.weak_key_count,
              conflicts: khSum.conflict_count,
              dups: khSum.duplicate_count,
            },
          ),
        ),
      );
      const rows = khList.map((e) => {
        const tr = el("tr");
        tr.setAttribute(
          "data-filter-text",
          `${e.hosts.join(" ")} ${e.algorithm} ${e.fingerprint_sha256}`,
        );
        tr.appendChild(el("td", "mono", e.hosts.join(", ")));
        tr.appendChild(el("td", "mono", e.marker || "—"));
        tr.appendChild(
          el(
            "td",
            "",
            e.hashed
              ? tStr("caelcert.ssh.hashed_yes", "Yes")
              : tStr("caelcert.ssh.hashed_no", "No"),
          ),
        );
        tr.appendChild(el("td", "mono", e.algorithm));
        tr.appendChild(el("td", "mono", e.fingerprint_sha256));
        tr.appendChild(el("td", "", e.warnings.join(" | ") || tStr("caelcert.common.ok", "OK")));
        return tr;
      });
      khc.appendChild(
        makeTableRegion(
          "ssh-kh-cap",
          khTitle,
          [
            tStr("caelcert.ssh.col_host", "Host"),
            tStr("caelcert.ssh.col_marker", "Marker"),
            tStr("caelcert.ssh.col_hashed", "Hashed"),
            tStr("caelcert.ssh.col_alg", "Algorithm"),
            tStr("caelcert.ssh.col_fp", "SHA-256 Fingerprint"),
            tStr("caelcert.ssh.col_findings", "Findings"),
          ],
          rows,
        ),
      );
      root.appendChild(khc);
    }
  }

  function renderVaultPanel(root) {
    root.appendChild(
      makeHeader(
        tStr("caelcert.vault.title", ".env OS-Keychain Vault"),
        tStr(
          "caelcert.vault.desc",
          "Secrets live in an XChaCha20-Poly1305 AEAD-sealed file keyed by a 256-bit random master key in your OS keychain (never downgrades to plaintext).",
        ),
      ),
    );
    const err = makeErrorBanner("vault");
    if (err) root.appendChild(err);

    const card = el("section", "card");
    const grid = el("div", "grid-2");
    const profInput = makeInput("vault-profile", "text", "default", state.vaultSelectedProfile);
    profInput.addEventListener("change", () => {
      state.vaultSelectedProfile = profInput.value.trim() || "default";
    });
    const keyInput = makeInput("vault-key", "text", "DATABASE_URL");
    const valInput = makeInput(
      "vault-val",
      "password",
      tStr("caelcert.vault.value_placeholder", "secret value"),
    );
    grid.appendChild(makeField(tStr("caelcert.vault.profile", "Profile"), profInput));
    grid.appendChild(makeField(tStr("caelcert.vault.key_name", "Key Name"), keyInput));
    grid.appendChild(makeField(tStr("caelcert.vault.value", "Value (masked)"), valInput));
    card.appendChild(grid);

    const actions = el("div", "row-wrap");
    actions.appendChild(
      makeBtn(tStr("caelcert.vault.save_entry", "Save Entry"), "btn-primary", () => {
        clearError("vault");
        const p = profInput.value.trim() || "default";
        state.vaultSelectedProfile = p;
        postIpc({
          action: "vault_set_entry",
          profile: p,
          key: keyInput.value.trim(),
          value: valInput.value,
        });
        valInput.value = "";
      }),
    );
    actions.appendChild(
      makeBtn(tStr("caelcert.vault.import_file", "Import .env File…"), "btn-secondary", () => {
        clearError("vault");
        postIpc({ action: "vault_import_env_file", profile: profInput.value.trim() || "default" });
      }),
    );
    actions.appendChild(
      makeBtn(tStr("caelcert.vault.refresh", "Refresh Vault"), "btn-secondary", () => {
        clearError("vault");
        postIpc({ action: "vault_list" });
      }),
    );
    card.appendChild(actions);

    const exTa = makeTextarea(
      "vault-example",
      tStr(
        "caelcert.vault.diff_placeholder",
        "Paste .env.example to diff keys (never exposes secret values)…",
      ),
      false,
    );
    card.appendChild(makeField(tStr("caelcert.vault.diff_label", "Diff vs .env.example"), exTa));
    card.appendChild(
      makeBtn(tStr("caelcert.vault.compare", "Compare Keys"), "btn-secondary", () => {
        clearError("vault");
        postIpc({
          action: "vault_diff_example",
          profile: profInput.value.trim() || "default",
          example_text: exTa.value,
        });
      }),
    );
    root.appendChild(card);

    const backupCard = el("section", "card");
    backupCard.appendChild(
      el(
        "h3",
        "card-title",
        tStr(
          "caelcert.vault.backup_title",
          "Encrypted Backup & Restore (Argon2id + XChaCha20-Poly1305)",
        ),
      ),
    );
    const bpGroup = el("div", "field-group");
    const bpLbl = el(
      "label",
      "field-label",
      tStr("caelcert.vault.backup_pass_label", "Backup Passphrase"),
    );
    bpLbl.htmlFor = "vault-backup-pass";
    const bpHint = el(
      "span",
      "field-hint",
      tStr("caelcert.vault.backup_pass_hint", "Minimum 12 characters; never stored on disk."),
    );
    bpHint.id = "vault-backup-hint";
    const bpInput = makeInput("vault-backup-pass", "password", "");
    bpInput.autocomplete = "new-password";
    bpInput.setAttribute("aria-describedby", "vault-backup-hint");
    bpGroup.appendChild(bpLbl);
    bpGroup.appendChild(bpHint);
    bpGroup.appendChild(bpInput);
    backupCard.appendChild(bpGroup);

    const owRow = el("div", "check-row");
    const owCb = document.createElement("input");
    owCb.id = "vault-backup-overwrite";
    owCb.type = "checkbox";
    const owLbl = el(
      "label",
      "",
      tStr("caelcert.vault.backup_overwrite", "Overwrite existing keys on restore"),
    );
    owLbl.htmlFor = "vault-backup-overwrite";
    owRow.appendChild(owCb);
    owRow.appendChild(owLbl);
    backupCard.appendChild(owRow);

    const bpActions = el("div", "row-wrap");
    bpActions.appendChild(
      makeBtn(
        tStr("caelcert.vault.backup_export_all", "Export All Profiles…"),
        "btn-primary",
        () => {
          clearError("vault");
          postIpc({ action: "vault_export_backup", profile: null, passphrase: bpInput.value });
          bpInput.value = "";
        },
      ),
    );
    bpActions.appendChild(
      makeBtn(
        tStr("caelcert.vault.backup_export_one", "Export Selected Profile…"),
        "btn-secondary",
        () => {
          clearError("vault");
          postIpc({
            action: "vault_export_backup",
            profile: profInput.value.trim() || "default",
            passphrase: bpInput.value,
          });
          bpInput.value = "";
        },
      ),
    );
    bpActions.appendChild(
      makeBtn(tStr("caelcert.vault.backup_import", "Restore Backup…"), "btn-secondary", () => {
        clearError("vault");
        postIpc({
          action: "vault_import_backup",
          passphrase: bpInput.value,
          overwrite_existing: owCb.checked,
        });
        bpInput.value = "";
      }),
    );
    backupCard.appendChild(bpActions);
    if (state.vaultBackupStatus) {
      backupCard.appendChild(el("div", "status-banner ok", state.vaultBackupStatus));
    }
    root.appendChild(backupCard);

    if (state.vaultDiff) {
      const d = state.vaultDiff;
      const dc = el("section", "card");
      dc.appendChild(
        el(
          "h3",
          "card-title",
          tStr("caelcert.vault.diff_title", "Key Diff — {profile}", { profile: d.profile }),
        ),
      );
      const noneTxt = tStr("caelcert.common.none", "None");
      const dl = el("dl", "kv-list");
      addKv(
        dl,
        tStr("caelcert.vault.diff_missing", "Missing in Vault"),
        d.missing_in_profile.join(", ") || noneTxt,
        true,
      );
      addKv(
        dl,
        tStr("caelcert.vault.diff_extra", "Extra in Vault"),
        d.extra_in_profile.join(", ") || noneTxt,
        true,
      );
      addKv(
        dl,
        tStr("caelcert.vault.diff_matched", "Matched"),
        d.present_in_both.join(", ") || noneTxt,
        true,
      );
      dc.appendChild(dl);
      root.appendChild(dc);
    }

    state.vaultProfiles.forEach((p) => {
      const pc = el("section", "card");
      const hdr = el("div", "row-wrap");
      const entryCount = tStr("caelcert.count.entries", "{count} entries", {
        count: p.keys.length,
      });
      hdr.appendChild(el("h3", "card-title", `${p.name} — ${entryCount}`));
      hdr.appendChild(
        makeBtn(
          tStr("caelcert.vault.delete_profile", "Delete Profile"),
          "btn-danger btn-compact",
          () => {
            postIpc({ action: "vault_delete_profile", profile: p.name });
          },
        ),
      );
      pc.appendChild(hdr);
      const wrap = el("div", "table-wrapper");
      wrap.tabIndex = 0;
      const tbl = el("table", "data-table");
      const tbody = el("tbody");
      p.keys.forEach((k) => {
        const rk = `${p.name}::${k}`;
        const tr = el("tr");
        tr.setAttribute("data-filter-text", `${p.name} ${k}`);
        tr.appendChild(el("td", "mono", k));
        tr.appendChild(
          el(
            "td",
            "mono",
            state.vaultRevealed[rk] !== undefined ? state.vaultRevealed[rk] : "••••••••",
          ),
        );
        const act = el("td", "row-wrap");
        const revealLabel =
          state.vaultRevealed[rk] !== undefined
            ? tStr("caelcert.common.hide", "Hide")
            : tStr("caelcert.common.reveal", "Reveal");
        const revealBtn = makeBtn(revealLabel, "btn-secondary btn-compact", () => {
          if (state.vaultRevealed[rk] !== undefined) {
            delete state.vaultRevealed[rk];
            renderPanel();
          } else {
            postIpc({ action: "vault_reveal_entry", profile: p.name, key: k });
          }
        });
        revealBtn.setAttribute("aria-label", `${revealLabel}: ${k}`);
        act.appendChild(revealBtn);
        const copyLabel = tStr("caelcert.common.copy", "Copy");
        const copyBtn = makeBtn(copyLabel, "btn-secondary btn-compact", () => {
          postIpc({ action: "vault_copy_entry", profile: p.name, key: k });
        });
        copyBtn.setAttribute("aria-label", `${copyLabel}: ${k}`);
        act.appendChild(copyBtn);
        const delLabel = tStr("caelcert.common.delete", "Delete");
        const delBtn = makeBtn(delLabel, "btn-danger btn-compact", () => {
          delete state.vaultRevealed[rk];
          postIpc({ action: "vault_delete_entry", profile: p.name, key: k });
        });
        delBtn.setAttribute("aria-label", `${delLabel}: ${k}`);
        act.appendChild(delBtn);
        tr.appendChild(act);
        tbody.appendChild(tr);
      });
      tbl.appendChild(tbody);
      wrap.appendChild(tbl);
      pc.appendChild(wrap);
      root.appendChild(pc);
    });
  }

  function renderSopsPanel(root) {
    root.appendChild(
      makeHeader(
        tStr("caelcert.sops.title", "SOPS Encrypted File Editor (age Backend)"),
        tStr(
          "caelcert.sops.desc",
          "Pure-Rust SOPS v3 editor (multi-recipient, lists, mac_only_encrypted, encrypted_regex, age1pq1...). Values stay in zeroized memory with zero plaintext temp files.",
        ),
      ),
    );
    const err = makeErrorBanner("sops");
    if (err) root.appendChild(err);

    const card = el("section", "card");
    const idInput = makeInput(
      "sops-identity",
      "password",
      tStr(
        "caelcert.sops.identity_placeholder",
        "AGE-SECRET-KEY-PQ-1... or AGE-SECRET-KEY-1... (never stored)",
      ),
    );
    const recInput = makeInput(
      "sops-recipient",
      "text",
      tStr("caelcert.sops.recipient_placeholder", "age1pq1... or age1... (comma-separated)"),
    );
    const fmtSel = el("select", "field-select");
    fmtSel.id = "sops-format";
    [
      ["yaml", "YAML"],
      ["json", "JSON"],
      ["env", "ENV"],
      ["ini", "INI"],
    ].forEach(([v, l]) => {
      const o = el("option", "", l);
      o.value = v;
      fmtSel.appendChild(o);
    });
    const grid = el("div", "grid-2");
    grid.appendChild(
      makeField(tStr("caelcert.sops.identity_label", "age Identity Key (masked)"), idInput),
    );
    grid.appendChild(makeField(tStr("caelcert.sops.format", "Format"), fmtSel));
    card.appendChild(grid);
    card.appendChild(
      makeField(tStr("caelcert.sops.recipient_label", "Recipient(s) (for New File)"), recInput),
    );

    const actions = el("div", "row-wrap");
    actions.appendChild(
      makeBtn(tStr("caelcert.sops.open_file", "Open SOPS File…"), "btn-primary", () => {
        clearError("sops");
        postIpc({ action: "sops_open_file", identity: idInput.value });
        idInput.value = "";
      }),
    );
    actions.appendChild(
      makeBtn(tStr("caelcert.sops.new_doc", "New SOPS Document"), "btn-secondary", () => {
        clearError("sops");
        postIpc({
          action: "sops_create_new",
          format: fmtSel.value,
          recipients: recInput.value
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
          entries: [],
        });
      }),
    );
    if (state.sops) {
      actions.appendChild(
        makeBtn(
          tStr("caelcert.sops.preview_btn", "Render Encrypted Preview"),
          "btn-secondary",
          () => {
            postIpc({ action: "sops_render_preview" });
          },
        ),
      );
      actions.appendChild(
        makeBtn(
          tStr("caelcert.sops.save_btn", "Save Re-Encrypted Atomically…"),
          "btn-primary",
          () => {
            postIpc({ action: "sops_save_file" });
          },
        ),
      );
    }
    card.appendChild(actions);
    root.appendChild(card);

    if (!state.sops) return;
    const sc = el("section", "card");
    sc.appendChild(
      el(
        "div",
        state.sops.mac_valid ? "status-banner ok" : "status-banner err",
        tStr(
          "caelcert.sops.status_banner",
          "Format: {format} | MAC: {mac} | Recipients: {recipients}",
          {
            format: state.sops.format.toUpperCase(),
            mac: state.sops.mac_valid
              ? tStr("caelcert.common.verified", "VERIFIED")
              : tStr("caelcert.common.invalid", "INVALID"),
            recipients: state.sops.recipients.join(", "),
          },
        ),
      ),
    );
    const addGrid = el("div", "grid-2");
    const newPath = makeInput("sops-new-path", "text", "db.password");
    const newVal = makeInput(
      "sops-new-val",
      "password",
      tStr("caelcert.vault.value_placeholder", "secret value"),
    );
    addGrid.appendChild(makeField(tStr("caelcert.sops.key_path", "Key Path"), newPath));
    addGrid.appendChild(makeField(tStr("caelcert.vault.value", "Value (masked)"), newVal));
    sc.appendChild(addGrid);
    sc.appendChild(
      makeBtn(tStr("caelcert.sops.add_entry", "Add / Set Entry"), "btn-secondary", () => {
        if (!newPath.value.trim()) return;
        postIpc({
          action: "sops_update_entry",
          index: state.sops.entries.length,
          path: newPath.value.trim(),
          value: newVal.value,
          encrypted: !newPath.value.trim().endsWith("_unencrypted"),
        });
        newPath.value = "";
        newVal.value = "";
      }),
    );

    const wrap = el("div", "table-wrapper");
    wrap.tabIndex = 0;
    const tbl = el("table", "data-table");
    const tbody = el("tbody");
    state.sops.entries.forEach((entry, idx) => {
      const tr = el("tr");
      tr.setAttribute("data-filter-text", entry.path);
      tr.appendChild(el("td", "mono", entry.path));
      tr.appendChild(el("td", "", entry.encrypted ? "ENC" : "plain"));
      tr.appendChild(
        el(
          "td",
          "mono",
          state.sopsRevealed[idx] !== undefined ? state.sopsRevealed[idx] : entry.preview,
        ),
      );
      const act = el("td", "row-wrap");
      if (entry.encrypted) {
        const revealLabel =
          state.sopsRevealed[idx] !== undefined
            ? tStr("caelcert.common.hide", "Hide")
            : tStr("caelcert.common.reveal", "Reveal");
        const revealBtn = makeBtn(revealLabel, "btn-secondary btn-compact", () => {
          if (state.sopsRevealed[idx] !== undefined) {
            delete state.sopsRevealed[idx];
            renderPanel();
          } else {
            postIpc({ action: "sops_reveal_entry", index: idx });
          }
        });
        revealBtn.setAttribute("aria-label", `${revealLabel}: ${entry.path}`);
        act.appendChild(revealBtn);
      }
      const copyLabel = tStr("caelcert.common.copy", "Copy");
      const copyBtn = makeBtn(copyLabel, "btn-secondary btn-compact", () => {
        postIpc({ action: "sops_copy_entry", index: idx });
      });
      copyBtn.setAttribute("aria-label", `${copyLabel}: ${entry.path}`);
      act.appendChild(copyBtn);
      const delLabel = tStr("caelcert.common.delete", "Delete");
      const delBtn = makeBtn(delLabel, "btn-danger btn-compact", () => {
        delete state.sopsRevealed[idx];
        postIpc({ action: "sops_delete_entry", index: idx });
      });
      delBtn.setAttribute("aria-label", `${delLabel}: ${entry.path}`);
      act.appendChild(delBtn);
      tr.appendChild(act);
      tbody.appendChild(tr);
    });
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
    sc.appendChild(wrap);
    root.appendChild(sc);

    if (state.sopsPreview) {
      const pc = el("section", "card");
      pc.appendChild(
        el("h3", "card-title", tStr("caelcert.sops.preview_title", "Encrypted Output Preview")),
      );
      pc.appendChild(el("pre", "code-block", state.sopsPreview));
      root.appendChild(pc);
    }
  }

  function renderAgePanel(root) {
    root.appendChild(
      makeHeader(
        tStr("caelcert.age.title", "Pure-Rust age (rage) Encryption Workbench"),
        tStr(
          "caelcert.age.desc",
          "Generate post-quantum hybrid X-Wing (age1pq1) or classic X25519 (age1) keys, and encrypt/decrypt text and files with age recipients, SSH keys, or scrypt passphrases.",
        ),
      ),
    );
    const err = makeErrorBanner("age");
    if (err) root.appendChild(err);

    const kpCard = el("section", "card");
    const kpBtns = el("div", "row-wrap");
    kpBtns.appendChild(
      makeBtn(
        tStr("caelcert.age.gen_pq", "Generate PQ Keypair (age1pq1, X-Wing)"),
        "btn-primary",
        () => {
          clearError("age");
          postIpc({ action: "age_generate_pq_keypair" });
        },
      ),
    );
    kpBtns.appendChild(
      makeBtn(
        tStr("caelcert.age.gen_classic", "Generate Classic Keypair (age1, X25519)"),
        "btn-secondary",
        () => {
          clearError("age");
          postIpc({ action: "age_generate_keypair" });
        },
      ),
    );
    kpCard.appendChild(kpBtns);
    if (state.ageKeypair) {
      const kindLabel =
        state.ageKeypair.kind === "pq_mlkem768x25519"
          ? tStr("caelcert.age.kind_pq", "Post-Quantum Hybrid (ML-KEM-768 + X25519)")
          : tStr("caelcert.age.kind_classic", "Classic X25519");
      const dl = el("dl", "kv-list");
      addKv(dl, tStr("caelcert.age.kind_label", "Key Type"), kindLabel);
      addKv(
        dl,
        tStr("caelcert.age.pub_label", "Public Recipient"),
        state.ageKeypair.public_key,
        true,
      );
      addKv(
        dl,
        tStr("caelcert.age.sec_label", "Secret Identity"),
        tStr("caelcert.age.sec_masked", "•••••••••••••••• (use Copy button)"),
        true,
      );
      kpCard.appendChild(dl);
      kpCard.appendChild(
        makeBtn(
          tStr("caelcert.age.copy_sec", "Copy Secret Key (auto-clear)"),
          "btn-secondary btn-compact",
          () => {
            postIpc({
              action: "copy_secret",
              secret: state.ageKeypair.secret_key,
              label: "age secret key",
            });
          },
        ),
      );
    }
    root.appendChild(kpCard);

    const card = el("section", "card");
    const recTa = makeTextarea(
      "age-recipients",
      tStr(
        "caelcert.age.recipients_placeholder",
        "One recipient per line: age1pq1..., age1..., ssh-ed25519 ..., or ssh-rsa …",
      ),
      false,
    );
    const idInput = makeInput(
      "age-identity",
      "password",
      tStr("caelcert.age.identity_placeholder", "AGE-SECRET-KEY-PQ-1... or AGE-SECRET-KEY-1..."),
    );
    const pwInput = makeInput(
      "age-pass",
      "password",
      tStr("caelcert.age.pass_placeholder", "Optional scrypt passphrase (instead of recipients)"),
    );
    const dataTa = makeTextarea(
      "age-data",
      tStr(
        "caelcert.age.data_placeholder",
        "Plaintext to encrypt OR armored age ciphertext to decrypt…",
      ),
      true,
    );
    const armorCb = document.createElement("input");
    armorCb.type = "checkbox";
    armorCb.checked = true;
    const armorLbl = el("label", "alg-check");
    armorLbl.appendChild(armorCb);
    armorLbl.appendChild(
      el("span", "", tStr("caelcert.age.armor_label", "ASCII Armor (text output)")),
    );

    card.appendChild(
      makeField(tStr("caelcert.age.recipients_label", "Recipients (Encrypt)"), recTa),
    );
    const grid = el("div", "grid-2");
    grid.appendChild(
      makeField(tStr("caelcert.age.identity_label", "Identity Key (Decrypt)"), idInput),
    );
    grid.appendChild(
      makeField(tStr("caelcert.age.pass_label", "Passphrase (Encrypt/Decrypt)"), pwInput),
    );
    card.appendChild(grid);
    card.appendChild(armorLbl);
    card.appendChild(makeField(tStr("caelcert.age.data_label", "Text Scratchpad"), dataTa));

    const actions = el("div", "row-wrap");
    actions.appendChild(
      makeBtn(tStr("caelcert.age.encrypt_text", "Encrypt Text"), "btn-primary", () => {
        clearError("age");
        postIpc({
          action: "age_encrypt_text",
          plaintext: dataTa.value,
          recipients: recTa.value
            .split("\n")
            .map((s) => s.trim())
            .filter(Boolean),
          passphrase: pwInput.value,
          armor: armorCb.checked,
        });
        pwInput.value = "";
      }),
    );
    actions.appendChild(
      makeBtn(tStr("caelcert.age.decrypt_text", "Decrypt Text"), "btn-secondary", () => {
        clearError("age");
        postIpc({
          action: "age_decrypt_text",
          ciphertext: dataTa.value,
          identity: idInput.value,
          passphrase: pwInput.value,
        });
        idInput.value = "";
        pwInput.value = "";
      }),
    );
    actions.appendChild(
      makeBtn(tStr("caelcert.age.encrypt_file", "Encrypt File…"), "btn-secondary", () => {
        clearError("age");
        postIpc({
          action: "age_encrypt_file",
          recipients: recTa.value
            .split("\n")
            .map((s) => s.trim())
            .filter(Boolean),
          passphrase: pwInput.value,
          armor: armorCb.checked,
        });
        pwInput.value = "";
      }),
    );
    actions.appendChild(
      makeBtn(tStr("caelcert.age.decrypt_file", "Decrypt File…"), "btn-secondary", () => {
        clearError("age");
        postIpc({ action: "age_decrypt_file", identity: idInput.value, passphrase: pwInput.value });
        idInput.value = "";
        pwInput.value = "";
      }),
    );
    card.appendChild(actions);
    root.appendChild(card);

    if (state.ageFileDone) {
      root.appendChild(
        el(
          "div",
          "status-banner ok",
          tStr("caelcert.age.file_saved", "Saved ({mode}): {filename}", {
            mode: state.ageFileDone.mode,
            filename: state.ageFileDone.filename,
          }),
        ),
      );
    }
    if (state.ageOutput) {
      const oc = el("section", "card");
      oc.appendChild(
        el(
          "h3",
          "card-title",
          tStr("caelcert.age.result_title", "Result ({mode}){lossy}", {
            mode: state.ageOutput.mode,
            lossy: state.ageOutput.lossy_utf8
              ? tStr("caelcert.age.lossy_suffix", " — lossy UTF-8")
              : "",
          }),
        ),
      );
      oc.appendChild(el("pre", "code-block", state.ageOutput.output));
      root.appendChild(oc);
    }
  }

  function renderVerifyPanel(root) {
    root.appendChild(
      makeHeader(
        tStr("caelcert.verify.title", "Offline Artifact Signature Verifier"),
        tStr(
          "caelcert.verify.desc",
          "Verify Minisign (Ed25519 & PQ SLH-DSA-SHA2-128s), OpenSSH SSHSIG, and SLSA / Sigstore bundles strictly offline against local public keys and trusted_root.json.",
        ),
      ),
    );
    const err = makeErrorBanner("verify");
    if (err) root.appendChild(err);

    const card = el("section", "card");
    const schemeSel = el("select", "field-select");
    schemeSel.id = "verify-scheme";
    [
      [
        "minisign",
        tStr(
          "caelcert.verify.scheme_minisign",
          "Minisign (.minisig — Ed25519 / SLH-DSA-SHA2-128s)",
        ),
      ],
      ["sshsig", tStr("caelcert.verify.scheme_sshsig", "SSH Signature (ssh-keygen -Y)")],
      [
        "sigstore",
        tStr("caelcert.verify.scheme_sigstore", "SLSA / Sigstore Bundle (.sigstore.json)"),
      ],
    ].forEach(([v, l]) => {
      const o = el("option", "", l);
      o.value = v;
      schemeSel.appendChild(o);
    });
    schemeSel.value = state.verifyScheme;
    schemeSel.addEventListener("change", () => {
      state.verifyScheme = schemeSel.value;
      renderPanel();
    });
    card.appendChild(makeField(tStr("caelcert.verify.scheme", "Verification Scheme"), schemeSel));

    const artTa = makeTextarea(
      "verify-artifact",
      tStr(
        "caelcert.verify.artifact_placeholder",
        "Artifact text (or use 'Verify Local File…' below)…",
      ),
      false,
    );
    card.appendChild(
      makeField(tStr("caelcert.verify.artifact_label", "Artifact Content (Text Mode)"), artTa),
    );

    if (state.verifyScheme === "minisign") {
      const pk = makeInput(
        "verify-ms-pk",
        "text",
        tStr("caelcert.verify.ms_pk_placeholder", "untrusted comment: ...\nRW... or U0w..."),
      );
      const sig = makeTextarea(
        "verify-ms-sig",
        tStr("caelcert.verify.ms_sig_placeholder", "Paste .minisig contents…"),
        false,
      );
      card.appendChild(makeField(tStr("caelcert.verify.ms_pk", "Minisign Public Key"), pk));
      card.appendChild(makeField(tStr("caelcert.verify.ms_sig", "Minisign Signature"), sig));
      const actions = el("div", "row-wrap");
      actions.appendChild(
        makeBtn(tStr("caelcert.verify.verify_text", "Verify Text"), "btn-primary", () => {
          clearError("verify");
          postIpc({
            action: "verify_minisign",
            artifact_text: artTa.value,
            use_file: false,
            pubkey: pk.value,
            signature: sig.value,
          });
        }),
      );
      actions.appendChild(
        makeBtn(tStr("caelcert.verify.verify_file", "Verify Local File…"), "btn-secondary", () => {
          clearError("verify");
          postIpc({
            action: "verify_minisign",
            use_file: true,
            pubkey: pk.value,
            signature: sig.value,
          });
        }),
      );
      card.appendChild(actions);
    } else if (state.verifyScheme === "sshsig") {
      const pk = makeInput("verify-ssh-pk", "text", "ssh-ed25519 AAAA...");
      const ns = makeInput("verify-ssh-ns", "text", "file", "file");
      const sig = makeTextarea("verify-ssh-sig", "-----BEGIN SSH SIGNATURE-----", false);
      card.appendChild(makeField(tStr("caelcert.verify.ssh_pk", "Allowed OpenSSH Public Key"), pk));
      card.appendChild(makeField(tStr("caelcert.verify.ssh_ns", "Expected Namespace"), ns));
      card.appendChild(makeField(tStr("caelcert.verify.ssh_sig", "SSH Signature PEM"), sig));
      const actions = el("div", "row-wrap");
      actions.appendChild(
        makeBtn(tStr("caelcert.verify.verify_text", "Verify Text"), "btn-primary", () => {
          clearError("verify");
          postIpc({
            action: "verify_sshsig",
            artifact_text: artTa.value,
            use_file: false,
            pubkey: pk.value,
            namespace: ns.value,
            signature_pem: sig.value,
          });
        }),
      );
      actions.appendChild(
        makeBtn(tStr("caelcert.verify.verify_file", "Verify Local File…"), "btn-secondary", () => {
          clearError("verify");
          postIpc({
            action: "verify_sshsig",
            use_file: true,
            pubkey: pk.value,
            namespace: ns.value,
            signature_pem: sig.value,
          });
        }),
      );
      card.appendChild(actions);
    } else {
      const bundleTa = makeTextarea(
        "verify-sg-bundle",
        tStr("caelcert.verify.sg_bundle_placeholder", "Paste .sigstore.json bundle…"),
        true,
      );
      const rootTa = makeTextarea(
        "verify-sg-root",
        tStr("caelcert.verify.sg_root_placeholder", "Paste local trusted_root.json…"),
        true,
      );
      card.appendChild(
        makeField(tStr("caelcert.verify.sg_bundle", "Sigstore Bundle JSON"), bundleTa),
      );
      card.appendChild(
        makeField(tStr("caelcert.verify.sg_root", "Local trusted_root.json"), rootTa),
      );
      const actions = el("div", "row-wrap");
      actions.appendChild(
        makeBtn(tStr("caelcert.verify.verify_text", "Verify Text"), "btn-primary", () => {
          clearError("verify");
          postIpc({
            action: "verify_sigstore",
            artifact_text: artTa.value,
            use_file: false,
            bundle_json: bundleTa.value,
            trusted_root_json: rootTa.value,
          });
        }),
      );
      actions.appendChild(
        makeBtn(tStr("caelcert.verify.verify_file", "Verify Local File…"), "btn-secondary", () => {
          clearError("verify");
          postIpc({
            action: "verify_sigstore",
            use_file: true,
            bundle_json: bundleTa.value,
            trusted_root_json: rootTa.value,
          });
        }),
      );
      card.appendChild(actions);
    }
    root.appendChild(card);

    const rep = state.verifyReport;
    if (!rep) return;
    root.appendChild(
      el(
        "div",
        rep.valid ? "status-banner ok" : "status-banner err",
        `${rep.scheme}: ${
          rep.valid
            ? tStr("caelcert.common.verified", "VERIFIED")
            : rep.error || tStr("caelcert.common.failed", "FAILED")
        }${rep.signer ? ` — ${rep.signer}` : ""}`,
      ),
    );
    if (rep.trusted_comment) {
      root.appendChild(
        el(
          "div",
          "status-banner",
          tStr("caelcert.verify.trusted_comment", "Trusted comment: {comment}", {
            comment: rep.trusted_comment,
          }),
        ),
      );
    }
    const tbl = el("table", "data-table");
    const tbody = el("tbody");
    rep.checks.forEach((c) => {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", c.name));
      tr.appendChild(
        el(
          "td",
          "",
          c.passed ? tStr("caelcert.common.pass", "PASS") : tStr("caelcert.common.fail", "FAIL"),
        ),
      );
      tr.appendChild(el("td", "", c.detail));
      tbody.appendChild(tr);
    });
    tbl.appendChild(tbody);
    const rc = el("section", "card");
    rc.appendChild(tbl);
    root.appendChild(rc);
  }

  function renderCodecsPanel(root) {
    root.appendChild(
      makeHeader(
        tStr("caelcert.codecs.title", "Offline Codec & Hash Scratchpad"),
        tStr(
          "caelcert.codecs.desc",
          "Encode/decode Base64, Base64URL, hex, URL-encoding, and compute SHA-256, SHA-512, and BLAKE3 digests strictly offline.",
        ),
      ),
    );
    const err = makeErrorBanner("codecs");
    if (err) root.appendChild(err);

    const card = el("section", "card");
    const opSel = el("select", "field-select");
    opSel.id = "codec-op";
    [
      ["hash", tStr("caelcert.codecs.op_hash", "Hash Only (SHA-256 / SHA-512 / BLAKE3)")],
      ["b64_encode", tStr("caelcert.codecs.op_b64_encode", "Base64 Encode")],
      ["b64_decode", tStr("caelcert.codecs.op_b64_decode", "Base64 Decode")],
      ["b64url_encode", tStr("caelcert.codecs.op_b64url_encode", "Base64URL Encode")],
      ["b64url_decode", tStr("caelcert.codecs.op_b64url_decode", "Base64URL Decode")],
      ["hex_encode", tStr("caelcert.codecs.op_hex_encode", "Hex Encode")],
      ["hex_decode", tStr("caelcert.codecs.op_hex_decode", "Hex Decode")],
      ["url_encode", tStr("caelcert.codecs.op_url_encode", "URL Encode")],
      ["url_decode", tStr("caelcert.codecs.op_url_decode", "URL Decode")],
    ].forEach(([v, l]) => {
      const o = el("option", "", l);
      o.value = v;
      opSel.appendChild(o);
    });
    const inputTa = makeTextarea(
      "codec-input",
      tStr("caelcert.codecs.input_placeholder", "Enter text or encoded payload…"),
      true,
    );
    card.appendChild(makeField(tStr("caelcert.codecs.operation", "Operation"), opSel));
    card.appendChild(makeField(tStr("caelcert.codecs.input", "Input"), inputTa));
    card.appendChild(
      makeBtn(tStr("caelcert.codecs.run", "Run"), "btn-primary", () => {
        clearError("codecs");
        postIpc({ action: "run_codec", operation: opSel.value, input: inputTa.value });
      }),
    );
    root.appendChild(card);

    const res = state.codecResult;
    if (!res) return;
    const oc = el("section", "card");
    oc.appendChild(
      el(
        "h3",
        "card-title",
        tStr("caelcert.codecs.output_title", "Output ({bytes} byte(s)){lossy}", {
          bytes: res.output_bytes,
          lossy: res.lossy_utf8
            ? tStr("caelcert.codecs.lossy_suffix", " — binary/lossy UTF-8")
            : "",
        }),
      ),
    );
    oc.appendChild(el("pre", "code-block", res.output));
    const dl = el("dl", "kv-list");
    addKv(dl, "SHA-256", res.sha256, true);
    addKv(dl, "SHA-512", res.sha512, true);
    addKv(dl, "BLAKE3", res.blake3, true);
    oc.appendChild(dl);
    root.appendChild(oc);
  }

  function renderPanel() {
    const root = document.getElementById("panel-root");
    if (!root) return;
    root.textContent = "";
    root.setAttribute("aria-labelledby", `tab-${state.activeTab}`);
    switch (state.activeTab) {
      case "certs":
        renderCertsPanel(root);
        break;
      case "jwt":
        renderJwtPanel(root);
        break;
      case "local_ca":
        renderLocalCaPanel(root);
        break;
      case "ssh":
        renderSshPanel(root);
        break;
      case "vault":
        renderVaultPanel(root);
        break;
      case "sops":
        renderSopsPanel(root);
        break;
      case "age":
        renderAgePanel(root);
        break;
      case "verify":
        renderVerifyPanel(root);
        break;
      case "codecs":
        renderCodecsPanel(root);
        break;
      default:
        renderCertsPanel(root);
        break;
    }
    applyFindFilter();
  }

  function openMenu(kind, anchorId, focusFirst) {
    if (!UI) return;
    if (kind === "file") {
      UI.openMenuPopover({
        kind,
        anchorId,
        ariaLabel: tStr("caelcert.menu.file_aria", "File menu"),
        focusFirst,
        items: [
          {
            id: "mi-prefs",
            label: `${tStr("common.prefs.title", "Preferences")}…`,
            shortcut: "Ctrl+,",
            onClick: () => openPrefs("appearance"),
          },
          { type: "divider" },
          {
            id: "mi-exit",
            label: tStr("caelcert.menu.exit", "Exit"),
            onClick: () => postIpc({ action: "exit" }),
          },
        ],
      });
    } else if (kind === "edit") {
      UI.openMenuPopover({
        kind,
        anchorId,
        ariaLabel: tStr("caelcert.menu.edit_aria", "Edit menu"),
        focusFirst,
        items: [
          {
            id: "mi-find",
            label: tStr("caelcert.menu.find", "Find…"),
            shortcut: "Ctrl+F",
            onClick: () => toggleFindBar(true),
          },
        ],
      });
    } else if (kind === "view") {
      UI.openMenuPopover({
        kind,
        anchorId,
        ariaLabel: tStr("caelcert.menu.view_aria", "View menu"),
        focusFirst,
        items: [
          {
            id: "mi-sidebar",
            label: tStr("caelcert.toolbar.sidebar", "Sidebar"),
            role: "menuitemcheckbox",
            checked: state.config.sidebar_open !== false,
            onClick: () => {
              setPref("sidebar_open", state.config.sidebar_open === false);
              applySidebar();
              renderToolbar();
            },
          },
          { type: "divider" },
          {
            id: "mi-theme",
            label: tStr("common.toolbar.theme_cycle_title", "Cycle Theme"),
            shortcut: "Ctrl+Shift+T",
            onClick: () => postIpc({ action: "cycle_theme_mode" }),
          },
          {
            id: "mi-pin",
            label: tStr("common.toolbar.always_on_top_aria", "Always on top"),
            role: "menuitemcheckbox",
            checked: Boolean(state.config.always_on_top),
            shortcut: "Ctrl+Shift+P",
            onClick: () => postIpc({ action: "toggle_always_on_top" }),
          },
          {
            id: "mi-fs",
            label: tStr("caelcert.menu.fullscreen", "Toggle Fullscreen"),
            shortcut: "F11",
            onClick: () => postIpc({ action: "toggle_fullscreen" }),
          },
        ],
      });
    }
  }

  function renderToolbar() {
    const bar = document.getElementById("toolbar");
    if (!bar || !UI) return;
    UI.renderStandardToolbar(bar, {
      menus: [
        { id: "file", kind: "file", label: tStr("caelcert.menu.file", "File") },
        { id: "edit", kind: "edit", label: tStr("caelcert.menu.edit", "Edit") },
        { id: "view", kind: "view", label: tStr("caelcert.menu.view", "View") },
      ],
      onOpenMenu: openMenu,
      onCommands: openPalette,
      onAbout: openAbout,
      standardActions: {
        reload: {
          id: "btn-reload",
          title: tStr("caelcert.toolbar.reload_title", "Reload (Ctrl+R)"),
          ariaLabel: tStr("caelcert.toolbar.reload", "Reload"),
          onClick: (e) => {
            UI.spinIconButton(e.currentTarget);
            postIpc({ action: "reload" });
          },
        },
        sidebar: {
          id: "btn-sidebar",
          active: state.config.sidebar_open !== false,
          ariaPressed: state.config.sidebar_open !== false,
          title: tStr("caelcert.toolbar.sidebar_title", "Toggle Sidebar"),
          ariaLabel: tStr("caelcert.toolbar.sidebar", "Sidebar"),
          onClick: () => {
            setPref("sidebar_open", state.config.sidebar_open === false);
            applySidebar();
            renderToolbar();
          },
        },
        find: {
          id: "btn-find",
          active: isFindOpen(),
          ariaPressed: isFindOpen(),
          title: tStr("caelcert.toolbar.find_title", "Find (Ctrl+F)"),
          ariaLabel: tStr("caelcert.toolbar.find", "Find"),
          onClick: () => toggleFindBar(),
        },
      },
      zoom: {
        percent: state.config.zoom_percent || 100,
        onOut: () => stepZoom(-10),
        onReset: resetZoom,
        onIn: () => stepZoom(10),
      },
      theme: {
        mode: state.config.theme_mode || "system",
        onCycle: () => postIpc({ action: "cycle_theme_mode" }),
      },
      pin: {
        active: Boolean(state.config.always_on_top),
        onToggle: () => postIpc({ action: "toggle_always_on_top" }),
      },
    });
  }

  function renderStatusBar(metricsText) {
    const bar = document.getElementById("status-bar");
    if (!bar || !UI) return;
    UI.renderStandardStatusBar(bar, {
      showMetrics: Boolean(state.config.show_ram_metrics),
      metricsText: metricsText !== undefined ? metricsText : state.lastRamText || "",
      defaultReady: true,
    });
  }

  function formatRamMetrics(metrics) {
    if (!metrics || typeof metrics !== "object") return "";
    const total = Number(metrics.total_bytes) || 0;
    const app = Number(metrics.app_bytes) || 0;
    const wv = Number(metrics.webview_bytes) || 0;
    const toMb = (b) => `${(b / (1024 * 1024)).toFixed(1)} MB`;
    if (total > 0) {
      return `RAM ${toMb(total)} (${toMb(app)} + ${toMb(wv)})`;
    }
    return "";
  }

  function syncRamTimer() {
    const want = Boolean(state.config.show_ram_metrics) && !document.hidden;
    if (want && state.ramTimer === null) {
      postIpc({ action: "request_ram_metrics" });
      state.ramTimer = window.setInterval(() => {
        if (!document.hidden && state.config.show_ram_metrics) {
          postIpc({ action: "request_ram_metrics" });
        }
      }, 3000);
    } else if (!want && state.ramTimer !== null) {
      window.clearInterval(state.ramTimer);
      state.ramTimer = null;
    }
  }

  function openPrefs(activeTab, preserveFocus) {
    if (!UI) return;
    const i18nPayload = state.i18nPayload || {};
    const categories = [
      {
        id: "appearance",
        label: tStr("caelcert.prefs.appearance", "Appearance"),
        render: (panel) => {
          panel.textContent = "";
          panel.appendChild(
            el(
              "h3",
              "prefs-section-title",
              tStr("caelcert.prefs.theme_contrast", "Theme & Contrast"),
            ),
          );
          const modeRow = el("div", "prefs-row");
          modeRow.appendChild(
            el("div", "prefs-row-label", tStr("caelcert.prefs.theme_mode", "Theme Mode")),
          );
          const seg = el("div", "seg-group three");
          ["system", "light", "dark"].forEach((mode) => {
            const btn = el("button", "seg-btn", themeModeLabel(mode));
            btn.type = "button";
            if ((state.config.theme_mode || "system") === mode) {
              btn.classList.add("active", "cael-active");
            }
            btn.addEventListener("click", () => {
              setPref("theme_mode", mode);
              seg.querySelectorAll(".seg-btn").forEach((b) => {
                b.classList.toggle("active", b === btn);
                b.classList.toggle("cael-active", b === btn);
              });
            });
            seg.appendChild(btn);
          });
          modeRow.appendChild(seg);
          panel.appendChild(modeRow);

          const themeRow = el("div", "prefs-row");
          const themeLabel = el(
            "label",
            "prefs-row-label",
            tStr("common.prefs.theme.color_label", "Color Theme"),
          );
          themeLabel.htmlFor = "pref-color-theme";
          themeRow.appendChild(themeLabel);
          const themeSel = document.createElement("select");
          themeSel.className = "pop-select";
          themeSel.id = "pref-color-theme";
          UI.orderThemes(state.themes).forEach((t) => {
            const opt = document.createElement("option");
            opt.value = t.id;
            const label = UI.themeDisplayName(t);
            opt.textContent = t.is_user
              ? tStr("caelcert.prefs.theme_custom_suffix", "{name} (Custom)", { name: label })
              : label;
            themeSel.appendChild(opt);
          });
          themeSel.value = state.config.color_theme || "default";
          themeSel.addEventListener("change", () => setPref("color_theme", themeSel.value));
          themeRow.appendChild(themeSel);
          panel.appendChild(themeRow);

          state.activeAccentPrefsApi = UI.buildAccentPrefsSection({
            accentLight: state.config.accent_light || "default",
            accentDark: state.config.accent_dark || "default",
            effectiveTheme: state.effectiveTheme,
            onChange: (mode, value) =>
              setPref(mode === "dark" ? "accent_dark" : "accent_light", value),
          });
          panel.appendChild(state.activeAccentPrefsApi.element);

          const makeCheck = (id, key, label, desc) => {
            const row = el("div", "prefs-row");
            const lbl = el("label", "pop-check");
            const cb = document.createElement("input");
            cb.id = id;
            cb.type = "checkbox";
            cb.checked = Boolean(state.config[key]);
            cb.addEventListener("change", () => setPref(key, cb.checked));
            lbl.appendChild(cb);
            lbl.appendChild(el("span", "", label));
            row.appendChild(lbl);
            if (desc) row.appendChild(el("div", "prefs-desc", desc));
            return row;
          };
          panel.appendChild(
            makeCheck(
              "pref-boost-contrast",
              "boost_contrast",
              tStr("caelcert.prefs.boost_contrast", "Boost UI Contrast"),
              tStr(
                "caelcert.prefs.boost_contrast_desc",
                "Stronger borders and WCAG 2.1 AA accent highlights.",
              ),
            ),
          );
          panel.appendChild(
            makeCheck(
              "pref-backdrop-blur",
              "backdrop_blur",
              tStr("caelcert.prefs.backdrop_blur", "Modal Backdrop Blur"),
              tStr(
                "caelcert.prefs.backdrop_blur_desc",
                "Blur background behind dialogs (uses extra GPU/CPU).",
              ),
            ),
          );
          if (boot.is_windows) {
            panel.appendChild(
              makeCheck(
                "pref-match-titlebar",
                "match_titlebar_color",
                tStr("caelcert.prefs.match_titlebar", "Match Titlebar Color"),
                tStr(
                  "caelcert.prefs.match_titlebar_desc",
                  "Tint the Windows caption bar to match the active theme.",
                ),
              ),
            );
            panel.appendChild(
              makeCheck(
                "pref-mica",
                "mica_backdrop",
                tStr("caelcert.prefs.mica_backdrop", "Mica Window Backdrop"),
                tStr(
                  "caelcert.prefs.mica_backdrop_desc",
                  "Enable Windows 11 translucent Mica backdrop.",
                ),
              ),
            );
          }

          state.activeThemeActionsApi = UI.buildThemeActionsSection({
            deferReloadStatus: true,
            warnings: state.themeWarnings,
            showCustomCss: true,
            customCssLabel: tStr("caelcert.prefs.open_custom_css", "Open custom.css"),
            onOpenFolder: () => postIpc({ action: "open_themes_dir" }),
            onOpenCustomCss: () => postIpc({ action: "open_custom_css" }),
            onExportCurrent: () => postIpc({ action: "export_theme" }),
            onReload: () => postIpc({ action: "reload_themes" }),
          });
          panel.appendChild(state.activeThemeActionsApi.element);

          if (!state.systemFonts && !state.loadingSystemFonts) {
            state.loadingSystemFonts = true;
            postIpc({ action: "list_fonts" });
          }
          state.activeFontPrefsApi = UI.buildFontPrefsSection({
            uiFont: state.config.ui_font || "default",
            monoFont: state.config.mono_font || "default",
            systemFonts: state.systemFonts,
            userFonts: state.userFonts,
            loadingSystemFonts: state.loadingSystemFonts,
            onUiFontChange: (v) => {
              setPref("ui_font", v);
              applyFonts();
            },
            onMonoFontChange: (v) => {
              setPref("mono_font", v);
              applyFonts();
            },
            onOpenFontsFolder: () => postIpc({ action: "open_fonts_folder" }),
            onReloadFonts: () => postIpc({ action: "reload_fonts" }),
          });
          panel.appendChild(state.activeFontPrefsApi.element);
        },
      },
      {
        id: "performance",
        label: tStr("caelcert.prefs.performance", "Performance"),
        render: (panel) => {
          panel.textContent = "";
          panel.appendChild(
            el("h3", "prefs-section-title", tStr("caelcert.prefs.performance", "Performance")),
          );
          const makePerfCheck = (id, key, label, desc) => {
            const row = el("div", "prefs-row");
            const lbl = el("label", "pop-check");
            const cb = document.createElement("input");
            cb.id = id;
            cb.type = "checkbox";
            cb.checked = Boolean(state.config[key]);
            cb.addEventListener("change", () => setPref(key, cb.checked));
            lbl.appendChild(cb);
            lbl.appendChild(el("span", "", label));
            row.appendChild(lbl);
            if (desc) row.appendChild(el("div", "prefs-desc", desc));
            return row;
          };
          panel.appendChild(
            makePerfCheck(
              "pref-show-ram",
              "show_ram_metrics",
              tStr("caelcert.prefs.show_ram_metrics", "Show memory metrics in status bar"),
              tStr(
                "caelcert.prefs.show_ram_metrics_desc",
                "Off by default; zero polling occurs when disabled.",
              ),
            ),
          );
          panel.appendChild(
            makePerfCheck(
              "pref-gpu",
              "gpu_acceleration",
              tStr("caelcert.prefs.gpu_acceleration", "GPU Acceleration (restart required)"),
              tStr(
                "caelcert.prefs.gpu_acceleration_desc",
                "Use hardware compositing for WebView rendering (uses additional GPU memory).",
              ),
            ),
          );
        },
      },
      {
        id: "security",
        label: tStr("caelcert.prefs.security", "Security"),
        render: (panel) => {
          panel.textContent = "";
          panel.appendChild(
            el(
              "h3",
              "prefs-section-title",
              tStr("caelcert.prefs.clipboard_hygiene", "Clipboard Hygiene"),
            ),
          );
          const row = el("div", "prefs-row");
          const lbl = el(
            "label",
            "prefs-row-label",
            tStr("caelcert.prefs.clipboard_secs", "Auto-Clear Secret Clipboard (seconds)"),
          );
          lbl.htmlFor = "pref-clip-secs";
          const inp = makeInput(
            "pref-clip-secs",
            "number",
            "30",
            state.config.clipboard_clear_secs || 30,
          );
          inp.min = "5";
          inp.max = "300";
          inp.addEventListener("change", () => {
            const clamped = Math.max(5, Math.min(300, Math.round(Number(inp.value) || 30)));
            inp.value = String(clamped);
            setPref("clipboard_clear_secs", clamped);
          });
          row.appendChild(lbl);
          row.appendChild(inp);
          panel.appendChild(row);
        },
      },
    ];
    const langCat = UI.buildLanguagePrefsCategory({
      configLanguage: i18nPayload.config_language,
      activeLocale: i18nPayload.active_locale,
      systemLocale: i18nPayload.system_locale,
      availableLocales: i18nPayload.available_locales,
      localesDirDisplay: i18nPayload.locales_dir_display,
      sharedLocalesDirDisplay: i18nPayload.shared_locales_dir_display,
      loadWarnings: i18nPayload.load_warnings,
      onChange: (language) => postIpc({ action: "set_language", language }),
      onReload: () => postIpc({ action: "reload_locales" }),
      onOpenFolder: () => postIpc({ action: "open_locales_folder" }),
      onExportTemplate: () => postIpc({ action: "export_locale_template", mode: "english" }),
      onExportCurrent: () => postIpc({ action: "export_locale_template", mode: "current" }),
    });
    categories.splice(1, 0, langCat);

    UI.openPrefsModal({
      title: tStr("common.prefs.title", "Preferences"),
      activeTab: typeof activeTab === "string" ? activeTab : "appearance",
      preserveFocus: Boolean(preserveFocus),
      categories,
      onClose: () => {
        state.activeAccentPrefsApi = null;
        state.activeThemeActionsApi = null;
        state.activeFontPrefsApi = null;
      },
    });
  }

  function openAbout() {
    if (!UI) return;
    UI.openAboutModal({
      name: boot.app_name || "CaelCert",
      version: boot.version || "0.2.0",
      description: boot.description || "",
      iconUrl: "/icon-128.png",
      repoUrl: boot.repo_url || "https://github.com/cael-apps/caelcert",
      licenseUrl: boot.license_url || "https://opensource.org/license/mit",
      onOpenUrl: (url) => postIpc({ action: "open_external", url }),
      onCheckUpdates: () => postIpc({ action: "check_updates" }),
      lastUpdateResult: state.updateResult,
    });
  }

  function openPalette() {
    if (!UI) return;
    UI.openCommandPalette({
      hints: [
        { prefix: ">", label: tStr("common.palette.hint_commands", "commands") },
        { prefix: "@", label: tStr("common.palette.hint_themes", "themes") },
      ],
      getItems: () => [
        ...TOOLS.map((t) => ({
          mode: "commands",
          badge: tStr("caelcert.palette.tool_badge", "Tool"),
          title: toolLabel(t),
          run: () => selectTab(t.id),
        })),
        {
          mode: "commands",
          badge: tStr("caelcert.palette.cmd_badge", "Cmd"),
          title: tStr("common.prefs.title", "Preferences"),
          run: () => openPrefs("appearance"),
        },
        {
          mode: "commands",
          badge: tStr("caelcert.palette.cmd_badge", "Cmd"),
          title: tStr("common.toolbar.theme_cycle_title", "Cycle Theme"),
          run: () => postIpc({ action: "cycle_theme_mode" }),
        },
        {
          mode: "commands",
          badge: tStr("caelcert.palette.cmd_badge", "Cmd"),
          title: tStr("caelcert.palette.clear_clip", "Clear Secret Clipboard"),
          run: () => postIpc({ action: "clear_clipboard_now" }),
        },
        {
          mode: "commands",
          badge: tStr("caelcert.palette.cmd_badge", "Cmd"),
          title: tStr("common.toolbar.about", "About"),
          run: openAbout,
        },
        ...state.themes.map((th) => ({
          mode: "themes",
          badge: "@",
          title: UI.themeDisplayName(th),
          run: () => setPref("color_theme", th.id),
        })),
      ],
    });
  }

  window.__CAEL_HANDLE_MESSAGE__ = (msg) => {
    if (!msg || typeof msg !== "object") return;
    switch (msg.type) {
      case "config_updated":
        if (msg.config) {
          state.config = { ...msg.config };
          if (!state.config.show_ram_metrics) state.lastRamText = "";
          applyZoom();
          applySidebar();
          applyFonts();
          renderToolbar();
          renderStatusBar();
          syncRamTimer();
        }
        break;
      case "ram_metrics":
        state.lastRamText = formatRamMetrics(msg.metrics);
        renderStatusBar(state.lastRamText);
        break;
      case "theme_applied": {
        state.effectiveTheme = msg.effective_theme || state.effectiveTheme;
        if (typeof msg.theme_mode === "string") state.config.theme_mode = msg.theme_mode;
        if (typeof msg.color_theme === "string") state.config.color_theme = msg.color_theme;
        if (typeof msg.boost_contrast === "boolean") {
          state.config.boost_contrast = msg.boost_contrast;
        }
        if (typeof msg.backdrop_blur === "boolean") {
          state.config.backdrop_blur = msg.backdrop_blur;
        }
        const root = document.documentElement;
        root.setAttribute("data-theme", msg.effective_theme || "dark");
        root.setAttribute("data-theme-mode", msg.theme_mode || "system");
        root.setAttribute("data-contrast", msg.boost_contrast ? "high" : "standard");
        root.setAttribute("data-backdrop-blur", msg.backdrop_blur ? "on" : "off");
        const styleEl = document.getElementById("cael-theme-css");
        if (styleEl && typeof msg.css === "string") styleEl.textContent = msg.css;
        UI?.clearAccentPreviewCss?.();
        state.activeAccentPrefsApi?.sync?.({
          accentLight: state.config.accent_light || "default",
          accentDark: state.config.accent_dark || "default",
          effectiveTheme: state.effectiveTheme,
        });
        renderToolbar();
        if (typeof msg.theme_mode === "string" && state.lastThemeMode !== msg.theme_mode) {
          state.lastThemeMode = msg.theme_mode;
          UI?.announce?.(themeModeLabel(msg.theme_mode));
        }
        break;
      }
      case "themes_reloaded": {
        state.themes = Array.isArray(msg.themes) ? msg.themes : state.themes;
        state.themeWarnings = Array.isArray(msg.theme_warnings) ? msg.theme_warnings : [];
        const styleEl = document.getElementById("cael-theme-css");
        if (styleEl && typeof msg.css === "string") styleEl.textContent = msg.css;
        const themeSel = document.getElementById("pref-color-theme");
        if (themeSel && UI) {
          themeSel.textContent = "";
          UI.orderThemes(state.themes).forEach((t) => {
            const opt = document.createElement("option");
            opt.value = t.id;
            const label = UI.themeDisplayName(t);
            opt.textContent = t.is_user
              ? tStr("caelcert.prefs.theme_custom_suffix", "{name} (Custom)", { name: label })
              : label;
            themeSel.appendChild(opt);
          });
          themeSel.value = state.config.color_theme || "default";
        }
        state.activeThemeActionsApi?.updateWarnings?.(
          state.themeWarnings,
          tStr("common.prefs.theme.reloaded", "Themes reloaded."),
        );
        break;
      }
      case "user_fonts_updated":
        state.userFonts = msg.user_fonts || state.userFonts;
        applyFonts();
        state.activeFontPrefsApi?.updateLists?.({ userFonts: state.userFonts });
        break;
      case "system_fonts_listed":
        state.systemFonts = msg.fonts || state.systemFonts;
        state.loadingSystemFonts = false;
        state.activeFontPrefsApi?.updateLists?.({
          systemFonts: state.systemFonts,
          loadingSystemFonts: false,
        });
        break;
      case "i18n_updated":
        if (I18n && msg.i18n) {
          I18n.init(msg.i18n);
          state.i18nPayload = msg.i18n;
          document.documentElement.lang = I18n.getLocale();
          document.documentElement.dir = I18n.getDir();
          I18n.applyDom(document);
          renderNav();
          renderToolbar();
          renderStatusBar();
          renderPanel();
          const prefsModal = document.getElementById("prefs-modal");
          if (prefsModal && !prefsModal.classList.contains("hidden")) {
            const activeTabBtn = prefsModal.querySelector(
              ".prefs-nav-btn[aria-current='page'], .prefs-nav-btn.active",
            );
            const activeTab = activeTabBtn?.getAttribute("data-prefs-tab") || "language";
            openPrefs(activeTab, true);
          }
        }
        break;
      case "update_result":
        state.updateResult = msg.result || null;
        UI?.setUpdateResult?.(msg.result);
        break;
      case "dialog":
        if (UI && msg.spec) {
          UI.openAppDialog(msg.spec, (choice) => {
            postIpc({ action: "dialog_response", id: msg.spec.id, choice });
          });
        }
        break;
      case "toast":
        if (UI && msg.message) UI.showToast(msg.message);
        break;
      case "op_error":
        state.errors[msg.section] = msg.message;
        renderPanel();
        break;
      case "cert_report":
        clearError("certs");
        state.certReport = msg.report;
        renderPanel();
        break;
      case "jwt_result":
        clearError("jwt");
        state.jwtReport = msg.report;
        renderPanel();
        break;
      case "local_ca_generated":
        clearError("local_ca");
        state.localCaBundle = msg.bundle;
        state.localCaExportedFiles = null;
        renderPanel();
        break;
      case "local_ca_exported":
        clearError("local_ca");
        state.localCaExportedFiles = msg.files;
        renderPanel();
        break;
      case "ssh_report":
        clearError("ssh");
        state.sshReport = msg.report;
        renderPanel();
        break;
      case "vault_profiles":
        clearError("vault");
        state.vaultProfiles = msg.profiles || [];
        renderPanel();
        break;
      case "vault_revealed":
        state.vaultRevealed[`${msg.profile}::${msg.key}`] = msg.value;
        renderPanel();
        break;
      case "vault_imported":
        state.vaultImported = msg.report;
        UI?.showToast?.(
          tStr("caelcert.vault.imported_toast", "Imported {count} key(s) into '{profile}'.", {
            count: msg.report.entries.length,
            profile: msg.profile,
          }),
        );
        break;
      case "vault_diff":
        clearError("vault");
        state.vaultDiff = msg.report;
        renderPanel();
        break;
      case "vault_backup_exported":
        clearError("vault");
        state.vaultBackupStatus = tStr(
          "caelcert.vault.backup_exported_msg",
          "Exported {profiles} profile(s), {keys} key(s) to {file}.",
          {
            profiles: msg.profile_count,
            keys: msg.key_count,
            file: msg.filename,
          },
        );
        UI?.showToast?.(state.vaultBackupStatus);
        renderPanel();
        break;
      case "vault_backup_imported":
        clearError("vault");
        state.vaultBackupStatus = tStr(
          "caelcert.vault.backup_imported_msg",
          "Restored {profiles} profile(s): +{added} added, ~{updated} updated, {skipped} skipped.",
          {
            profiles: msg.report.profiles_imported,
            added: msg.report.keys_added,
            updated: msg.report.keys_updated,
            skipped: msg.report.keys_skipped,
          },
        );
        UI?.showToast?.(state.vaultBackupStatus);
        renderPanel();
        break;
      case "sops_loaded":
        clearError("sops");
        state.sops = msg;
        state.sopsRevealed = {};
        renderPanel();
        break;
      case "sops_revealed":
        state.sopsRevealed[msg.index] = msg.value;
        renderPanel();
        break;
      case "sops_preview":
        state.sopsPreview = msg.encrypted_text;
        renderPanel();
        break;
      case "age_keypair_generated":
        clearError("age");
        state.ageKeypair = msg.keypair;
        renderPanel();
        break;
      case "age_text_result":
        clearError("age");
        state.ageOutput = msg;
        renderPanel();
        break;
      case "age_file_done":
        clearError("age");
        state.ageFileDone = msg;
        renderPanel();
        break;
      case "verify_result":
        clearError("verify");
        state.verifyReport = msg.report;
        renderPanel();
        break;
      case "codec_output":
        clearError("codecs");
        state.codecResult = msg.result;
        renderPanel();
        break;
      default:
        break;
    }
  };

  function cycleLandmarkFocus(reverse) {
    const modalIds = ["prefs-modal", "about-modal", "palette-modal", "app-dialog"];
    const modalOpen = modalIds.some((id) => {
      const m = document.getElementById(id);
      return m && !m.classList.contains("hidden");
    });
    if (modalOpen) return false;

    const landmarks = [];
    const toolbar = document.getElementById("toolbar");
    if (toolbar) {
      const target = toolbar.querySelector(
        "button:not([disabled]), [tabindex]:not([tabindex='-1']):not([disabled])",
      );
      if (target) landmarks.push({ container: toolbar, target });
    }
    const sidebar = document.getElementById("sidebar");
    if (sidebar && !sidebar.classList.contains("hidden")) {
      const target =
        sidebar.querySelector(".nav-tab[tabindex='0']") ||
        sidebar.querySelector(".nav-tab") ||
        sidebar;
      landmarks.push({ container: sidebar, target });
    }
    const mainPane = document.getElementById("main-pane");
    if (mainPane) {
      landmarks.push({ container: mainPane, target: mainPane });
    }
    if (landmarks.length === 0) return false;

    const active = document.activeElement;
    const currentIdx = landmarks.findIndex((lm) => lm.container.contains(active));
    let nextIdx;
    if (currentIdx === -1) {
      nextIdx = reverse ? landmarks.length - 1 : 0;
    } else {
      nextIdx = reverse
        ? (currentIdx - 1 + landmarks.length) % landmarks.length
        : (currentIdx + 1) % landmarks.length;
    }
    landmarks[nextIdx].target.focus();
    return true;
  }

  document.addEventListener("keydown", (e) => {
    const mod = e.ctrlKey || e.metaKey;
    const key = e.key.toLowerCase();
    if (mod && !e.altKey && key === ",") {
      e.preventDefault();
      openPrefs("appearance");
    } else if (mod && !e.altKey && key === "k") {
      e.preventDefault();
      openPalette();
    } else if (mod && !e.altKey && key === "f") {
      e.preventDefault();
      toggleFindBar(true);
    } else if (mod && !e.altKey && key === "r") {
      e.preventDefault();
      postIpc({ action: "reload" });
    } else if (mod && !e.altKey && (e.key === "=" || e.key === "+")) {
      e.preventDefault();
      stepZoom(10);
    } else if (mod && !e.altKey && e.key === "-") {
      e.preventDefault();
      stepZoom(-10);
    } else if (mod && !e.altKey && e.key === "0") {
      e.preventDefault();
      resetZoom();
    } else if (mod && e.shiftKey && key === "t") {
      e.preventDefault();
      postIpc({ action: "cycle_theme_mode" });
    } else if (mod && e.shiftKey && key === "p") {
      e.preventDefault();
      postIpc({ action: "toggle_always_on_top" });
    } else if (e.key === "F6") {
      if (cycleLandmarkFocus(e.shiftKey)) {
        e.preventDefault();
      }
    } else if (e.key === "F11") {
      e.preventDefault();
      postIpc({ action: "toggle_fullscreen" });
    } else if (e.key === "Escape" && isFindOpen()) {
      toggleFindBar(false);
    }
  });

  document.getElementById("btn-find-close")?.addEventListener("click", () => toggleFindBar(false));
  document.getElementById("find-input")?.addEventListener("input", (e) => {
    state.findQuery = e.target.value || "";
    applyFindFilter();
  });
  document.getElementById("btn-clear-clip")?.addEventListener("click", () => {
    postIpc({ action: "clear_clipboard_now" });
  });

  document.addEventListener("visibilitychange", syncRamTimer);

  applyZoom();
  applySidebar();
  applyFonts();
  renderNav();
  renderToolbar();
  renderStatusBar();
  renderPanel();
  syncRamTimer();
  postIpc({ action: "ready" });
})();
