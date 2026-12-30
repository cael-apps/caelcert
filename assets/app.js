(() => {
  "use strict";

  const boot = window.__CAEL_BOOT__ || {};
  const UI = window.CaelUI;
  const I18n = window.CaelI18n;

  const TOOLS = [
    { id: "certs", label: "Certificates" },
    { id: "jwt", label: "JWT / JWK" },
    { id: "local_ca", label: "Local CA" },
    { id: "ssh", label: "SSH Audit" },
    { id: "vault", label: ".env Vault" },
    { id: "sops", label: "SOPS Editor" },
    { id: "age", label: "age Encrypt" },
    { id: "verify", label: "Verify Sigs" },
    { id: "codecs", label: "Codecs & Hash" },
  ];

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
    activeTab: TOOLS.some((t) => t.id === boot.config?.active_tab) ? boot.config.active_tab : "certs",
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
    sops: null,
    sopsRevealed: {},
    sopsPreview: "",
    ageKeypair: null,
    ageOutput: null,
    ageFileDone: null,
    verifyScheme: "minisign",
    verifyReport: null,
    codecResult: null,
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
      const btn = el("button", "nav-tab", tool.label);
      btn.type = "button";
      btn.id = `tab-${tool.id}`;
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-controls", "panel-root");
      const active = state.activeTab === tool.id;
      btn.setAttribute("aria-selected", active ? "true" : "false");
      btn.tabIndex = active ? 0 : -1;
      btn.addEventListener("click", () => selectTab(tool.id));
      btn.addEventListener("keydown", (e) => {
        if (e.key === "ArrowDown" || e.key === "ArrowUp") {
          e.preventDefault();
          const nextIdx =
            e.key === "ArrowDown" ? (idx + 1) % TOOLS.length : (idx - 1 + TOOLS.length) % TOOLS.length;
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

  function renderCertsPanel(root) {
    root.appendChild(
      makeHeader(
        "X.509 & PKCS Inspector",
        "Inspect PEM, DER, CSR, and PKCS#12 (.pfx/.p12) bundles strictly offline. Private key contents are never displayed.",
      ),
    );
    const err = makeErrorBanner("certs");
    if (err) root.appendChild(err);

    const card = el("section", "card");
    const ta = makeTextarea(
      "cert-input",
      "Paste PEM certificate chain, CSR, or Base64 DER…",
      true,
    );
    const pw = makeInput("cert-p12-pass", "password", "PKCS#12 password (optional, zeroized in memory)");
    const actions = el("div", "row-wrap");
    actions.appendChild(
      makeBtn("Inspect Text", "btn-primary", () => {
        clearError("certs");
        postIpc({ action: "inspect_cert_text", text: ta.value });
      }),
    );
    actions.appendChild(
      makeBtn("Open File (.pem/.der/.csr/.pfx/.p12)…", "btn-secondary", () => {
        clearError("certs");
        postIpc({ action: "inspect_cert_file", password: pw.value });
        pw.value = "";
      }),
    );
    card.appendChild(makeField("Certificate / CSR Input", ta));
    card.appendChild(makeField("PKCS#12 Password", pw));
    card.appendChild(actions);
    root.appendChild(card);

    const rep = state.certReport;
    if (!rep) return;

    const sum = el("section", "card");
    sum.appendChild(el("h2", "card-title", `Report — ${rep.format} (${rep.certificates.length} cert(s), ${rep.csrs.length} CSR(s))`));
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
        chainWrap.appendChild(el("span", "pill", `${link.role.toUpperCase()}: ${link.subject}`));
      });
      sum.appendChild(chainWrap);
    }
    root.appendChild(sum);

    rep.certificates.forEach((c) => {
      const cc = el("section", "card");
      cc.setAttribute("data-filter-text", `${c.subject} ${c.issuer} ${c.sans.join(" ")} ${c.sha256_fingerprint}`);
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

      const dl = el("dl", "kv-list");
      addKv(dl, "Issuer", c.issuer);
      addKv(dl, "Serial", c.serial_hex, true);
      addKv(dl, "Validity", `${c.not_before} → ${c.not_after} (${c.days_remaining}d remaining)`);
      addKv(dl, "Signature Alg", c.signature_algorithm);
      addKv(dl, "Public Key", `${c.public_key_algorithm}${c.public_key_bits ? ` (${c.public_key_bits} bits)` : ""}`);
      addKv(dl, "SHA-256", c.sha256_fingerprint, true);
      if (c.sans.length) addKv(dl, "SANs", c.sans.join(", "), true);
      if (c.key_usage.length) addKv(dl, "Key Usage", c.key_usage.join(", "));
      if (c.extended_key_usage.length) addKv(dl, "Extended KU", c.extended_key_usage.join(", "));
      cc.appendChild(dl);

      if (c.warnings.length > 0) {
        const ul = el("ul", "warn-list");
        c.warnings.forEach((w) => {
          ul.appendChild(el("li", "", `Warning: ${w}`));
        });
        cc.appendChild(ul);
      }
      root.appendChild(cc);
    });

    rep.csrs.forEach((csr) => {
      const cc = el("section", "card");
      cc.appendChild(el("h3", "card-title", `CSR — ${csr.subject}`));
      const dl = el("dl", "kv-list");
      addKv(dl, "Public Key", `${csr.public_key_algorithm}${csr.public_key_bits ? ` (${csr.public_key_bits} bits)` : ""}`);
      addKv(dl, "Signature Alg", csr.signature_algorithm);
      addKv(dl, "Self-Signature", csr.signature_valid ? "VALID" : "INVALID");
      if (csr.sans.length) addKv(dl, "Requested SANs", csr.sans.join(", "), true);
      cc.appendChild(dl);
      if (csr.warnings.length > 0) {
        const ul = el("ul", "warn-list");
        csr.warnings.forEach((w) => {
          ul.appendChild(el("li", "", `Warning: ${w}`));
        });
        cc.appendChild(ul);
      }
      root.appendChild(cc);
    });
  }

  function renderJwtPanel(root) {
    root.appendChild(
      makeHeader(
        "JWT / JWK Offline Workbench",
        "Decode headers/claims and verify with an explicit strict algorithm allowlist. 'alg: none' and HS/RS confusion are always rejected.",
      ),
    );
    const err = makeErrorBanner("jwt");
    if (err) root.appendChild(err);

    const card = el("section", "card");
    const tokenTa = makeTextarea("jwt-token", "eyJhbGciOi...", false);
    const keyTa = makeTextarea(
      "jwt-key",
      "HMAC secret (or hex:/b64:...), PEM SPKI / X.509 cert, or JWK / JWKS JSON…",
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
      makeBtn("Decode Only", "btn-secondary", () => {
        clearError("jwt");
        postIpc({ action: "decode_jwt", token: tokenTa.value });
      }),
    );
    actions.appendChild(
      makeBtn("Verify with Allowlist", "btn-primary", () => {
        clearError("jwt");
        const allowed = algChecks.filter((c) => c.checked).map((c) => c.value);
        postIpc({ action: "verify_jwt", token: tokenTa.value, key: keyTa.value, allowed_algs: allowed });
      }),
    );
    card.appendChild(makeField("JWT Token", tokenTa));
    card.appendChild(makeField("Trusted Verification Key / Secret", keyTa));
    card.appendChild(makeField("Explicit Algorithm Allowlist (none is never permitted)", algGrid));
    card.appendChild(actions);
    root.appendChild(card);

    const r = state.jwtReport;
    if (!r) return;
    if (r.signature_checked) {
      const cls = r.signature_valid ? "status-banner ok" : "status-banner err";
      const txt = r.signature_valid
        ? `VALID signature (${r.alg}${r.key_type_detected ? ` / ${r.key_type_detected}` : ""})`
        : r.error || "Signature verification FAILED.";
      root.appendChild(el("div", cls, txt));
    }
    if (r.warnings && r.warnings.length > 0) {
      const wc = el("section", "card");
      wc.appendChild(el("h3", "card-title", "Security & Timing Warnings"));
      const ul = el("ul", "warn-list");
      r.warnings.forEach((w) => {
        ul.appendChild(el("li", "", w));
      });
      wc.appendChild(ul);
      root.appendChild(wc);
    }
    const grid = el("div", "grid-2");
    const hCard = el("section", "card");
    hCard.appendChild(el("h3", "card-title", "Header"));
    hCard.appendChild(el("pre", "code-block", r.header_json));
    const pCard = el("section", "card");
    pCard.appendChild(el("h3", "card-title", "Payload"));
    pCard.appendChild(el("pre", "code-block", r.payload_json));
    grid.appendChild(hCard);
    grid.appendChild(pCard);
    root.appendChild(grid);

    if (r.time_claims && r.time_claims.length > 0) {
      const tc = el("section", "card");
      tc.appendChild(el("h3", "card-title", "Time Claims"));
      const tbl = el("table", "data-table");
      const thead = el("thead");
      const hr = el("tr");
      ["Claim", "Timestamp (UTC)", "Epoch", "Status"].forEach((h) => {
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
        "Local Dev CA Generator",
        "Generate local Root/Leaf CAs or self-signed certificates with SANs (exportable for CaelTap). Never mutates your OS trust store automatically.",
      ),
    );
    const err = makeErrorBanner("local_ca");
    if (err) root.appendChild(err);

    const card = el("section", "card");
    const modeSel = el("select", "field-select");
    modeSel.id = "ca-mode";
    [["root_and_leaf", "Root CA + Leaf Certificate"], ["self_signed", "Self-Signed Certificate"]].forEach(([v, l]) => {
      const o = el("option", "", l);
      o.value = v;
      modeSel.appendChild(o);
    });
    const algSel = el("select", "field-select");
    algSel.id = "ca-alg";
    [["ecdsa_p256", "ECDSA P-256"], ["ed25519", "Ed25519"]].forEach(([v, l]) => {
      const o = el("option", "", l);
      o.value = v;
      algSel.appendChild(o);
    });
    const cn = makeInput("ca-cn", "text", "localhost", "localhost");
    const org = makeInput("ca-org", "text", "Local Dev", "CaelCert Local Dev");
    const sans = makeInput("ca-sans", "text", "localhost, 127.0.0.1, *.local.test", "localhost, 127.0.0.1");
    const caDays = makeInput("ca-days", "number", "365", "365");
    const leafDays = makeInput("ca-leaf-days", "number", "90", "90");

    const grid = el("div", "grid-2");
    grid.appendChild(makeField("Mode", modeSel));
    grid.appendChild(makeField("Key Algorithm", algSel));
    grid.appendChild(makeField("Common Name (CN)", cn));
    grid.appendChild(makeField("Organization", org));
    grid.appendChild(makeField("CA Validity (days)", caDays));
    grid.appendChild(makeField("Leaf Validity (days)", leafDays));
    card.appendChild(grid);
    card.appendChild(makeField("SANs (comma-separated DNS or IP)", sans));

    const actions = el("div", "row-wrap");
    actions.appendChild(
      makeBtn("Generate Bundle", "btn-primary", () => {
        clearError("local_ca");
        postIpc({
          action: "generate_local_ca",
          request: {
            mode: modeSel.value,
            common_name: cn.value,
            organization: org.value,
            sans: sans.value.split(",").map((s) => s.trim()).filter(Boolean),
            ca_days: Math.max(1, Number(caDays.value) || 365),
            leaf_days: Math.max(1, Number(leafDays.value) || 90),
            key_alg: algSel.value,
          },
        });
      }),
    );
    actions.appendChild(
      makeBtn("Export Certs & Keys to Folder…", "btn-secondary", () => {
        clearError("local_ca");
        postIpc({ action: "export_local_ca" });
      }),
    );
    card.appendChild(actions);
    root.appendChild(card);

    if (state.localCaExportedFiles) {
      root.appendChild(
        el("div", "status-banner ok", `Exported: ${state.localCaExportedFiles.join(", ")}`),
      );
    }
    const b = state.localCaBundle;
    if (!b) return;
    const out = el("section", "card");
    out.appendChild(el("h3", "card-title", `Generated ${b.common_name} (${b.key_alg}) — private keys kept in zeroized Rust memory until export`));
    out.appendChild(el("pre", "code-block", b.fullchain_pem || b.ca_cert_pem));
    out.appendChild(el("h3", "card-title", "Manual OS Trust-Store Instructions"));
    const dl = el("dl", "kv-list");
    addKv(dl, "Windows Install", b.instructions.windows_install, true);
    addKv(dl, "Windows Remove", b.instructions.windows_uninstall, true);
    addKv(dl, "Linux (Debian)", b.instructions.linux_debian_install, true);
    addKv(dl, "Linux Remove", b.instructions.linux_debian_uninstall, true);
    addKv(dl, "macOS Install", b.instructions.macos_install, true);
    addKv(dl, "macOS Remove", b.instructions.macos_uninstall, true);
    out.appendChild(dl);
    root.appendChild(out);
  }

  function renderSshPanel(root) {
    root.appendChild(
      makeHeader(
        "SSH Config & Public-Key Auditor (Read-Only)",
        "Inspect ~/.ssh/config and .pub files safely without modifying configs or reading private keys. Include loops are detected and blocked.",
      ),
    );
    const err = makeErrorBanner("ssh");
    if (err) root.appendChild(err);

    const card = el("section", "card");
    const actions = el("div", "row-wrap");
    actions.appendChild(makeBtn("Audit ~/.ssh/config", "btn-primary", () => {
      clearError("ssh");
      postIpc({ action: "audit_default_ssh" });
    }));
    actions.appendChild(makeBtn("Open Config File…", "btn-secondary", () => {
      clearError("ssh");
      postIpc({ action: "audit_ssh_file" });
    }));
    card.appendChild(actions);

    const cfgTa = makeTextarea("ssh-config-text", "Or paste SSH config snippet…", false);
    const pubTa = makeTextarea("ssh-pub-text", "Or paste OpenSSH public key line(s) (ssh-ed25519 …)", false);
    card.appendChild(makeField("SSH Config Text", cfgTa));
    card.appendChild(makeField("Public Key(s)", pubTa));
    card.appendChild(makeBtn("Audit Pasted Text", "btn-secondary", () => {
      clearError("ssh");
      postIpc({ action: "audit_ssh_text", config_text: cfgTa.value, pubkeys_text: pubTa.value });
    }));
    root.appendChild(card);

    const r = state.sshReport;
    if (!r) return;
    if (r.duplicate_hosts.length > 0 || r.warnings.length > 0) {
      const wc = el("section", "card");
      wc.appendChild(el("h3", "card-title", "Audit Warnings"));
      const ul = el("ul", "warn-list");
      if (r.duplicate_hosts.length > 0) {
        ul.appendChild(el("li", "", `Duplicate Host entries: ${r.duplicate_hosts.join(", ")}`));
      }
      r.warnings.forEach((w) => {
        ul.appendChild(el("li", "", w));
      });
      wc.appendChild(ul);
      root.appendChild(wc);
    }

    if (r.hosts.length > 0) {
      const hc = el("section", "card");
      hc.appendChild(el("h3", "card-title", `Hosts (${r.hosts.length}, ${r.included_files_count} file(s))`));
      const tbl = el("table", "data-table");
      const thead = el("thead");
      const hr = el("tr");
      ["Host", "Target", "IdentityFile(s)", "Warnings"].forEach((h) => {
        hr.appendChild(el("th", "", h));
      });
      thead.appendChild(hr);
      tbl.appendChild(thead);
      const tbody = el("tbody");
      r.hosts.forEach((h) => {
        const tr = el("tr");
        tr.setAttribute("data-filter-text", `${h.patterns.join(" ")} ${h.hostname || ""} ${h.user || ""}`);
        tr.appendChild(el("td", "mono", h.patterns.join(" ")));
        tr.appendChild(el("td", "mono", `${h.user ? `${h.user}@` : ""}${h.hostname || ""}${h.port ? `:${h.port}` : ""}`));
        tr.appendChild(el("td", "mono", h.identity_files.join(", ") || "—"));
        tr.appendChild(el("td", "", h.warnings.join(" | ") || "OK"));
        tbody.appendChild(tr);
      });
      tbl.appendChild(tbody);
      hc.appendChild(tbl);
      root.appendChild(hc);
    }

    if (r.public_keys.length > 0) {
      const kc = el("section", "card");
      kc.appendChild(el("h3", "card-title", `Public Keys (${r.public_keys.length})`));
      const tbl = el("table", "data-table");
      const thead = el("thead");
      const hr = el("tr");
      ["Source", "Algorithm", "SHA-256 Fingerprint", "Findings"].forEach((h) => {
        hr.appendChild(el("th", "", h));
      });
      thead.appendChild(hr);
      tbl.appendChild(thead);
      const tbody = el("tbody");
      r.public_keys.forEach((k) => {
        const tr = el("tr");
        tr.setAttribute("data-filter-text", `${k.source} ${k.algorithm} ${k.fingerprint_sha256} ${k.comment}`);
        tr.appendChild(el("td", "mono", k.source));
        tr.appendChild(el("td", "mono", k.algorithm));
        tr.appendChild(el("td", "mono", k.fingerprint_sha256));
        tr.appendChild(el("td", "", k.warnings.join(" | ") || "OK"));
        tbody.appendChild(tr);
      });
      tbl.appendChild(tbody);
      kc.appendChild(tbl);
      root.appendChild(kc);
    }
  }

  function renderVaultPanel(root) {
    root.appendChild(
      makeHeader(
        ".env OS-Keychain Vault",
        "Secrets live in an XChaCha20-Poly1305 AEAD-sealed file keyed by a 256-bit random master key in your OS keychain (never downgrades to plaintext).",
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
    const valInput = makeInput("vault-val", "password", "secret value");
    grid.appendChild(makeField("Profile", profInput));
    grid.appendChild(makeField("Key Name", keyInput));
    grid.appendChild(makeField("Value (masked)", valInput));
    card.appendChild(grid);

    const actions = el("div", "row-wrap");
    actions.appendChild(makeBtn("Save Entry", "btn-primary", () => {
      clearError("vault");
      const p = profInput.value.trim() || "default";
      state.vaultSelectedProfile = p;
      postIpc({ action: "vault_set_entry", profile: p, key: keyInput.value.trim(), value: valInput.value });
      valInput.value = "";
    }));
    actions.appendChild(makeBtn("Import .env File…", "btn-secondary", () => {
      clearError("vault");
      postIpc({ action: "vault_import_env_file", profile: profInput.value.trim() || "default" });
    }));
    actions.appendChild(makeBtn("Refresh Vault", "btn-secondary", () => {
      clearError("vault");
      postIpc({ action: "vault_list" });
    }));
    card.appendChild(actions);

    const exTa = makeTextarea("vault-example", "Paste .env.example to diff keys (never exposes secret values)…", false);
    card.appendChild(makeField("Diff vs .env.example", exTa));
    card.appendChild(makeBtn("Compare Keys", "btn-secondary", () => {
      clearError("vault");
      postIpc({ action: "vault_diff_example", profile: profInput.value.trim() || "default", example_text: exTa.value });
    }));
    root.appendChild(card);

    if (state.vaultDiff) {
      const d = state.vaultDiff;
      const dc = el("section", "card");
      dc.appendChild(el("h3", "card-title", `Key Diff — ${d.profile}`));
      const dl = el("dl", "kv-list");
      addKv(dl, "Missing in Vault", d.missing_in_profile.join(", ") || "None", true);
      addKv(dl, "Extra in Vault", d.extra_in_profile.join(", ") || "None", true);
      addKv(dl, "Matched", d.present_in_both.join(", ") || "None", true);
      dc.appendChild(dl);
      root.appendChild(dc);
    }

    state.vaultProfiles.forEach((p) => {
      const pc = el("section", "card");
      const hdr = el("div", "row-wrap");
      hdr.appendChild(el("h3", "card-title", `Profile: ${p.name} (${p.keys.length} key(s))`));
      hdr.appendChild(makeBtn("Delete Profile", "btn-danger btn-compact", () => {
        postIpc({ action: "vault_delete_profile", profile: p.name });
      }));
      pc.appendChild(hdr);
      const tbl = el("table", "data-table");
      const tbody = el("tbody");
      p.keys.forEach((k) => {
        const rk = `${p.name}::${k}`;
        const tr = el("tr");
        tr.setAttribute("data-filter-text", `${p.name} ${k}`);
        tr.appendChild(el("td", "mono", k));
        tr.appendChild(el("td", "mono", state.vaultRevealed[rk] !== undefined ? state.vaultRevealed[rk] : "••••••••"));
        const act = el("td", "row-wrap");
        act.appendChild(makeBtn(state.vaultRevealed[rk] !== undefined ? "Hide" : "Reveal", "btn-secondary btn-compact", () => {
          if (state.vaultRevealed[rk] !== undefined) {
            delete state.vaultRevealed[rk];
            renderPanel();
          } else {
            postIpc({ action: "vault_reveal_entry", profile: p.name, key: k });
          }
        }));
        act.appendChild(makeBtn("Copy", "btn-secondary btn-compact", () => {
          postIpc({ action: "vault_copy_entry", profile: p.name, key: k });
        }));
        act.appendChild(makeBtn("Delete", "btn-danger btn-compact", () => {
          delete state.vaultRevealed[rk];
          postIpc({ action: "vault_delete_entry", profile: p.name, key: k });
        }));
        tr.appendChild(act);
        tbody.appendChild(tr);
      });
      tbl.appendChild(tbody);
      pc.appendChild(tbl);
      root.appendChild(pc);
    });
  }

  function renderSopsPanel(root) {
    root.appendChild(
      makeHeader(
        "SOPS Encrypted File Editor (age Backend)",
        "Pure-Rust SOPS v3 editor. Decrypted values stay strictly in zeroized memory and re-encrypt atomically on save with zero plaintext temp files.",
      ),
    );
    const err = makeErrorBanner("sops");
    if (err) root.appendChild(err);

    const card = el("section", "card");
    const idInput = makeInput("sops-identity", "password", "AGE-SECRET-KEY-1... (never stored)");
    const recInput = makeInput("sops-recipient", "text", "age1... recipient (for New SOPS file)");
    const fmtSel = el("select", "field-select");
    fmtSel.id = "sops-format";
    [["yaml", "YAML"], ["json", "JSON"], ["env", "ENV"], ["ini", "INI"]].forEach(([v, l]) => {
      const o = el("option", "", l);
      o.value = v;
      fmtSel.appendChild(o);
    });
    const grid = el("div", "grid-2");
    grid.appendChild(makeField("age Identity Key (masked)", idInput));
    grid.appendChild(makeField("Format", fmtSel));
    card.appendChild(grid);
    card.appendChild(makeField("Recipient (for New File)", recInput));

    const actions = el("div", "row-wrap");
    actions.appendChild(makeBtn("Open SOPS File…", "btn-primary", () => {
      clearError("sops");
      postIpc({ action: "sops_open_file", identity: idInput.value });
      idInput.value = "";
    }));
    actions.appendChild(makeBtn("New SOPS Document", "btn-secondary", () => {
      clearError("sops");
      postIpc({
        action: "sops_create_new",
        format: fmtSel.value,
        recipients: recInput.value.split(",").map((s) => s.trim()).filter(Boolean),
        entries: [],
      });
    }));
    if (state.sops) {
      actions.appendChild(makeBtn("Render Encrypted Preview", "btn-secondary", () => {
        postIpc({ action: "sops_render_preview" });
      }));
      actions.appendChild(makeBtn("Save Re-Encrypted Atomically…", "btn-primary", () => {
        postIpc({ action: "sops_save_file" });
      }));
    }
    card.appendChild(actions);
    root.appendChild(card);

    if (!state.sops) return;
    const sc = el("section", "card");
    sc.appendChild(
      el(
        "div",
        state.sops.mac_valid ? "status-banner ok" : "status-banner err",
        `Format: ${state.sops.format.toUpperCase()} | MAC: ${state.sops.mac_valid ? "VERIFIED" : "INVALID"} | Recipients: ${state.sops.recipients.join(", ")}`,
      ),
    );
    const addGrid = el("div", "grid-2");
    const newPath = makeInput("sops-new-path", "text", "db.password");
    const newVal = makeInput("sops-new-val", "password", "secret value");
    addGrid.appendChild(makeField("Key Path", newPath));
    addGrid.appendChild(makeField("Value (masked)", newVal));
    sc.appendChild(addGrid);
    sc.appendChild(makeBtn("Add / Set Entry", "btn-secondary", () => {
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
    }));

    const tbl = el("table", "data-table");
    const tbody = el("tbody");
    state.sops.entries.forEach((entry, idx) => {
      const tr = el("tr");
      tr.setAttribute("data-filter-text", entry.path);
      tr.appendChild(el("td", "mono", entry.path));
      tr.appendChild(el("td", "", entry.encrypted ? "ENC" : "plain"));
      tr.appendChild(el("td", "mono", state.sopsRevealed[idx] !== undefined ? state.sopsRevealed[idx] : entry.preview));
      const act = el("td", "row-wrap");
      if (entry.encrypted) {
        act.appendChild(makeBtn(state.sopsRevealed[idx] !== undefined ? "Hide" : "Reveal", "btn-secondary btn-compact", () => {
          if (state.sopsRevealed[idx] !== undefined) {
            delete state.sopsRevealed[idx];
            renderPanel();
          } else {
            postIpc({ action: "sops_reveal_entry", index: idx });
          }
        }));
      }
      act.appendChild(makeBtn("Copy", "btn-secondary btn-compact", () => {
        postIpc({ action: "sops_copy_entry", index: idx });
      }));
      act.appendChild(makeBtn("Delete", "btn-danger btn-compact", () => {
        delete state.sopsRevealed[idx];
        postIpc({ action: "sops_delete_entry", index: idx });
      }));
      tr.appendChild(act);
      tbody.appendChild(tr);
    });
    tbl.appendChild(tbody);
    sc.appendChild(tbl);
    root.appendChild(sc);

    if (state.sopsPreview) {
      const pc = el("section", "card");
      pc.appendChild(el("h3", "card-title", "Encrypted Output Preview"));
      pc.appendChild(el("pre", "code-block", state.sopsPreview));
      root.appendChild(pc);
    }
  }

  function renderAgePanel(root) {
    root.appendChild(
      makeHeader(
        "Pure-Rust age (rage) Encryption Workbench",
        "Generate x25519 keys, or encrypt/decrypt text and files for age1... recipients, SSH public keys (ssh-ed25519 / ssh-rsa), or scrypt passphrases.",
      ),
    );
    const err = makeErrorBanner("age");
    if (err) root.appendChild(err);

    const kpCard = el("section", "card");
    kpCard.appendChild(makeBtn("Generate age Keypair", "btn-secondary", () => {
      clearError("age");
      postIpc({ action: "age_generate_keypair" });
    }));
    if (state.ageKeypair) {
      const dl = el("dl", "kv-list");
      addKv(dl, "Public Recipient", state.ageKeypair.public_key, true);
      addKv(dl, "Secret Identity", "•••••••••••••••• (use Copy button)", true);
      kpCard.appendChild(dl);
      kpCard.appendChild(makeBtn("Copy Secret Key (auto-clear)", "btn-secondary btn-compact", () => {
        postIpc({ action: "copy_secret", secret: state.ageKeypair.secret_key, label: "age secret key" });
      }));
    }
    root.appendChild(kpCard);

    const card = el("section", "card");
    const recTa = makeTextarea("age-recipients", "One recipient per line: age1..., ssh-ed25519 ..., or ssh-rsa …", false);
    const idInput = makeInput("age-identity", "password", "AGE-SECRET-KEY-1... (for decrypt)");
    const pwInput = makeInput("age-pass", "password", "Optional scrypt passphrase (instead of recipients)");
    const dataTa = makeTextarea("age-data", "Plaintext to encrypt OR armored age ciphertext to decrypt…", true);
    const armorCb = document.createElement("input");
    armorCb.type = "checkbox";
    armorCb.checked = true;
    const armorLbl = el("label", "alg-check");
    armorLbl.appendChild(armorCb);
    armorLbl.appendChild(el("span", "", "ASCII Armor (text output)"));

    card.appendChild(makeField("Recipients (Encrypt)", recTa));
    const grid = el("div", "grid-2");
    grid.appendChild(makeField("Identity Key (Decrypt)", idInput));
    grid.appendChild(makeField("Passphrase (Encrypt/Decrypt)", pwInput));
    card.appendChild(grid);
    card.appendChild(armorLbl);
    card.appendChild(makeField("Text Scratchpad", dataTa));

    const actions = el("div", "row-wrap");
    actions.appendChild(makeBtn("Encrypt Text", "btn-primary", () => {
      clearError("age");
      postIpc({
        action: "age_encrypt_text",
        plaintext: dataTa.value,
        recipients: recTa.value.split("\n").map((s) => s.trim()).filter(Boolean),
        passphrase: pwInput.value,
        armor: armorCb.checked,
      });
      pwInput.value = "";
    }));
    actions.appendChild(makeBtn("Decrypt Text", "btn-secondary", () => {
      clearError("age");
      postIpc({ action: "age_decrypt_text", ciphertext: dataTa.value, identity: idInput.value, passphrase: pwInput.value });
      idInput.value = "";
      pwInput.value = "";
    }));
    actions.appendChild(makeBtn("Encrypt File…", "btn-secondary", () => {
      clearError("age");
      postIpc({
        action: "age_encrypt_file",
        recipients: recTa.value.split("\n").map((s) => s.trim()).filter(Boolean),
        passphrase: pwInput.value,
        armor: armorCb.checked,
      });
      pwInput.value = "";
    }));
    actions.appendChild(makeBtn("Decrypt File…", "btn-secondary", () => {
      clearError("age");
      postIpc({ action: "age_decrypt_file", identity: idInput.value, passphrase: pwInput.value });
      idInput.value = "";
      pwInput.value = "";
    }));
    card.appendChild(actions);
    root.appendChild(card);

    if (state.ageFileDone) {
      root.appendChild(el("div", "status-banner ok", `Saved (${state.ageFileDone.mode}): ${state.ageFileDone.filename}`));
    }
    if (state.ageOutput) {
      const oc = el("section", "card");
      oc.appendChild(el("h3", "card-title", `Result (${state.ageOutput.mode})${state.ageOutput.lossy_utf8 ? " — lossy UTF-8" : ""}`));
      oc.appendChild(el("pre", "code-block", state.ageOutput.output));
      root.appendChild(oc);
    }
  }

  function renderVerifyPanel(root) {
    root.appendChild(
      makeHeader(
        "Offline Artifact Signature Verifier",
        "Verify Minisign, OpenSSH SSHSIG, and SLSA / Sigstore bundles strictly offline against local public keys and trusted_root.json.",
      ),
    );
    const err = makeErrorBanner("verify");
    if (err) root.appendChild(err);

    const card = el("section", "card");
    const schemeSel = el("select", "field-select");
    schemeSel.id = "verify-scheme";
    [["minisign", "Minisign (.minisig)"], ["sshsig", "SSH Signature (ssh-keygen -Y)"], ["sigstore", "SLSA / Sigstore Bundle (.sigstore.json)"]].forEach(([v, l]) => {
      const o = el("option", "", l);
      o.value = v;
      schemeSel.appendChild(o);
    });
    schemeSel.value = state.verifyScheme;
    schemeSel.addEventListener("change", () => {
      state.verifyScheme = schemeSel.value;
      renderPanel();
    });
    card.appendChild(makeField("Verification Scheme", schemeSel));

    const artTa = makeTextarea("verify-artifact", "Artifact text (or use 'Verify Local File…' below)…", false);
    card.appendChild(makeField("Artifact Content (Text Mode)", artTa));

    if (state.verifyScheme === "minisign") {
      const pk = makeInput("verify-ms-pk", "text", "untrusted comment: ...\nRW...");
      const sig = makeTextarea("verify-ms-sig", "Paste .minisig contents…", false);
      card.appendChild(makeField("Minisign Public Key", pk));
      card.appendChild(makeField("Minisign Signature", sig));
      const actions = el("div", "row-wrap");
      actions.appendChild(makeBtn("Verify Text", "btn-primary", () => {
        clearError("verify");
        postIpc({ action: "verify_minisign", artifact_text: artTa.value, use_file: false, pubkey: pk.value, signature: sig.value });
      }));
      actions.appendChild(makeBtn("Verify Local File…", "btn-secondary", () => {
        clearError("verify");
        postIpc({ action: "verify_minisign", use_file: true, pubkey: pk.value, signature: sig.value });
      }));
      card.appendChild(actions);
    } else if (state.verifyScheme === "sshsig") {
      const pk = makeInput("verify-ssh-pk", "text", "ssh-ed25519 AAAA...");
      const ns = makeInput("verify-ssh-ns", "text", "file", "file");
      const sig = makeTextarea("verify-ssh-sig", "-----BEGIN SSH SIGNATURE-----", false);
      card.appendChild(makeField("Allowed OpenSSH Public Key", pk));
      card.appendChild(makeField("Expected Namespace", ns));
      card.appendChild(makeField("SSH Signature PEM", sig));
      const actions = el("div", "row-wrap");
      actions.appendChild(makeBtn("Verify Text", "btn-primary", () => {
        clearError("verify");
        postIpc({ action: "verify_sshsig", artifact_text: artTa.value, use_file: false, pubkey: pk.value, namespace: ns.value, signature_pem: sig.value });
      }));
      actions.appendChild(makeBtn("Verify Local File…", "btn-secondary", () => {
        clearError("verify");
        postIpc({ action: "verify_sshsig", use_file: true, pubkey: pk.value, namespace: ns.value, signature_pem: sig.value });
      }));
      card.appendChild(actions);
    } else {
      const bundleTa = makeTextarea("verify-sg-bundle", "Paste .sigstore.json bundle…", true);
      const rootTa = makeTextarea("verify-sg-root", "Paste local trusted_root.json…", true);
      card.appendChild(makeField("Sigstore Bundle JSON", bundleTa));
      card.appendChild(makeField("Local trusted_root.json", rootTa));
      const actions = el("div", "row-wrap");
      actions.appendChild(makeBtn("Verify Text", "btn-primary", () => {
        clearError("verify");
        postIpc({ action: "verify_sigstore", artifact_text: artTa.value, use_file: false, bundle_json: bundleTa.value, trusted_root_json: rootTa.value });
      }));
      actions.appendChild(makeBtn("Verify Local File…", "btn-secondary", () => {
        clearError("verify");
        postIpc({ action: "verify_sigstore", use_file: true, bundle_json: bundleTa.value, trusted_root_json: rootTa.value });
      }));
      card.appendChild(actions);
    }
    root.appendChild(card);

    const rep = state.verifyReport;
    if (!rep) return;
    root.appendChild(
      el(
        "div",
        rep.valid ? "status-banner ok" : "status-banner err",
        `${rep.scheme}: ${rep.valid ? "VERIFIED" : rep.error || "FAILED"}${rep.signer ? ` — ${rep.signer}` : ""}`,
      ),
    );
    if (rep.trusted_comment) {
      root.appendChild(el("div", "status-banner", `Trusted comment: ${rep.trusted_comment}`));
    }
    const tbl = el("table", "data-table");
    const tbody = el("tbody");
    rep.checks.forEach((c) => {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", c.name));
      tr.appendChild(el("td", "", c.passed ? "PASS" : "FAIL"));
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
        "Offline Codec & Hash Scratchpad",
        "Encode/decode Base64, Base64URL, hex, URL-encoding, and compute SHA-256, SHA-512, and BLAKE3 digests strictly offline.",
      ),
    );
    const err = makeErrorBanner("codecs");
    if (err) root.appendChild(err);

    const card = el("section", "card");
    const opSel = el("select", "field-select");
    opSel.id = "codec-op";
    [
      ["hash", "Hash Only (SHA-256 / SHA-512 / BLAKE3)"],
      ["b64_encode", "Base64 Encode"],
      ["b64_decode", "Base64 Decode"],
      ["b64url_encode", "Base64URL Encode"],
      ["b64url_decode", "Base64URL Decode"],
      ["hex_encode", "Hex Encode"],
      ["hex_decode", "Hex Decode"],
      ["url_encode", "URL Encode"],
      ["url_decode", "URL Decode"],
    ].forEach(([v, l]) => {
      const o = el("option", "", l);
      o.value = v;
      opSel.appendChild(o);
    });
    const inputTa = makeTextarea("codec-input", "Enter text or encoded payload…", true);
    card.appendChild(makeField("Operation", opSel));
    card.appendChild(makeField("Input", inputTa));
    card.appendChild(makeBtn("Run", "btn-primary", () => {
      clearError("codecs");
      postIpc({ action: "run_codec", operation: opSel.value, input: inputTa.value });
    }));
    root.appendChild(card);

    const res = state.codecResult;
    if (!res) return;
    const oc = el("section", "card");
    oc.appendChild(el("h3", "card-title", `Output (${res.output_bytes} byte(s))${res.lossy_utf8 ? " — binary/lossy UTF-8" : ""}`));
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
      metricsText: metricsText || "",
      defaultReady: true,
    });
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
            el("h3", "prefs-section-title", tStr("caelcert.prefs.theme_contrast", "Theme & Contrast")),
          );
          const modeRow = el("div", "prefs-row");
          modeRow.appendChild(el("div", "prefs-row-label", tStr("caelcert.prefs.theme_mode", "Theme Mode")));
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
          const themeLabel = el("label", "prefs-row-label", tStr("common.prefs.theme.color_label", "Color Theme"));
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
            onChange: (mode, value) => setPref(mode === "dark" ? "accent_dark" : "accent_light", value),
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
          panel.appendChild(makeCheck("pref-boost-contrast", "boost_contrast", tStr("caelcert.prefs.boost_contrast", "Boost UI Contrast"), tStr("caelcert.prefs.boost_contrast_desc", "Stronger borders and WCAG 2.1 AA accent highlights.")));
          panel.appendChild(makeCheck("pref-backdrop-blur", "backdrop_blur", tStr("caelcert.prefs.backdrop_blur", "Modal Backdrop Blur"), tStr("caelcert.prefs.backdrop_blur_desc", "Blur background behind dialogs (uses extra GPU/CPU).")));
          if (boot.is_windows) {
            panel.appendChild(makeCheck("pref-match-titlebar", "match_titlebar_color", tStr("caelcert.prefs.match_titlebar", "Match Titlebar Color"), tStr("caelcert.prefs.match_titlebar_desc", "Tint the Windows caption bar to match the active theme.")));
            panel.appendChild(makeCheck("pref-mica", "mica_backdrop", tStr("caelcert.prefs.mica_backdrop", "Mica Window Backdrop"), tStr("caelcert.prefs.mica_backdrop_desc", "Enable Windows 11 translucent Mica backdrop.")));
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
        id: "security",
        label: "Security",
        render: (panel) => {
          panel.textContent = "";
          panel.appendChild(el("h3", "prefs-section-title", "Clipboard Hygiene"));
          const row = el("div", "prefs-row");
          const lbl = el("label", "prefs-row-label", "Auto-Clear Secret Clipboard (seconds)");
          lbl.htmlFor = "pref-clip-secs";
          const inp = makeInput("pref-clip-secs", "number", "30", state.config.clipboard_clear_secs || 30);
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
      version: boot.version || "0.1.0",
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
          badge: "Tool",
          title: t.label,
          run: () => selectTab(t.id),
        })),
        {
          mode: "commands",
          badge: "Cmd",
          title: tStr("common.prefs.title", "Preferences"),
          run: () => openPrefs("appearance"),
        },
        {
          mode: "commands",
          badge: "Cmd",
          title: tStr("common.toolbar.theme_cycle_title", "Cycle Theme"),
          run: () => postIpc({ action: "cycle_theme_mode" }),
        },
        {
          mode: "commands",
          badge: "Cmd",
          title: "Clear Secret Clipboard",
          run: () => postIpc({ action: "clear_clipboard_now" }),
        },
        {
          mode: "commands",
          badge: "Cmd",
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
          applyZoom();
          applySidebar();
          applyFonts();
          renderToolbar();
          renderStatusBar();
        }
        break;
      case "theme_applied": {
        state.effectiveTheme = msg.effective_theme || state.effectiveTheme;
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
        break;
      }
      case "themes_reloaded": {
        state.themes = Array.isArray(msg.themes) ? msg.themes : state.themes;
        state.themeWarnings = Array.isArray(msg.theme_warnings) ? msg.theme_warnings : [];
        const styleEl = document.getElementById("cael-theme-css");
        if (styleEl && typeof msg.css === "string") styleEl.textContent = msg.css;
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
        state.activeFontPrefsApi?.updateLists?.({ systemFonts: state.systemFonts, loadingSystemFonts: false });
        break;
      case "i18n_updated":
        if (I18n && msg.i18n) {
          I18n.init(msg.i18n);
          state.i18nPayload = msg.i18n;
          document.documentElement.lang = I18n.getLocale();
          document.documentElement.dir = I18n.getDir();
          I18n.applyDom(document);
          renderToolbar();
          renderStatusBar();
          const prefsModal = document.getElementById("prefs-modal");
          if (prefsModal && !prefsModal.classList.contains("hidden")) {
            const activeTabBtn = prefsModal.querySelector(".prefs-nav-btn[aria-current='page'], .prefs-nav-btn.active");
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
        UI?.showToast?.(`Imported ${msg.report.entries.length} key(s) into '${msg.profile}'.`);
        break;
      case "vault_diff":
        clearError("vault");
        state.vaultDiff = msg.report;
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

  applyZoom();
  applySidebar();
  applyFonts();
  renderNav();
  renderToolbar();
  renderStatusBar();
  renderPanel();
  postIpc({ action: "ready" });
})();
