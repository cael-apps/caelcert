#!/usr/bin/env python3
"""Capture PII-free Light & Dark README screenshots for CaelCert."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "ci"))

import cael_ui_conformance as conf  # noqa: E402


def emit_shell(out_dir: Path) -> None:
    env = dict(os.environ)
    empty_cfg = out_dir.parent / f"{out_dir.name}-cfg"
    empty_cfg.mkdir(parents=True, exist_ok=True)
    env["APPDATA"] = str(empty_cfg)
    env["XDG_CONFIG_HOME"] = str(empty_cfg)
    subprocess.run(
        ["cargo", "run", "--quiet", "--example", "emit_ui_shell", "--", str(out_dir)],
        cwd=str(ROOT),
        env=env,
        check=True,
    )


def main() -> int:
    out_dir = ROOT / "docs" / "screenshots"
    out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="caelcert-shot-") as td:
        shell_dir = Path(td)
        emit_shell(shell_dir)

        all_locales = json.loads((shell_dir / "all_locales.json").read_text(encoding="utf-8"))
        themes = json.loads((shell_dir / "themes.json").read_text(encoding="utf-8"))
        mock_js = (ROOT / "ui-test" / "mock.js").read_text(encoding="utf-8")

        init_data = (
            "window.__MOCK_LOCALES = "
            + json.dumps(all_locales, ensure_ascii=False)
            + ";\n"
            + "window.__MOCK_THEMES = "
            + json.dumps(themes, ensure_ascii=False)
            + ";\n"
        )

        with conf.LocalAssetServer(shell_dir) as srv:
            with conf.UiConformanceSession(
                "caelcert-screenshots",
                srv.base_url,
                viewport=(1280, 800),
                init_scripts=[init_data, mock_js],
            ) as sess:
                page = sess.page
                page.goto(f"{srv.base_url}/")
                sess.wait_js(
                    page,
                    "() => Boolean(window.CaelUI && window.CaelI18n && window.__MOCK)",
                )
                conf.assert_atkinson_fonts_loaded(page, ui_selector="#toolbar", expect_mono=False)

                page.click("#tab-certs")
                page.fill(
                    "#cert-input",
                    "-----BEGIN CERTIFICATE-----\nMII... (synthetic PQC + CRL + OCSP sample)\n-----END CERTIFICATE-----",
                )
                page.evaluate(
                    """() => window.__CAEL_HANDLE_MESSAGE__({
                        type: "cert_report",
                        report: {
                            format: "PEM",
                            certificates: [
                                {
                                    index: 0,
                                    label: "CERTIFICATE",
                                    subject: "CN=pqc.example.test",
                                    issuer: "CN=Example Root CA",
                                    serial_hex: "0a:0b:0c:0d",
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
                                    sha256_fingerprint: "9F:86:D0:81:88:4C:7D:65:9A:2F:EA:A0:C5:5A:D0:15",
                                    subject_key_id: null,
                                    authority_key_id: null,
                                    sans: ["DNS:pqc.example.test", "DNS:api.example.test"],
                                    key_usage: ["Digital Signature"],
                                    extended_key_usage: ["Server Auth"],
                                    warnings: [],
                                },
                            ],
                            csrs: [],
                            crls: [
                                {
                                    index: 0,
                                    label: "X509 CRL",
                                    version: 2,
                                    issuer: "CN=Example Root CA",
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
                                    responder_id: "CN=Example OCSP Responder",
                                    produced_at: "2026-12-29T12:00:00Z",
                                    signature_algorithm: "ecdsa-with-SHA256",
                                    quantum_status: "classical",
                                    signature_verified: true,
                                    single_responses: [],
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
                                {
                                    cert_index: 1,
                                    role: "root",
                                    subject: "CN=Example Root CA",
                                    issued_by_index: null,
                                    signature_verified: true,
                                },
                            ],
                            has_private_key: false,
                            private_key_labels: [],
                            warnings: [],
                        },
                    })"""
                )
                sess.wait_js(
                    page,
                    "() => document.getElementById('panel-root').innerText.includes('Example Root CA')",
                )

                # Light mode screenshot
                page.evaluate("() => window.__MOCK && window.ipc.postMessage(JSON.stringify({action:'set_pref',key:'theme_mode',value:'light'}))")
                sess.wait_js(page, "() => document.documentElement.getAttribute('data-theme') === 'light'")
                page.wait_for_timeout(150)
                page.screenshot(path=str(out_dir / "light.png"), full_page=False)

                # Dark mode screenshot
                page.evaluate("() => window.__MOCK && window.ipc.postMessage(JSON.stringify({action:'set_pref',key:'theme_mode',value:'dark'}))")
                sess.wait_js(page, "() => document.documentElement.getAttribute('data-theme') === 'dark'")
                page.wait_for_timeout(150)
                page.screenshot(path=str(out_dir / "dark.png"), full_page=False)

    print(f"Saved screenshots to {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
