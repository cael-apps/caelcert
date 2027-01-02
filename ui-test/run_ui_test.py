#!/usr/bin/env python3
"""Tier 2 Playwright UI conformance harness for CaelCert."""

from __future__ import annotations

import argparse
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


def run_suite(shell_dir: Path) -> int:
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
            "caelcert",
            srv.base_url,
            viewport=(1280, 800),
            init_scripts=[init_data, mock_js],
        ) as sess:
            page = sess.page
            page.goto(f"{srv.base_url}/")
            sess.wait_js(page, "() => Boolean(window.CaelUI && window.CaelI18n && window.__MOCK)")

            sess.step("boot shell, ready handshake, strict CSP, Atkinson fonts, no offline badge")
            sess.wait_js(page, "() => window.__MOCK.calls.some(c => c.action === 'ready')")
            assert page.locator("#toolbar").is_visible()
            assert page.locator("#main-pane").is_visible()
            assert page.locator(".offline-badge").count() == 0, "Strictly Offline badge should be removed"
            conf.assert_atkinson_fonts_loaded(page, ui_selector="#toolbar", expect_mono=False)
            conf.assert_no_raw_i18n_leaks(page, extra_prefixes=("caelcert",))
            conf.assert_standard_toolbar(
                page,
                expect_standard_actions=True,
                expect_zoom=True,
                expect_save_absent=True,
            )

            sess.step("standard toolbar actions: reload, sidebar, find, zoom, pin")
            page.click("#btn-reload")
            sess.wait_js(page, "() => window.__MOCK.calls.some(c => c.action === 'reload')")

            sess.step("all 9 workbench tabs switch and render domain IPC results cleanly")
            for tab_id in ("certs", "jwt", "local_ca", "ssh", "vault", "sops", "age", "verify", "codecs"):
                page.click(f"#tab-{tab_id}")
                sess.wait_js(
                    page,
                    "(id) => document.getElementById(`tab-${id}`).getAttribute('aria-selected') === 'true' && document.getElementById('panel-root').getAttribute('aria-labelledby') === `tab-${id}`",
                    arg=tab_id,
                )

            # Certs PQC, chain signature verified, CRL & OCSP rendering
            page.click("#tab-certs")
            page.fill("#cert-input", "mock-pem")
            page.locator("#panel-root button", has_text="Inspect Text").click()
            sess.wait_js(page, "() => document.getElementById('panel-root').innerText.includes('Post-Quantum (NIST PQC)') && document.getElementById('panel-root').innerText.includes('sig verified') && document.getElementById('panel-root').innerText.includes('keyCompromise') && document.getElementById('panel-root').innerText.includes('OCSP')")

            # JWT decode rendering
            page.click("#tab-jwt")
            page.locator("#panel-root button", has_text="Decode Only").click()
            sess.wait_js(page, "() => document.getElementById('panel-root').innerText.includes('ES256')")

            # Local CA generation rendering
            page.click("#tab-local_ca")
            page.locator("#panel-root button", has_text="Generate Bundle").click()
            sess.wait_js(page, "() => document.getElementById('panel-root').innerText.includes('ecdsa_p256')")

            # SSH PQ KEX, key age, and known_hosts hygiene rendering
            page.click("#tab-ssh")
            page.locator("#panel-root button", has_text="Audit Pasted Text").click()
            sess.wait_js(page, "() => document.getElementById('panel-root').innerText.includes('mlkem768x25519-sha256') && document.getElementById('panel-root').innerText.includes('410d') && document.getElementById('panel-root').innerText.includes('known_hosts Hygiene')")

            # Vault Reveal / Hide / tab-switch clears revealed secret + Backup UI
            page.click("#tab-vault")
            sess.wait_js(page, "() => document.getElementById('panel-root').innerText.includes('API_KEY') && document.getElementById('vault-backup-pass') !== null")
            assert "MOCK_REVEALED_SECRET_42" not in page.locator("#panel-root").inner_text()
            page.locator("#panel-root button", has_text="Reveal").click()
            sess.wait_js(page, "() => document.getElementById('panel-root').innerText.includes('MOCK_REVEALED_SECRET_42')")
            page.locator("#panel-root button", has_text="Hide").click()
            sess.wait_js(page, "() => !document.getElementById('panel-root').innerText.includes('MOCK_REVEALED_SECRET_42')")
            page.locator("#panel-root button", has_text="Reveal").click()
            sess.wait_js(page, "() => document.getElementById('panel-root').innerText.includes('MOCK_REVEALED_SECRET_42')")
            page.click("#tab-codecs")
            page.click("#tab-vault")
            sess.wait_js(page, "() => document.getElementById('panel-root').innerText.includes('API_KEY') && !document.getElementById('panel-root').innerText.includes('MOCK_REVEALED_SECRET_42')")
            page.fill("#vault-backup-pass", "correct horse battery staple")
            page.locator("#panel-root button", has_text="Export All Profiles").click()
            sess.wait_js(page, "() => document.getElementById('panel-root').innerText.includes('mock-vault.caelvault')")
            assert page.input_value("#vault-backup-pass") == ""

            # SOPS session rendering
            page.click("#tab-sops")
            page.fill("#sops-recipient", "age1pq1mock")
            page.locator("#panel-root button", has_text="New SOPS Document").click()
            sess.wait_js(page, "() => document.getElementById('panel-root').innerText.includes('db.password')")

            # age PQ keygen rendering
            page.click("#tab-age")
            page.locator("#panel-root button", has_text="Generate PQ Keypair").click()
            sess.wait_js(page, "() => document.getElementById('panel-root').innerText.includes('age1pq1mockpublicrecipient') && document.getElementById('panel-root').innerText.includes('ML-KEM-768 + X25519')")

            # Verify SLH-DSA rendering
            page.click("#tab-verify")
            page.locator("#panel-root button", has_text="Verify Text").click()
            sess.wait_js(page, "() => document.getElementById('panel-root').innerText.includes('SLH-DSA-SHA2-128s')")

            # Codecs rendering
            page.click("#tab-codecs")
            page.locator("#panel-root button", has_text="Run").click()
            sess.wait_js(page, "() => document.getElementById('panel-root').innerText.includes('aGVsbG8=')")

            page.click("#tab-certs")

            sess.step("sidebar tablist Home/End and F6/Shift+F6 landmark cycling")
            page.locator("#tab-certs").focus()
            page.keyboard.press("End")
            sess.wait_js(
                page,
                "() => document.getElementById('tab-codecs')?.getAttribute('aria-selected') === 'true' && document.activeElement?.id === 'tab-codecs'",
            )
            page.keyboard.press("Home")
            sess.wait_js(
                page,
                "() => document.getElementById('tab-certs')?.getAttribute('aria-selected') === 'true' && document.activeElement?.id === 'tab-certs'",
            )
            page.keyboard.press("F6")
            sess.wait_js(page, "() => document.activeElement?.id === 'main-pane'")
            page.keyboard.press("F6")
            sess.wait_js(page, "() => Boolean(document.getElementById('toolbar')?.contains(document.activeElement))")
            page.keyboard.press("Shift+F6")
            sess.wait_js(page, "() => document.activeElement?.id === 'main-pane'")
            page.keyboard.press("Shift+F6")
            sess.wait_js(page, "() => Boolean(document.getElementById('sidebar')?.contains(document.activeElement))")

            page.click("#btn-sidebar")
            sess.wait_js(page, "() => document.getElementById('sidebar').classList.contains('hidden')")
            page.click("#btn-sidebar")
            sess.wait_js(page, "() => !document.getElementById('sidebar').classList.contains('hidden')")

            page.click("#btn-find")
            sess.wait_js(page, "() => !document.getElementById('find-bar').classList.contains('hidden')")
            page.keyboard.press("Escape")
            sess.wait_js(page, "() => document.getElementById('find-bar').classList.contains('hidden')")

            page.click("#btn-zoom-in")
            sess.wait_js(page, "() => window.__MOCK.config.zoom_percent === 110")
            page.click("#btn-zoom-reset")
            sess.wait_js(page, "() => window.__MOCK.config.zoom_percent === 100")

            assert "System" in page.locator("#btn-theme").inner_text()
            page.click("#btn-theme")
            sess.wait_js(
                page,
                "() => (document.getElementById('btn-theme')?.innerText || '').includes('Light')",
            )
            page.click("#btn-theme")
            sess.wait_js(
                page,
                "() => (document.getElementById('btn-theme')?.innerText || '').includes('Dark')",
            )
            page.click("#btn-theme")
            sess.wait_js(
                page,
                "() => (document.getElementById('btn-theme')?.innerText || '').includes('System')",
            )

            page.click("#btn-pin")
            sess.wait_js(
                page,
                "() => window.__MOCK.calls.some(c => c.action === 'toggle_always_on_top')",
            )

            sess.step("File, Edit, and View menu popovers open and run actions")
            page.click("#btn-menu-edit")
            sess.wait_js(page, "() => Boolean(document.querySelector('#popover-root .cael-menu-popover'))")
            page.locator('#popover-root button[role="menuitem"]', has_text="Find").click()
            sess.wait_js(page, "() => !document.getElementById('find-bar').classList.contains('hidden')")
            page.keyboard.press("Escape")
            sess.wait_js(page, "() => document.getElementById('find-bar').classList.contains('hidden')")

            page.click("#btn-menu-view")
            sess.wait_js(page, "() => Boolean(document.querySelector('#popover-root .cael-menu-popover'))")
            page.locator('#popover-root button[role="menuitemcheckbox"]', has_text="Sidebar").click()
            sess.wait_js(page, "() => document.getElementById('sidebar').classList.contains('hidden')")
            page.click("#btn-sidebar")
            sess.wait_js(page, "() => !document.getElementById('sidebar').classList.contains('hidden')")

            sess.step("Command Palette filters @nord and switches color theme")
            page.click("#btn-menu-commands")
            sess.wait_js(page, "() => !document.getElementById('palette-modal').classList.contains('hidden')")
            page.fill("#palette-input", "@nord")
            page.locator(".palette-item").first.click()
            sess.wait_js(
                page,
                "() => window.__MOCK.calls.some(c => c.action === 'set_pref' && c.key === 'color_theme' && c.value === 'nord')",
            )

            sess.step("About modal displays app identity, updater, and traps focus")
            page.click("#btn-menu-about")
            sess.wait_js(page, "() => !document.getElementById('about-modal').classList.contains('hidden')")
            assert "CaelCert" in page.locator("#about-modal").inner_text()
            assert page.locator("#btn-check-updates").count() == 1
            conf.assert_modal_a11y_and_focus_trap(
                page,
                "#about-modal",
                "#workspace",
                trigger_selector="#btn-menu-about",
            )

            sess.step("Preferences modal: sorted categories, 12 themes, accents, fonts, locales")
            page.click("#btn-menu-file")
            sess.wait_js(page, "() => Boolean(document.querySelector('#popover-root .cael-menu-popover'))")
            page.locator('#popover-root button[role="menuitem"]', has_text="Preferences").click()
            sess.wait_js(page, "() => !document.getElementById('prefs-modal').classList.contains('hidden')")
            conf.assert_prefs_categories_sorted(page)

            sess.wait_js(
                page,
                "() => Boolean(document.getElementById('pref-color-theme') && document.getElementById('pref-ui-font') && document.getElementById('pref-accent-light-hex') && document.getElementById('pref-accent-dark-hex'))",
            )
            conf.assert_12_themes_and_localized_names(page, "#pref-color-theme")
            page.locator('.accent-swatch[data-accent-preset="emerald"]').first.click()
            sess.wait_js(
                page,
                "() => window.__MOCK.calls.some(c => c.action === 'set_pref' && c.key === 'accent_light' && c.value === 'emerald')",
            )
            page.click("#btn-themes-reload")
            sess.wait_js(page, "() => window.__MOCK.calls.some(c => c.action === 'reload_themes')")

            page.click('[data-prefs-tab="performance"]')
            sess.wait_js(
                page,
                "() => Boolean(document.getElementById('pref-show-ram') && document.getElementById('pref-gpu'))",
            )
            page.check("#pref-show-ram")
            sess.wait_js(
                page,
                "() => window.__MOCK.calls.some(c => c.action === 'request_ram_metrics') && (document.getElementById('status-bar')?.innerText || '').includes('RAM')",
            )
            page.uncheck("#pref-show-ram")
            sess.wait_js(
                page,
                "() => !window.__MOCK.config.show_ram_metrics && !(document.getElementById('status-bar')?.innerText || '').includes('RAM')",
            )
            page.check("#pref-gpu")
            sess.wait_js(
                page,
                "() => window.__MOCK.calls.some(c => c.action === 'set_pref' && c.key === 'gpu_acceleration' && c.value === true)",
            )
            page.uncheck("#pref-gpu")
            sess.wait_js(page, "() => !window.__MOCK.config.gpu_acceleration")

            page.click('[data-prefs-tab="language"]')
            sess.wait_js(page, "() => Boolean(document.getElementById('pref-language-select'))")
            assert page.locator('[data-prefs-tab="language"] svg').count() == 1
            first_opt = page.evaluate(
                "() => { const s = document.getElementById('pref-language-select'); return s && s.options[0] ? s.options[0].value : ''; }"
            )
            assert first_opt == "system", f"expected first language option 'system', got {first_opt!r}"

            if len(all_locales) >= 66:
                conf.assert_66_locale_selector(page)

                def switch_locale(code: str) -> None:
                    page.select_option("#pref-language-select", code)
                    sess.wait_js(page, "(c) => document.documentElement.lang === c", arg=code)

                for rtl_code in ("ar", "fa", "ur"):
                    switch_locale(rtl_code)
                    conf.assert_rtl_chrome_and_ltr_isolates(page, expected_lang=rtl_code)
                switch_locale("ar")
                ta_dir = page.evaluate(
                    "() => { const el = document.querySelector('.field-textarea'); return el ? getComputedStyle(el).direction : null; }"
                )
                assert ta_dir == "ltr", f"expected .field-textarea computed direction 'ltr' under ar, got {ta_dir!r}"
                conf.assert_cldr_plurals(page, "caelcert.count.entries", switch_locale)
                if "de-CH" in all_locales:
                    switch_locale("de-CH")
                    conf.assert_de_ch_zero_eszett(page, all_locales["de-CH"]["strings"])
                page.select_option("#pref-language-select", "system")
                sess.wait_js(
                    page,
                    "() => document.documentElement.lang === 'en-US' && document.documentElement.dir === 'ltr'",
                )

            conf.assert_forced_colors_and_reduced_motion(page)
            conf.assert_modal_a11y_and_focus_trap(page, "#prefs-modal", "#workspace")

            conf.assert_no_raw_i18n_leaks(page, extra_prefixes=("caelcert",))
            conf.assert_no_bidi_override_leaks(page)
            conf.assert_zero_errors(sess, page)

    print("CAELCERT TIER 2 UI CHECKS PASSED", flush=True)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--shell-dir", type=Path, default=None)
    args = ap.parse_args()
    if args.shell_dir is not None:
        return run_suite(args.shell_dir)
    with tempfile.TemporaryDirectory(prefix="caelcert-ui-shell-") as td:
        out = Path(td)
        emit_shell(out)
        return run_suite(out)


if __name__ == "__main__":
    sys.exit(main())
