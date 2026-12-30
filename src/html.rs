use crate::config::AppConfig;
use crate::{APP_VERSION, META};
use cael_core::fonts::UserFontsPayload;
use cael_core::i18n::{strip_unsafe_bidi_controls, I18nBootPayload, Localizer};
use cael_core::themes::{load_themes, render_theme_style_payload, ThemeInfo, ThemeWarning};
use cael_core::util::{escape_html_text, strip_bidi_controls};
use cael_shell::appearance::{effective_theme_str, ThemeMode};
use cael_shell::csp::{build_csp, generate_nonce, safe_json_for_script_tag, CspOptions};
use cael_shell::webview::custom_protocol_origin;
use cael_ui::{
    render_html_root_attrs_with_locale, render_shared_overlays_html_i18n, render_skip_link_html,
    render_sr_announcer_html,
};
use serde::Serialize;

#[derive(Serialize)]
struct BootPayload<'a> {
    app_name: &'static str,
    version: &'static str,
    description: &'a str,
    repo_url: String,
    license_url: String,
    is_windows: bool,
    config: &'a AppConfig,
    effective_theme: &'static str,
    themes: Vec<ThemeInfo>,
    theme_warnings: Vec<ThemeWarning>,
    config_path_display: String,
    themes_dir_display: String,
    custom_css_display: String,
    i18n: I18nBootPayload,
    user_fonts: &'a UserFontsPayload,
}

pub fn build_index_html(
    cfg: &AppConfig,
    system_dark: bool,
    localizer: &Localizer,
    i18n_payload: I18nBootPayload,
    user_fonts: &UserFontsPayload,
) -> String {
    let nonce = generate_nonce();
    let app_origin = custom_protocol_origin(META.slug);
    let csp = build_csp(&CspOptions {
        nonce: &nonce,
        app_origin: &app_origin,
        extra_img_origins: &[],
        allow_remote_https_images: false,
        allow_data_images: true,
        allow_unsafe_inline_styles: true,
    });

    let effective_theme = effective_theme_str(cfg.theme_mode, system_dark);
    let mode_str = match cfg.theme_mode {
        ThemeMode::System => "system",
        ThemeMode::Light => "light",
        ThemeMode::Dark => "dark",
    };
    let root_attrs = render_html_root_attrs_with_locale(
        localizer.active_locale(),
        localizer.dir().as_str(),
        effective_theme,
        mode_str,
        cfg.boost_contrast,
        cfg.backdrop_blur,
    );
    let style_css =
        render_theme_style_payload(&META, &cfg.color_theme, &cfg.accent_light, &cfg.accent_dark);
    let t = |key: &str| escape_html_text(&strip_unsafe_bidi_controls(localizer.t(key)));

    let skip_link = render_skip_link_html(
        "#main-pane",
        &strip_unsafe_bidi_controls(localizer.t("caelcert.a11y.skip_to_main")),
    );
    let sr_announcer = render_sr_announcer_html();
    let overlays = render_shared_overlays_html_i18n(
        &strip_unsafe_bidi_controls(localizer.t("common.a11y.context_menu")),
        &strip_unsafe_bidi_controls(localizer.t("common.a11y.command_palette")),
    );

    let theme_catalog = load_themes(&META);
    let boot = BootPayload {
        app_name: META.display_name,
        version: APP_VERSION,
        description: localizer.t("caelcert.app.description"),
        repo_url: META.repo_url(),
        license_url: "https://opensource.org/license/mit".to_string(),
        is_windows: cfg!(target_os = "windows"),
        config: cfg,
        effective_theme,
        themes: theme_catalog.themes,
        theme_warnings: theme_catalog.warnings,
        config_path_display: strip_bidi_controls(&META.config_toml_path().to_string_lossy()),
        themes_dir_display: strip_bidi_controls(&META.themes_dir().to_string_lossy()),
        custom_css_display: strip_bidi_controls(&META.custom_css_path().to_string_lossy()),
        i18n: i18n_payload,
        user_fonts,
    };

    let boot_json = safe_json_for_script_tag(&boot);
    let title = escape_html_text(META.display_name);
    let toolbar_aria = t("caelcert.a11y.toolbar");
    let find_placeholder = t("caelcert.find.placeholder");
    let find_aria = t("caelcert.a11y.find_bar");
    let close_label = t("common.dialog.close");
    let sidebar_title = t("caelcert.sidebar.title");
    let nav_aria = t("caelcert.sidebar.nav_aria");
    let clear_clip = t("caelcert.sidebar.clear_clipboard");

    format!(
        r#"<!doctype html>
<html {root_attrs} style="--zoom-scale:{zoom_scale}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<title>{title}</title>
<link rel="stylesheet" href="/cael/base-tokens.css">
<link rel="stylesheet" href="/cael/chrome.css">
<style id="cael-theme-css">{style_css}</style>
<link rel="stylesheet" href="/app.css">
<script nonce="{nonce}">window.__CAEL_BOOT__ = {boot_json};</script>
</head>
<body>
{skip_link}
{sr_announcer}
<div id="app-root">
  <header id="toolbar" role="toolbar" aria-label="{toolbar_aria}" data-i18n-aria-label="caelcert.a11y.toolbar"></header>

  <div id="find-bar" class="find-bar hidden" role="search" aria-label="{find_aria}">
    <input id="find-input" type="search" placeholder="{find_placeholder}" data-i18n-placeholder="caelcert.find.placeholder" autocomplete="off" spellcheck="false">
    <button id="btn-find-close" class="tb-btn" type="button" aria-label="{close_label}">×</button>
  </div>

  <div id="workspace" class="workspace">
    <aside id="sidebar" class="sidebar" aria-label="{sidebar_title}">
      <nav id="tool-nav" class="tool-nav" role="tablist" aria-orientation="vertical" aria-label="{nav_aria}" data-i18n-aria-label="caelcert.sidebar.nav_aria"></nav>
      <div class="sidebar-footer">
        <button id="btn-clear-clip" class="btn-secondary btn-compact" type="button" data-i18n="caelcert.sidebar.clear_clipboard">{clear_clip}</button>
      </div>
    </aside>

    <main id="main-pane" class="main-pane" tabindex="-1">
      <div id="panel-root" class="panel-root" role="tabpanel"></div>
    </main>
  </div>

  <footer id="status-bar" role="contentinfo"></footer>

  {overlays}
</div>
<script nonce="{nonce}" src="/cael/i18n.js"></script>
<script nonce="{nonce}" src="/cael/chrome.js"></script>
<script nonce="{nonce}" src="/app.js"></script>
</body>
</html>"#,
        zoom_scale = (cfg.zoom_percent as f64) / 100.0,
    )
}
