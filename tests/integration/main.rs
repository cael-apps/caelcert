mod hostile_input_tests;
mod zero_network_test;

use cael_core::themes::render_theme_style_payload;
use cael_shell::csp::{build_csp, generate_nonce, CspOptions};
use caelcert::config::AppConfig;
use caelcert::html::build_index_html;
use caelcert::i18n::load_runtime_i18n;
use caelcert::META;

#[test]
fn test_app_css_zero_hardcoded_hex_colors() {
    let css = include_str!("../../assets/app.css");
    let mut no_comments = String::with_capacity(css.len());
    let mut rest = css;
    while let Some(start) = rest.find("/*") {
        no_comments.push_str(&rest[..start]);
        if let Some(end) = rest[start + 2..].find("*/") {
            rest = &rest[start + 2 + end + 2..];
        } else {
            rest = "";
            break;
        }
    }
    no_comments.push_str(rest);

    let bytes = no_comments.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'#' if depth > 0 => {
                let mut len = 0usize;
                while i + 1 + len < bytes.len() && bytes[i + 1 + len].is_ascii_hexdigit() {
                    len += 1;
                }
                let next_ident = i + 1 + len < bytes.len()
                    && (bytes[i + 1 + len].is_ascii_alphanumeric()
                        || bytes[i + 1 + len] == b'-'
                        || bytes[i + 1 + len] == b'_');
                if (3..=8).contains(&len) && !next_ident {
                    let before = &no_comments[..i];
                    let delim = before.rfind(['{', ';', '}']).unwrap_or(0);
                    assert!(
                        !before[delim..].contains(':'),
                        "Hardcoded hex color found in assets/app.css: {}",
                        &no_comments[i..i + 1 + len]
                    );
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
}

#[test]
fn test_html_shell_csp_nonce_and_accent_override() {
    let cfg = AppConfig {
        accent_light: "emerald".to_string(),
        accent_dark: "violet".to_string(),
        ..AppConfig::default()
    };
    let (loc, payload) = load_runtime_i18n("en-US");
    let fonts = cael_core::fonts::UserFontsPayload::default();
    let html = build_index_html(&cfg, true, &loc, payload, &fonts);
    assert!(html.contains("Content-Security-Policy"));
    assert!(html.contains("default-src 'none'"));
    assert!(html.contains("id=\"toolbar\" role=\"toolbar\""));
    assert!(html.contains("--accent:"));
    assert!(html.contains("/cael/chrome.js"));

    let style = render_theme_style_payload(&META, "default", "invalid;injection", "amber");
    assert!(!style.contains("injection"));

    let n1 = generate_nonce();
    let n2 = generate_nonce();
    assert_ne!(n1, n2);
    let csp = build_csp(&CspOptions {
        nonce: &n1,
        app_origin: "http://caelcert.localhost",
        extra_img_origins: &[],
        allow_remote_https_images: false,
        allow_data_images: true,
        allow_unsafe_inline_styles: true,
    });
    assert!(csp.contains(&format!("'nonce-{n1}'")));
}
