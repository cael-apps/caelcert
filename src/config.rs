use cael_core::fonts::sanitize_font_pref;
use cael_core::i18n::sanitize_config_language;
use cael_core::themes::{sanitize_accent_pref, sanitize_theme_id};
use cael_shell::appearance::ThemeMode;
use cael_shell::config_store::ClampableConfig;
use cael_shell::window::WindowGeometry;
use serde::{Deserialize, Serialize};

pub const MIN_ZOOM_PERCENT: u32 = 50;
pub const MAX_ZOOM_PERCENT: u32 = 250;
pub const MIN_CLIPBOARD_CLEAR_SECS: u64 = 5;
pub const MAX_CLIPBOARD_CLEAR_SECS: u64 = 300;
pub const DEFAULT_CLIPBOARD_CLEAR_SECS: u64 = 30;

fn default_true() -> bool {
    true
}

fn default_theme() -> String {
    "default".to_string()
}

fn default_font() -> String {
    "default".to_string()
}

fn default_language() -> String {
    "system".to_string()
}

fn default_zoom() -> u32 {
    100
}

fn default_clipboard_clear_secs() -> u64 {
    DEFAULT_CLIPBOARD_CLEAR_SECS
}

fn default_active_tab() -> String {
    "certs".to_string()
}

pub fn sanitize_active_tab(raw: &str) -> String {
    match raw {
        "certs" | "jwt" | "local_ca" | "ssh" | "vault" | "sops" | "age" | "verify" | "codecs" => {
            raw.to_string()
        }
        _ => "certs".to_string(),
    }
}

pub fn clamp_clipboard_clear_secs(secs: u64) -> u64 {
    secs.clamp(MIN_CLIPBOARD_CLEAR_SECS, MAX_CLIPBOARD_CLEAR_SECS)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub theme_mode: ThemeMode,
    #[serde(default = "default_theme")]
    pub color_theme: String,
    #[serde(default = "default_theme")]
    pub accent_light: String,
    #[serde(default = "default_theme")]
    pub accent_dark: String,
    pub boost_contrast: bool,
    pub backdrop_blur: bool,
    #[serde(default = "default_true")]
    pub match_titlebar_color: bool,
    pub mica_backdrop: bool,
    #[serde(default = "default_font")]
    pub ui_font: String,
    #[serde(default = "default_font")]
    pub mono_font: String,
    #[serde(default = "default_language")]
    pub language: String,
    #[serde(default = "default_true")]
    pub sidebar_open: bool,
    #[serde(default = "default_zoom")]
    pub zoom_percent: u32,
    pub always_on_top: bool,
    pub show_ram_metrics: bool,
    pub gpu_acceleration: bool,
    #[serde(default = "default_clipboard_clear_secs")]
    pub clipboard_clear_secs: u64,
    #[serde(default = "default_active_tab")]
    pub active_tab: String,
    pub window: WindowGeometry,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            theme_mode: ThemeMode::System,
            color_theme: default_theme(),
            accent_light: default_theme(),
            accent_dark: default_theme(),
            boost_contrast: false,
            backdrop_blur: false,
            match_titlebar_color: true,
            mica_backdrop: false,
            ui_font: default_font(),
            mono_font: default_font(),
            language: default_language(),
            sidebar_open: true,
            zoom_percent: default_zoom(),
            always_on_top: false,
            show_ram_metrics: false,
            gpu_acceleration: false,
            clipboard_clear_secs: default_clipboard_clear_secs(),
            active_tab: default_active_tab(),
            window: WindowGeometry::default(),
        }
    }
}

impl ClampableConfig for AppConfig {
    fn clamp(&mut self) {
        self.window.clamp();
        self.color_theme = sanitize_theme_id(&self.color_theme);
        self.accent_light = sanitize_accent_pref(&self.accent_light);
        self.accent_dark = sanitize_accent_pref(&self.accent_dark);
        self.language = sanitize_config_language(&self.language);
        self.ui_font = sanitize_font_pref(&self.ui_font);
        self.mono_font = sanitize_font_pref(&self.mono_font);
        self.zoom_percent = self.zoom_percent.clamp(MIN_ZOOM_PERCENT, MAX_ZOOM_PERCENT);
        self.clipboard_clear_secs = clamp_clipboard_clear_secs(self.clipboard_clear_secs);
        self.active_tab = sanitize_active_tab(&self.active_tab);
    }
}
