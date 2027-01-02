use cael_core::fonts::{sanitize_font_pref, FONT_VALUE_DEFAULT};
use cael_core::i18n::sanitize_config_language;
use cael_core::themes::{sanitize_accent_pref, sanitize_theme_id, ACCENT_VALUE_DEFAULT};
use cael_shell::appearance::ThemeMode;
use cael_shell::config_store::ClampableConfig;
use cael_shell::window::WindowGeometry;
use serde::{Deserialize, Serialize};

pub const MIN_ZOOM_PERCENT: u32 = 50;
pub const MAX_ZOOM_PERCENT: u32 = 250;
pub const DEFAULT_ZOOM_PERCENT: u32 = 100;
pub const MIN_CLIPBOARD_CLEAR_SECS: u64 = 5;
pub const MAX_CLIPBOARD_CLEAR_SECS: u64 = 300;
pub const DEFAULT_CLIPBOARD_CLEAR_SECS: u64 = 30;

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
    pub color_theme: String,
    pub accent_light: String,
    pub accent_dark: String,
    pub boost_contrast: bool,
    pub backdrop_blur: bool,
    pub match_titlebar_color: bool,
    pub mica_backdrop: bool,
    pub ui_font: String,
    pub mono_font: String,
    pub language: String,
    pub sidebar_open: bool,
    pub zoom_percent: u32,
    pub always_on_top: bool,
    pub show_ram_metrics: bool,
    pub gpu_acceleration: bool,
    pub clipboard_clear_secs: u64,
    pub active_tab: String,
    pub window: WindowGeometry,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            theme_mode: ThemeMode::System,
            color_theme: "default".to_string(),
            accent_light: ACCENT_VALUE_DEFAULT.to_string(),
            accent_dark: ACCENT_VALUE_DEFAULT.to_string(),
            boost_contrast: false,
            backdrop_blur: false,
            match_titlebar_color: true,
            mica_backdrop: false,
            ui_font: FONT_VALUE_DEFAULT.to_string(),
            mono_font: FONT_VALUE_DEFAULT.to_string(),
            language: "system".to_string(),
            sidebar_open: true,
            zoom_percent: DEFAULT_ZOOM_PERCENT,
            always_on_top: false,
            show_ram_metrics: false,
            gpu_acceleration: false,
            clipboard_clear_secs: DEFAULT_CLIPBOARD_CLEAR_SECS,
            active_tab: "certs".to_string(),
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
