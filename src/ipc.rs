use crate::age_wb::AgeKeypair;
use crate::codecs::CodecResult;
use crate::jwt::{JwtAlg, JwtReport};
use crate::local_ca::{GeneratedBundleMeta, LocalCaRequest};
use crate::sops::{SopsEntryMeta, SopsFormat};
use crate::ssh_audit::SshAuditReport;
use crate::vault::{EnvDiffReport, EnvParseReport, VaultBackupImportReport, VaultProfileSummary};
use crate::verify::VerifyReport;
use crate::x509::InspectionReport;
use cael_core::fonts::{SystemFonts, UserFontsPayload};
use cael_core::i18n::I18nBootPayload;
use cael_core::metrics::MemoryMetrics;
use cael_core::updater::UpdateCheckResult;
use cael_shell::csp::safe_json_for_script_tag;
use serde::{Deserialize, Serialize};

pub const MAX_IPC_MESSAGE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum IpcRequest {
    Ready,
    Reload,
    SetPref {
        key: String,
        value: serde_json::Value,
    },
    CycleThemeMode,
    ToggleAlwaysOnTop,
    ToggleFullscreen,
    OpenThemesDir,
    OpenCustomCss,
    ReloadThemes,
    ExportTheme,
    ListFonts,
    ReloadFonts,
    OpenFontsFolder,
    SetLanguage {
        language: String,
    },
    ReloadLocales,
    OpenLocalesFolder,
    ExportLocaleTemplate {
        mode: String,
    },
    CheckUpdates,
    OpenExternal {
        url: String,
    },
    RequestRamMetrics,
    DialogResponse {
        id: u64,
        choice: String,
    },
    Exit,

    // CaelCert domain actions
    InspectCertText {
        text: String,
    },
    InspectCertFile {
        #[serde(default)]
        password: String,
    },
    DecodeJwt {
        token: String,
    },
    VerifyJwt {
        token: String,
        key: String,
        allowed_algs: Vec<JwtAlg>,
    },
    GenerateLocalCa {
        request: LocalCaRequest,
    },
    ExportLocalCa,
    AuditDefaultSsh,
    AuditSshFile,
    AuditKnownHostsFile,
    AuditSshText {
        config_text: String,
        #[serde(default)]
        pubkeys_text: String,
        #[serde(default)]
        known_hosts_text: String,
    },
    VaultList,
    VaultSetEntry {
        profile: String,
        key: String,
        value: String,
    },
    VaultDeleteEntry {
        profile: String,
        key: String,
    },
    VaultDeleteProfile {
        profile: String,
    },
    VaultRevealEntry {
        profile: String,
        key: String,
    },
    VaultCopyEntry {
        profile: String,
        key: String,
    },
    VaultImportEnvText {
        profile: String,
        text: String,
    },
    VaultImportEnvFile {
        profile: String,
    },
    VaultDiffExample {
        profile: String,
        example_text: String,
    },
    VaultExportBackup {
        #[serde(default)]
        profile: Option<String>,
        passphrase: String,
    },
    VaultImportBackup {
        passphrase: String,
        #[serde(default)]
        overwrite_existing: bool,
    },
    CopySecret {
        secret: String,
        label: String,
    },
    ClearClipboardNow,
    SopsOpenText {
        text: String,
        #[serde(default)]
        format: Option<SopsFormat>,
        identity: String,
    },
    SopsOpenFile {
        identity: String,
    },
    SopsCreateNew {
        format: SopsFormat,
        recipients: Vec<String>,
        entries: Vec<(String, String)>,
    },
    SopsRevealEntry {
        index: usize,
    },
    SopsCopyEntry {
        index: usize,
    },
    SopsUpdateEntry {
        index: usize,
        path: String,
        value: String,
        encrypted: bool,
    },
    SopsDeleteEntry {
        index: usize,
    },
    SopsSaveFile,
    SopsRenderPreview,
    AgeGenerateKeypair,
    AgeGeneratePqKeypair,
    AgeEncryptText {
        plaintext: String,
        recipients: Vec<String>,
        #[serde(default)]
        passphrase: String,
        #[serde(default = "default_true")]
        armor: bool,
    },
    AgeDecryptText {
        ciphertext: String,
        #[serde(default)]
        identity: String,
        #[serde(default)]
        passphrase: String,
    },
    AgeEncryptFile {
        recipients: Vec<String>,
        #[serde(default)]
        passphrase: String,
        #[serde(default = "default_true")]
        armor: bool,
    },
    AgeDecryptFile {
        #[serde(default)]
        identity: String,
        #[serde(default)]
        passphrase: String,
    },
    VerifyMinisign {
        #[serde(default)]
        artifact_text: String,
        #[serde(default)]
        use_file: bool,
        pubkey: String,
        signature: String,
    },
    VerifySshsig {
        #[serde(default)]
        artifact_text: String,
        #[serde(default)]
        use_file: bool,
        pubkey: String,
        namespace: String,
        signature_pem: String,
    },
    VerifySigstore {
        #[serde(default)]
        artifact_text: String,
        #[serde(default)]
        use_file: bool,
        bundle_json: String,
        trusted_root_json: String,
    },
    RunCodec {
        operation: String,
        input: String,
    },
}

fn default_true() -> bool {
    true
}

pub fn parse_ipc_request(raw: &str) -> Option<IpcRequest> {
    if raw.len() > MAX_IPC_MESSAGE_BYTES {
        return None;
    }
    serde_json::from_str::<IpcRequest>(raw).ok()
}

#[derive(Debug)]
pub enum AppEvent {
    Ipc(IpcRequest),
    UpdateChecked(UpdateCheckResult),
    FontsListed(SystemFonts),
    SystemThemeChanged,
    FocusWindow,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage<'a> {
    ConfigUpdated {
        config: &'a crate::config::AppConfig,
    },
    ThemeApplied {
        effective_theme: &'static str,
        theme_mode: &'static str,
        color_theme: &'a str,
        boost_contrast: bool,
        backdrop_blur: bool,
        css: &'a str,
    },
    ThemesReloaded {
        themes: Vec<cael_core::themes::ThemeInfo>,
        theme_warnings: Vec<cael_core::themes::ThemeWarning>,
        css: &'a str,
    },
    UserFontsUpdated {
        user_fonts: UserFontsPayload,
    },
    SystemFontsListed {
        fonts: SystemFonts,
    },
    I18nUpdated {
        i18n: I18nBootPayload,
    },
    UpdateResult {
        result: &'a UpdateCheckResult,
    },
    RamMetrics {
        metrics: &'a MemoryMetrics,
    },
    Dialog {
        spec: cael_shell::dialog::AppDialogSpec,
    },
    Toast {
        message: String,
    },
    OpError {
        section: &'static str,
        message: String,
    },
    CertReport {
        report: InspectionReport,
    },
    JwtResult {
        report: JwtReport,
    },
    LocalCaGenerated {
        bundle: GeneratedBundleMeta,
    },
    LocalCaExported {
        files: Vec<String>,
    },
    SshReport {
        report: SshAuditReport,
    },
    VaultProfiles {
        profiles: Vec<VaultProfileSummary>,
    },
    VaultRevealed {
        profile: String,
        key: String,
        value: String,
    },
    VaultImported {
        profile: String,
        report: EnvParseReport,
    },
    VaultDiff {
        report: EnvDiffReport,
    },
    VaultBackupExported {
        filename: String,
        profile_count: usize,
        key_count: usize,
    },
    VaultBackupImported {
        report: VaultBackupImportReport,
    },
    SopsLoaded {
        format: SopsFormat,
        recipients: Vec<String>,
        mac_valid: bool,
        source_display: Option<String>,
        entries: Vec<SopsEntryMeta>,
    },
    SopsRevealed {
        index: usize,
        value: String,
    },
    SopsPreview {
        encrypted_text: String,
    },
    AgeKeypairGenerated {
        keypair: AgeKeypair,
    },
    AgeTextResult {
        mode: &'static str,
        output: String,
        lossy_utf8: bool,
    },
    AgeFileDone {
        mode: &'static str,
        filename: String,
    },
    VerifyResult {
        report: VerifyReport,
    },
    CodecOutput {
        result: CodecResult,
    },
}

pub fn build_push_script(msg: &ServerMessage<'_>) -> String {
    let payload = safe_json_for_script_tag(msg);
    format!("window.__CAEL_HANDLE_MESSAGE__ && window.__CAEL_HANDLE_MESSAGE__({payload});")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ipc_rejects_oversized_and_unknown() {
        let huge = "a".repeat(MAX_IPC_MESSAGE_BYTES + 1);
        assert!(parse_ipc_request(&huge).is_none());
        assert!(parse_ipc_request(r#"{"action":"nope"}"#).is_none());
        assert!(matches!(
            parse_ipc_request(r#"{"action":"reload"}"#),
            Some(IpcRequest::Reload)
        ));
    }
}
