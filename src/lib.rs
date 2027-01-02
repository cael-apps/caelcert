pub mod age_wb;
pub mod cli;
pub mod clipboard;
pub mod codecs;
pub mod config;
pub mod html;
pub mod i18n;
pub mod ipc;
pub mod jwt;
pub mod local_ca;
pub mod sops;
pub mod ssh_audit;
pub mod vault;
pub mod verify;
pub mod x509;

use cael_core::AppMeta;

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const META: AppMeta = AppMeta {
    display_name: "CaelCert",
    slug: "caelcert",
    winget_id: "Cael.CaelCert",
    repo_owner: "cael-apps",
    repo_slug: "caelcert",
    description:
        "Strictly offline crypto, X.509, JWT, .env vault, SOPS/age and artifact signing workbench",
    prog_id: "CaelCert.Document",
    file_type_name: "Certificate or Encrypted File",
    file_extensions: &[
        ".pem", ".crt", ".cer", ".der", ".csr", ".crl", ".ocsp", ".ors", ".pfx", ".p12", ".age",
    ],
    mime_types: &[
        "application/x-x509-ca-cert",
        "application/x-pkcs12",
        "application/pkcs10",
    ],
    desktop_categories: "Utility;Security;Development;",
};
