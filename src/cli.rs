use crate::vault::{validate_env_key, validate_profile_name, EnvVault, KeyStore};
use crate::{APP_VERSION, META};
use std::ffi::{OsStr, OsString};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOptions {
    pub profile: String,
    pub no_override: bool,
    pub allow_missing: bool,
    pub command: OsString,
    pub args: Vec<OsString>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    LaunchGui { new_window: bool },
    PrintHelp,
    PrintVersion,
    ListProfiles,
    Run(RunOptions),
}

fn contains_nul(s: &OsStr) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        s.as_bytes().contains(&0)
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        s.encode_wide().any(|u| u == 0)
    }
    #[cfg(not(any(unix, windows)))]
    {
        s.to_string_lossy().contains('\0')
    }
}

pub fn format_help_text() -> String {
    format!(
        "{display} v{ver}\n\
         {desc}\n\n\
         USAGE:\n\
         \x20 {slug} [--new-window | --no-color | -h | -V]\n\
         \x20 {slug} [--no-color] profiles\n\
         \x20 {slug} [--no-color] run --profile <NAME> [--no-override] [--allow-missing] -- <CMD> [ARGS...]\n\n\
         COMMANDS:\n\
         \x20 profiles                  List vault profile names and key counts (never prints values)\n\
         \x20 run                       Inject OS-keychain vault secrets into a child process env\n\
         \x20                           directly in memory (zero plaintext .env files on disk)\n\n\
         OPTIONS (GLOBAL / GUI):\n\
         \x20 --new-window              Open a separate window instead of focusing an existing instance\n\
         \x20 --no-color                Disable ANSI colors (output is always plain text; NO_COLOR is also honored)\n\
         \x20 -h, --help                Print help information\n\
         \x20 -V, --version             Print version information\n\n\
         OPTIONS (run):\n\
         \x20 -p, --profile <NAME>      Vault profile to inject (required)\n\
         \x20 --no-override             Preserve environment variables already set in parent process\n\
         \x20 --allow-missing           Run command even if the requested profile does not exist\n\n\
         EXIT CODES:\n\
         \x20 0                         Success\n\
         \x20 1                         Runtime, I/O, or vault error\n\
         \x20 2                         Invalid CLI usage or arguments\n\
         \x20 130                       Interrupted or terminated by signal (run forwards child exit code)\n\n\
         EXAMPLES:\n\
         \x20 {slug} profiles\n\
         \x20 {slug} run --profile dev -- node server.js\n\
         \x20 {slug} run -p dev --no-override --allow-missing -- my-tool --flag\n",
        display = META.display_name,
        ver = APP_VERSION,
        desc = META.description,
        slug = META.slug
    )
}

pub fn parse_cli_args_from<I, S>(args: I) -> Result<CliAction, String>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let raw_items: Vec<OsString> = args.into_iter().skip(1).map(Into::into).collect();
    let mut start = 0usize;
    while start < raw_items.len() && raw_items[start].to_string_lossy() == "--no-color" {
        start += 1;
    }
    let items = &raw_items[start..];
    if items.is_empty() {
        return Ok(CliAction::LaunchGui { new_window: false });
    }

    let first_str = items[0].to_string_lossy();
    match first_str.as_ref() {
        "-h" | "--help" => return Ok(CliAction::PrintHelp),
        "-V" | "--version" => return Ok(CliAction::PrintVersion),
        "profiles" => {
            for extra_os in &items[1..] {
                let extra = extra_os.to_string_lossy();
                match extra.as_ref() {
                    "-h" | "--help" => return Ok(CliAction::PrintHelp),
                    "--no-color" => {}
                    _ => return Err(format!("Unexpected argument '{extra}' for 'profiles'.")),
                }
            }
            return Ok(CliAction::ListProfiles);
        }
        "run" => return parse_run_args(&items[1..]),
        _ => {}
    }

    let mut new_window = false;
    for item in items {
        match item.to_string_lossy().as_ref() {
            "-h" | "--help" => return Ok(CliAction::PrintHelp),
            "-V" | "--version" => return Ok(CliAction::PrintVersion),
            "--new-window" => new_window = true,
            "--no-color" => {}
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    Ok(CliAction::LaunchGui { new_window })
}

fn parse_run_args(rest: &[OsString]) -> Result<CliAction, String> {
    let mut profile: Option<String> = None;
    let mut no_override = false;
    let mut allow_missing = false;
    let mut sep_idx: Option<usize> = None;

    let mut i = 0usize;
    while i < rest.len() {
        let arg = rest[i].to_string_lossy();
        if arg == "--" {
            sep_idx = Some(i);
            break;
        }
        match arg.as_ref() {
            "-h" | "--help" => return Ok(CliAction::PrintHelp),
            "--no-color" => {}
            "--no-override" => no_override = true,
            "--allow-missing" => allow_missing = true,
            "-p" | "--profile" => {
                i += 1;
                let Some(val) = rest.get(i) else {
                    return Err("Missing value for '--profile'.".to_string());
                };
                if contains_nul(val) {
                    return Err("Profile name must not contain NUL bytes.".to_string());
                }
                profile = Some(val.to_string_lossy().into_owned());
            }
            other => {
                if let Some(val) = other.strip_prefix("--profile=") {
                    if val.contains('\0') {
                        return Err("Profile name must not contain NUL bytes.".to_string());
                    }
                    profile = Some(val.to_string());
                } else {
                    return Err(format!(
                        "Unknown option '{other}' for 'run'. Place child command after '--'."
                    ));
                }
            }
        }
        i += 1;
    }

    let Some(profile_name) = profile else {
        return Err("Missing required '--profile <NAME>' argument for 'run'.".to_string());
    };
    validate_profile_name(&profile_name)?;

    let Some(sep) = sep_idx else {
        return Err("Missing '-- <CMD> [ARGS...]' separator for 'run'.".to_string());
    };
    let cmd_slice = &rest[sep + 1..];
    let Some(cmd) = cmd_slice.first() else {
        return Err("Missing command after '--'.".to_string());
    };
    if cmd.is_empty() {
        return Err("Command after '--' must not be empty.".to_string());
    }
    if contains_nul(cmd) {
        return Err("Command must not contain NUL bytes.".to_string());
    }
    let mut cmd_args = Vec::with_capacity(cmd_slice.len().saturating_sub(1));
    for a in &cmd_slice[1..] {
        if contains_nul(a) {
            return Err("Command argument must not contain NUL bytes.".to_string());
        }
        cmd_args.push(a.clone());
    }

    Ok(CliAction::Run(RunOptions {
        profile: profile_name,
        no_override,
        allow_missing,
        command: cmd.clone(),
        args: cmd_args,
    }))
}

pub fn list_profiles_with_vault<K: KeyStore>(vault: &EnvVault<K>) -> Result<String, String> {
    let profiles = vault.list_profiles_redacted()?;
    if profiles.is_empty() {
        return Ok("No vault profiles stored.".to_string());
    }
    let mut out = String::new();
    for p in profiles {
        let count = p.keys.len();
        let word = if count == 1 { "key" } else { "keys" };
        out.push_str(&format!("{} ({count} {word})\n", p.name));
    }
    Ok(out.trim_end().to_string())
}

pub fn run_with_vault<K: KeyStore>(vault: &EnvVault<K>, opts: &RunOptions) -> Result<i32, String> {
    validate_profile_name(&opts.profile)?;
    if opts.command.is_empty() || contains_nul(&opts.command) {
        return Err("Invalid command.".to_string());
    }
    for a in &opts.args {
        if contains_nul(a) {
            return Err("Command argument must not contain NUL bytes.".to_string());
        }
    }

    let entries = match vault.load_profile_entries(&opts.profile)? {
        Some(list) => list,
        None if opts.allow_missing => Vec::new(),
        None => {
            return Err(format!(
                "Vault profile '{}' not found (pass --allow-missing to run without it).",
                opts.profile
            ));
        }
    };

    let mut cmd = Command::new(&opts.command);
    cmd.args(&opts.args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    for (key, value) in &entries {
        validate_env_key(key)?;
        if value.as_str().contains('\0') {
            return Err(format!(
                "Environment variable '{key}' contains a NUL byte; refusing to spawn child."
            ));
        }
        if opts.no_override && std::env::var_os(key).is_some() {
            continue;
        }
        cmd.env(key, value.as_str());
    }

    let status = cmd
        .status()
        .map_err(|e| format!("Failed to spawn '{}': {e}", opts.command.to_string_lossy()))?;

    // Explicitly drop decrypted secret values before returning.
    drop(entries);

    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        Ok(status
            .code()
            .unwrap_or_else(|| status.signal().map(|s| 128 + s).unwrap_or(1)))
    }
    #[cfg(not(unix))]
    {
        Ok(status.code().unwrap_or(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cli_basic_and_gui_flags() {
        assert_eq!(
            parse_cli_args_from(["caelcert"]).unwrap(),
            CliAction::LaunchGui { new_window: false }
        );
        assert_eq!(
            parse_cli_args_from(["caelcert", "--new-window"]).unwrap(),
            CliAction::LaunchGui { new_window: true }
        );
        assert_eq!(
            parse_cli_args_from(["caelcert", "--help"]).unwrap(),
            CliAction::PrintHelp
        );
        assert_eq!(
            parse_cli_args_from(["caelcert", "-V"]).unwrap(),
            CliAction::PrintVersion
        );
        assert_eq!(
            parse_cli_args_from(["caelcert", "profiles"]).unwrap(),
            CliAction::ListProfiles
        );
        assert!(parse_cli_args_from(["caelcert", "profiles", "extra"]).is_err());
        assert!(parse_cli_args_from(["caelcert", "--unknown"]).is_err());
    }

    #[test]
    fn test_parse_run_args_and_child_flag_passthrough() {
        let act = parse_cli_args_from([
            "caelcert",
            "run",
            "--profile",
            "dev.api",
            "--no-override",
            "--allow-missing",
            "--",
            "mytool",
            "--help",
            "-p",
            "other",
        ])
        .unwrap();
        assert_eq!(
            act,
            CliAction::Run(RunOptions {
                profile: "dev.api".to_string(),
                no_override: true,
                allow_missing: true,
                command: OsString::from("mytool"),
                args: vec![
                    OsString::from("--help"),
                    OsString::from("-p"),
                    OsString::from("other"),
                ],
            })
        );

        let eq_act =
            parse_cli_args_from(["caelcert", "run", "--profile=prod", "--", "echo", "hi"]).unwrap();
        assert!(matches!(eq_act, CliAction::Run(o) if o.profile == "prod" && !o.no_override));
    }

    #[test]
    fn test_parse_run_rejects_invalid_invocations() {
        assert!(parse_cli_args_from(["caelcert", "run"]).is_err());
        assert!(parse_cli_args_from(["caelcert", "run", "-p"]).is_err());
        assert!(parse_cli_args_from(["caelcert", "run", "-p", "dev"]).is_err());
        assert!(parse_cli_args_from(["caelcert", "run", "-p", "dev", "--"]).is_err());
        assert!(parse_cli_args_from(["caelcert", "run", "-p", "bad/name", "--", "echo"]).is_err());
        assert!(parse_cli_args_from(["caelcert", "run", "-p", "dev", "--", ""]).is_err());
        assert!(parse_cli_args_from(["caelcert", "run", "-p", "dev", "--", "echo\0bad"]).is_err());
        assert!(
            parse_cli_args_from(["caelcert", "run", "-p", "dev", "--", "echo", "a\0b"]).is_err()
        );
        assert!(parse_cli_args_from(["caelcert", "run", "--", "echo"]).is_err());
    }

    #[test]
    fn test_help_text_and_no_color_flag_conformance() {
        let help = format_help_text();
        assert!(help.contains("EXIT CODES:"));
        assert!(help.contains("EXAMPLES:"));
        assert!(help.contains("--no-color"));

        assert_eq!(
            parse_cli_args_from(["caelcert", "--no-color"]).unwrap(),
            CliAction::LaunchGui { new_window: false }
        );
        assert_eq!(
            parse_cli_args_from(["caelcert", "--no-color", "--new-window"]).unwrap(),
            CliAction::LaunchGui { new_window: true }
        );
        assert_eq!(
            parse_cli_args_from(["caelcert", "--no-color", "profiles"]).unwrap(),
            CliAction::ListProfiles
        );
        assert_eq!(
            parse_cli_args_from(["caelcert", "profiles", "--no-color"]).unwrap(),
            CliAction::ListProfiles
        );
        assert_eq!(
            parse_cli_args_from([
                "caelcert",
                "--no-color",
                "run",
                "--no-color",
                "-p",
                "dev",
                "--",
                "mytool",
                "--no-color",
            ])
            .unwrap(),
            CliAction::Run(RunOptions {
                profile: "dev".to_string(),
                no_override: false,
                allow_missing: false,
                command: OsString::from("mytool"),
                args: vec![OsString::from("--no-color")],
            })
        );
    }
}
