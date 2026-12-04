//! macOS login keychain helpers for the vault passphrase.
//!
//! Stores secrets with the `security` CLI (login keychain — works for unsigned tools).
//! Touch ID / device-password gating uses LocalAuthentication via JXA before a read.

use std::io::Write;
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

const SERVICE_PREFIX: &str = "pqk.secure.vault";

fn service_name(fingerprint_hex: &str) -> String {
    format!("{SERVICE_PREFIX}.{fingerprint_hex}")
}

fn account_name() -> String {
    std::env::var("USER").unwrap_or_else(|_| "pqk".into())
}

/// True if a passphrase item exists for this vault fingerprint.
pub fn has_passphrase(fingerprint_hex: &str) -> bool {
    Command::new("security")
        .args([
            "find-generic-password",
            "-s",
            &service_name(fingerprint_hex),
            "-a",
            &account_name(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Store passphrase in the login keychain. Does not print the secret.
pub fn store_passphrase(fingerprint_hex: &str, passphrase: &[u8]) -> Result<()> {
    if passphrase.is_empty() {
        bail!("refusing to store empty passphrase");
    }
    let service = service_name(fingerprint_hex);
    let account = account_name();
    let _ = delete_passphrase(fingerprint_hex);

    let exe = std::env::current_exe()
        .ok()
        .map(|p| p.display().to_string())
        .unwrap_or_default();

    let pass_str =
        std::str::from_utf8(passphrase).context("passphrase must be UTF-8 for keychain")?;

    let mut cmd = Command::new("security");
    cmd.args([
        "add-generic-password",
        "-s",
        &service,
        "-a",
        &account,
        "-l",
        &format!(
            "PQK Secure ({})",
            &fingerprint_hex[..8.min(fingerprint_hex.len())]
        ),
        "-j",
        "PQK Secure vault passphrase (Keychain / Touch ID unlock)",
        "-T",
        "/usr/bin/security",
    ]);
    if !exe.is_empty() {
        cmd.args(["-T", &exe]);
    }
    // -w must be last among options that take the password value in some security versions;
    // pass as separate argv (not logged by us).
    cmd.arg("-w").arg(pass_str);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let status = cmd.status().context("security add-generic-password")?;
    if !status.success() {
        bail!("failed to store passphrase in login keychain (security exit {status})");
    }
    Ok(())
}

/// Read passphrase from the login keychain. Prefer calling `authenticate_user_presence` first.
pub fn load_passphrase(fingerprint_hex: &str) -> Result<Vec<u8>> {
    let output = Command::new("security")
        .args([
            "find-generic-password",
            "-s",
            &service_name(fingerprint_hex),
            "-a",
            &account_name(),
            "-w",
        ])
        .stdin(Stdio::null())
        .output()
        .context("security find-generic-password")?;
    if !output.status.success() {
        bail!("no keychain item (or access denied) for this vault");
    }
    let mut s = String::from_utf8(output.stdout).context("keychain password not UTF-8")?;
    while matches!(s.chars().last(), Some('\n' | '\r')) {
        s.pop();
    }
    if s.is_empty() {
        bail!("keychain returned empty passphrase");
    }
    Ok(s.into_bytes())
}

pub fn delete_passphrase(fingerprint_hex: &str) -> Result<()> {
    let _ = Command::new("security")
        .args([
            "delete-generic-password",
            "-s",
            &service_name(fingerprint_hex),
            "-a",
            &account_name(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    Ok(())
}

/// Prompt Touch ID / device password via LocalAuthentication (user presence).
pub fn authenticate_user_presence(reason: &str) -> Result<()> {
    let reason_esc = reason
        .replace('\\', "\\\\")
        .replace('\'', "\\'")
        .replace('\n', " ");
    let jxa = format!(
        r#"
ObjC.import('LocalAuthentication');
ObjC.import('Foundation');
var ctx = $.LAContext.alloc.init;
var err = Ref();
var can = ctx.canEvaluatePolicyError($.LAPolicyDeviceOwnerAuthentication, err);
if (!can) {{ throw new Error('unavailable'); }}
var done = false;
var ok = false;
ctx.evaluatePolicyLocalizedReasonReply($.LAPolicyDeviceOwnerAuthentication, '{reason_esc}', function(success, error) {{
  ok = !!success;
  done = true;
}});
var deadline = Date.now() + 60000;
while (!done && Date.now() < deadline) {{
  $.NSRunLoop.currentRunLoop.runUntilDate($.NSDate.dateWithTimeIntervalSinceNow(0.05));
}}
if (!done) {{ throw new Error('timeout'); }}
if (!ok) {{ throw new Error('failed'); }}
"#
    );
    let output = Command::new("osascript")
        .args(["-l", "JavaScript", "-e", &jxa])
        .stdin(Stdio::null())
        .output()
        .context("osascript LocalAuthentication")?;
    if output.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&output.stderr);
    if err.contains("unavailable") {
        eprintln!(
            "note: Touch ID / device auth unavailable; continuing — Keychain may still prompt"
        );
        return Ok(());
    }
    if err.contains("failed") || err.contains("timeout") {
        bail!("Touch ID / device password cancelled or failed");
    }
    // Unknown osascript failure — allow keychain read to prompt instead.
    eprintln!("note: LocalAuthentication helper failed; Keychain may prompt for access");
    Ok(())
}

/// Write passphrase to a 0600 temp file for `--passphrase-file`. Caller must delete it.
pub fn write_temp_passphrase_file(passphrase: &[u8]) -> Result<std::path::PathBuf> {
    let mut path = std::env::temp_dir();
    let mut nonce = [0u8; 8];
    {
        use rand::rngs::OsRng;
        use rand_core::RngCore;
        OsRng.fill_bytes(&mut nonce);
    }
    path.push(format!("pqk-pass-{}.tmp", crate::vault::hex_lower(&nonce)));
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts
            .open(&path)
            .with_context(|| format!("create {}", path.display()))?;
        f.write_all(passphrase)?;
        f.sync_all()?;
    }
    Ok(path)
}
