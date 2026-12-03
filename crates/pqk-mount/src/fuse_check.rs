//! Detect fuse-t and emit clear install / permission guidance.

use std::path::Path;
use std::process::Command;

use anyhow::{bail, Result};

const FUSE_T_DYLIB: &str = "/usr/local/lib/libfuse-t.dylib";
const FUSE_T_SUPPORT: &str = "/Library/Application Support/fuse-t";

pub fn ensure_fuse_t() -> Result<()> {
    if fuse_t_present() {
        return Ok(());
    }

    eprintln!("fuse-t is not installed (required for PQK Secure mounts on macOS).");
    eprintln!();
    eprintln!("Install with Homebrew (recommended):");
    eprintln!("  brew install --cask fuse-t");
    eprintln!();
    eprintln!("Or download the installer:");
    eprintln!("  https://github.com/macos-fuse-t/fuse-t/releases");
    eprintln!();
    eprintln!("The installer needs an administrator password (System Settings may also");
    eprintln!("prompt for permissions). Prefer fuse-t over macFUSE (no kernel extension).");
    eprintln!();

    if which("brew").is_some() {
        eprintln!("Attempting: brew install --cask fuse-t …");
        let status = Command::new("brew")
            .args(["install", "--cask", "fuse-t"])
            .status();
        match status {
            Ok(s) if s.success() && fuse_t_present() => {
                eprintln!("fuse-t installed successfully.");
                return Ok(());
            }
            Ok(s) => {
                bail!(
                    "brew install --cask fuse-t exited with {s}. \
                     Run it in Terminal and approve any System Settings prompts, then retry."
                );
            }
            Err(e) => {
                bail!("could not run brew: {e}. Install fuse-t manually, then retry.");
            }
        }
    }

    bail!("install fuse-t, then re-run this command");
}

pub fn fuse_t_present() -> bool {
    Path::new(FUSE_T_DYLIB).exists() || Path::new(FUSE_T_SUPPORT).exists()
}

fn which(bin: &str) -> Option<std::path::PathBuf> {
    let out = Command::new("which").arg(bin).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if p.is_empty() {
        None
    } else {
        Some(p.into())
    }
}
