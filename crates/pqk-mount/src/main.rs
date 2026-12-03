//! pqk-mount — macOS PQK Secure volume (fuse-t + PQK vault).

#[cfg(target_os = "macos")]
mod fs;
#[cfg(target_os = "macos")]
mod fuse_check;
#[cfg(target_os = "macos")]
mod passphrase;
#[cfg(target_os = "macos")]
mod vault;

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("pqk-mount is macOS-only in this prototype (requires fuse-t).");
    eprintln!("On macOS: cargo build -p pqk-mount --release");
    std::process::exit(1);
}

#[cfg(target_os = "macos")]
fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    if let Err(e) = run() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

#[cfg(target_os = "macos")]
fn run() -> anyhow::Result<()> {
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::Duration;

    use anyhow::{bail, Context};
    use clap::{Parser, Subcommand};
    use zeroize::Zeroize;

    use crate::fs::{default_mountpoint, run_mount};
    use crate::fuse_check::ensure_fuse_t;
    use crate::passphrase::{read_passphrase, read_passphrase_confirmed};
    use crate::vault::{default_key_dir, init_vault, open_vault, VAULT_DIR_NAME, VOLUME_NAME};

    #[derive(Parser, Debug)]
    #[command(
        name = "pqk-mount",
        version,
        about = "Mount a PQK Secure volume via fuse-t (ChaCha20-Poly1305; no AES)"
    )]
    struct Cli {
        #[command(subcommand)]
        command: Commands,
    }

    #[derive(Subcommand, Debug)]
    enum Commands {
        /// Create PQKVault layout + keys (passphrase-wrapped .pqkkey prefer off-stick)
        Init {
            /// Backing path (USB volume or test directory). Vault at BACKING/PQKVault
            #[arg(long)]
            backing: PathBuf,
            /// Directory for the wrapped .pqkkey (default: ~/.pqk/keys — off the stick)
            #[arg(long)]
            key_dir: Option<PathBuf>,
            #[arg(long)]
            passphrase_file: Option<PathBuf>,
            #[arg(long)]
            force: bool,
        },
        /// Unlock: mount PQK Secure (encrypt-on-write into the vault)
        Unlock {
            #[arg(long)]
            backing: PathBuf,
            /// Override key path from vault.cfg.json
            #[arg(long)]
            key: Option<PathBuf>,
            #[arg(long)]
            passphrase_file: Option<PathBuf>,
            /// Local FUSE mountpoint (Finder shows volname "PQK Secure")
            #[arg(long)]
            mountpoint: Option<PathBuf>,
            /// Detach after mount (requires --passphrase-file)
            #[arg(long, default_value_t = false)]
            background: bool,
            /// Keep the FUSE loop in this process (default)
            #[arg(long, default_value_t = true)]
            foreground: bool,
        },
        /// Lock / eject: unmount PQK Secure
        Lock {
            #[arg(long)]
            mountpoint: Option<PathBuf>,
        },
        /// Alias for lock
        Eject {
            #[arg(long)]
            mountpoint: Option<PathBuf>,
        },
    }

    let cli = Cli::parse();
    match cli.command {
        Commands::Init {
            backing,
            key_dir,
            passphrase_file,
            force,
        } => {
            let key_dir = key_dir.unwrap_or_else(default_key_dir);
            let mut pass = read_passphrase_confirmed(passphrase_file.as_deref())?;
            let root = init_vault(&backing, &key_dir, &mut pass, force)?;
            pass.zeroize();
            eprintln!();
            eprintln!("Next: pqk-mount unlock --backing {}", backing.display());
            eprintln!("Vault path: {}", root.display());
            Ok(())
        }
        Commands::Unlock {
            backing,
            key,
            passphrase_file,
            mountpoint,
            background,
            foreground: _,
        } => {
            ensure_fuse_t()?;
            let mountpoint = mountpoint.unwrap_or_else(default_mountpoint);
            std::fs::create_dir_all(&mountpoint)
                .with_context(|| format!("create mountpoint {}", mountpoint.display()))?;

            if background {
                let Some(pf) = passphrase_file.as_ref() else {
                    bail!("--background requires --passphrase-file");
                };
                let exe = std::env::current_exe().context("current_exe")?;
                let mut cmd = Command::new(&exe);
                cmd.arg("unlock")
                    .arg("--backing")
                    .arg(&backing)
                    .arg("--mountpoint")
                    .arg(&mountpoint)
                    .arg("--passphrase-file")
                    .arg(pf);
                if let Some(k) = &key {
                    cmd.arg("--key").arg(k);
                }
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::inherit());
                let child = cmd.spawn().context("spawn background unlock")?;
                for _ in 0..80 {
                    thread::sleep(Duration::from_millis(100));
                    if is_mountpoint(&mountpoint) {
                        break;
                    }
                }
                if !is_mountpoint(&mountpoint) {
                    bail!(
                        "mount did not appear at {} (bg pid {}). Check fuse-t / permissions.",
                        mountpoint.display(),
                        child.id()
                    );
                }
                eprintln!("Unlocked. Volume name: '{VOLUME_NAME}'");
                eprintln!("Mountpoint: {}", mountpoint.display());
                eprintln!("Vault store: {}/{VAULT_DIR_NAME}", backing.display());
                eprintln!(
                    "Lock with: pqk-mount lock --mountpoint {}",
                    mountpoint.display()
                );
                return Ok(());
            }

            let mut pass = read_passphrase(passphrase_file.as_deref())?;
            let vault = open_vault(&backing, &pass, key.as_deref())?;
            pass.zeroize();
            run_mount(vault, &mountpoint)
        }
        Commands::Lock { mountpoint } | Commands::Eject { mountpoint } => {
            let mountpoint = mountpoint.unwrap_or_else(default_mountpoint);
            unmount(&mountpoint)
        }
    }
}

#[cfg(target_os = "macos")]
fn is_mountpoint(path: &std::path::Path) -> bool {
    use std::process::Command;
    let Ok(out) = Command::new("mount").output() else {
        return false;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let p = path.display().to_string();
    text.lines().any(|l| l.contains(&p))
}

#[cfg(target_os = "macos")]
fn unmount(mountpoint: &std::path::Path) -> anyhow::Result<()> {
    use std::process::Command;

    use anyhow::{bail, Context};

    use crate::vault::VOLUME_NAME;

    if !is_mountpoint(mountpoint) {
        eprintln!("Nothing mounted at {}", mountpoint.display());
        return Ok(());
    }
    let status = Command::new("umount")
        .arg(mountpoint)
        .status()
        .context("umount")?;
    if !status.success() {
        let status2 = Command::new("diskutil")
            .args(["unmount", "force"])
            .arg(mountpoint)
            .status()
            .context("diskutil unmount")?;
        if !status2.success() {
            bail!(
                "failed to unmount {}. If Finder still shows '{VOLUME_NAME}', eject it there \
                 or run: umount {}",
                mountpoint.display(),
                mountpoint.display()
            );
        }
    }
    eprintln!("Locked / unmounted {}", mountpoint.display());
    Ok(())
}
