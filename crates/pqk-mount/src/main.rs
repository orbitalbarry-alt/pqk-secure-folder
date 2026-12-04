//! pqk-mount — macOS PQK Secure volume (fuse-t + PQK vault).

#[cfg(target_os = "macos")]
mod fs;
#[cfg(target_os = "macos")]
mod fuse_check;
#[cfg(target_os = "macos")]
mod keychain;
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
    use serde_json::json;
    use zeroize::Zeroize;

    use crate::fs::{default_mountpoint, run_mount};
    use crate::fuse_check::ensure_fuse_t;
    use crate::keychain::{
        authenticate_user_presence, delete_passphrase, has_passphrase, load_passphrase,
        store_passphrase, write_temp_passphrase_file,
    };
    use crate::passphrase::{read_passphrase, read_passphrase_confirmed};
    use crate::vault::{
        change_passphrase, default_key_dir, init_vault, needs_user_setup, open_vault, read_config,
        try_demo_passphrase, vault_fingerprint_hex, vault_root, write_config, DEMO_PASSPHRASE,
        VAULT_DIR_NAME, VOLUME_NAME,
    };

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
            #[arg(long)]
            backing: PathBuf,
            #[arg(long)]
            key_dir: Option<PathBuf>,
            #[arg(long)]
            passphrase_file: Option<PathBuf>,
            #[arg(long)]
            force: bool,
        },
        /// Machine-readable first-run / keychain status (JSON on stdout)
        Status {
            #[arg(long)]
            backing: PathBuf,
            #[arg(long)]
            key: Option<PathBuf>,
        },
        /// First-run: replace demo passphrase (rewrap) or wipe+init after confirm
        Setup {
            #[arg(long)]
            backing: PathBuf,
            #[arg(long)]
            key_dir: Option<PathBuf>,
            #[arg(long)]
            key: Option<PathBuf>,
            /// New passphrase file (or prompt + confirm)
            #[arg(long)]
            passphrase_file: Option<PathBuf>,
            /// Old passphrase file when rewrapping a non-demo vault
            #[arg(long)]
            old_passphrase_file: Option<PathBuf>,
            /// Allow deleting the existing vault and creating a new empty one
            #[arg(long, default_value_t = false)]
            wipe: bool,
            /// Required with --wipe to confirm destructive reset
            #[arg(long, default_value_t = false)]
            i_understand_wipe: bool,
            /// After setup, store passphrase in login keychain
            #[arg(long, default_value_t = false)]
            save_keychain: bool,
        },
        /// Unlock: mount PQK Secure (encrypt-on-write into the vault)
        Unlock {
            #[arg(long)]
            backing: PathBuf,
            #[arg(long)]
            key: Option<PathBuf>,
            #[arg(long)]
            passphrase_file: Option<PathBuf>,
            #[arg(long)]
            mountpoint: Option<PathBuf>,
            #[arg(long, default_value_t = false)]
            background: bool,
            #[arg(long, default_value_t = true)]
            foreground: bool,
            /// Load passphrase from login keychain (after Touch ID / device auth)
            #[arg(long, default_value_t = false)]
            from_keychain: bool,
            /// After a successful passphrase unlock, store it in the login keychain
            #[arg(long, default_value_t = false)]
            save_keychain: bool,
        },
        /// Store passphrase in login keychain (UTF-8 file or prompt)
        KeychainStore {
            #[arg(long)]
            backing: PathBuf,
            #[arg(long)]
            key: Option<PathBuf>,
            #[arg(long)]
            passphrase_file: Option<PathBuf>,
        },
        /// Delete keychain item for this vault
        KeychainDelete {
            #[arg(long)]
            backing: PathBuf,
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
            if pass.as_slice() == DEMO_PASSPHRASE.as_bytes() {
                pass.zeroize();
                bail!("refusing to init with the known demo passphrase; choose your own");
            }
            let root = init_vault(&backing, &key_dir, &mut pass, force)?;
            pass.zeroize();
            eprintln!();
            eprintln!("Next: pqk-mount unlock --backing {}", backing.display());
            eprintln!("Vault path: {}", root.display());
            Ok(())
        }
        Commands::Status { backing, key } => {
            let root = vault_root(&backing);
            let exists = root.is_dir();
            let mut needs_setup = true;
            let mut demo = false;
            let mut user_setup = false;
            let mut fingerprint = String::new();
            let mut keychain = false;
            if exists {
                match read_config(&backing) {
                    Ok(cfg) => {
                        user_setup = cfg.user_setup;
                        demo = cfg.demo;
                        needs_setup = needs_user_setup(&backing).unwrap_or(true);
                        if try_demo_passphrase(&backing, key.as_deref()) {
                            demo = true;
                            needs_setup = true;
                        }
                        if let Ok(fp) = vault_fingerprint_hex(&backing) {
                            fingerprint = fp.clone();
                            keychain = has_passphrase(&fp);
                        }
                    }
                    Err(_) => needs_setup = true,
                }
            }
            let out = json!({
                "vault_exists": exists,
                "needs_setup": needs_setup,
                "demo": demo,
                "user_setup": user_setup,
                "fingerprint": fingerprint,
                "keychain": keychain,
                "volume_name": VOLUME_NAME,
            });
            println!("{out}");
            Ok(())
        }
        Commands::Setup {
            backing,
            key_dir,
            key,
            passphrase_file,
            old_passphrase_file,
            wipe,
            i_understand_wipe,
            save_keychain,
        } => {
            let mut new_pass = read_passphrase_confirmed(passphrase_file.as_deref())?;
            if new_pass.as_slice() == DEMO_PASSPHRASE.as_bytes() {
                new_pass.zeroize();
                bail!("refusing to set the known demo passphrase; choose your own");
            }

            let root = vault_root(&backing);
            if !root.is_dir() {
                let key_dir = key_dir.unwrap_or_else(default_key_dir);
                let path = init_vault(&backing, &key_dir, &mut new_pass, false)?;
                if save_keychain {
                    let fp = vault_fingerprint_hex(&backing)?;
                    store_passphrase(&fp, &new_pass)?;
                    eprintln!("Passphrase saved to login keychain for Touch ID unlock.");
                }
                new_pass.zeroize();
                eprintln!("Created vault at {}", path.display());
                return Ok(());
            }

            // Prefer safe migrate: rewrap when demo (or provided old) passphrase works.
            let mut old = if let Some(ref of) = old_passphrase_file {
                read_passphrase(Some(of.as_path()))?
            } else if try_demo_passphrase(&backing, key.as_deref()) {
                DEMO_PASSPHRASE.as_bytes().to_vec()
            } else {
                Vec::new()
            };

            if !old.is_empty() {
                change_passphrase(&backing, &old, &new_pass, key.as_deref())?;
                old.zeroize();
                // Ensure flags persisted even on older configs.
                let mut cfg = read_config(&backing)?;
                cfg.user_setup = true;
                cfg.demo = false;
                write_config(&vault_root(&backing), &cfg)?;
                if save_keychain {
                    let fp = vault_fingerprint_hex(&backing)?;
                    store_passphrase(&fp, &new_pass)?;
                    eprintln!("Passphrase saved to login keychain for Touch ID unlock.");
                }
                new_pass.zeroize();
                eprintln!("Setup complete (passphrase rotated; vault ciphertext kept).");
                return Ok(());
            }
            old.zeroize();

            if wipe {
                if !i_understand_wipe {
                    new_pass.zeroize();
                    bail!(
                        "wipe requested but --i-understand-wipe not set. \
                         This deletes PQKVault and creates a new empty vault."
                    );
                }
                let key_dir = key_dir.unwrap_or_else(default_key_dir);
                let path = init_vault(&backing, &key_dir, &mut new_pass, true)?;
                if save_keychain {
                    let fp = vault_fingerprint_hex(&backing)?;
                    store_passphrase(&fp, &new_pass)?;
                    eprintln!("Passphrase saved to login keychain for Touch ID unlock.");
                }
                new_pass.zeroize();
                eprintln!("Setup complete (new empty vault at {}).", path.display());
                return Ok(());
            }

            new_pass.zeroize();
            bail!(
                "cannot migrate: demo passphrase does not unlock this vault. \
                 Re-run with --old-passphrase-file <current> to rotate, or \
                 --wipe --i-understand-wipe to create a new empty vault (data loss)."
            );
        }
        Commands::Unlock {
            backing,
            key,
            passphrase_file,
            mountpoint,
            background,
            foreground: _,
            from_keychain,
            save_keychain,
        } => {
            ensure_fuse_t()?;
            if needs_user_setup(&backing).unwrap_or(true)
                || try_demo_passphrase(&backing, key.as_deref())
            {
                bail!(
                    "first-run setup required: choose your own passphrase with \
                     `pqk-mount setup --backing {}` (or use Unlock PQK Secure.command)",
                    backing.display()
                );
            }

            let mountpoint = mountpoint.unwrap_or_else(default_mountpoint);
            std::fs::create_dir_all(&mountpoint)
                .with_context(|| format!("create mountpoint {}", mountpoint.display()))?;

            let mut temp_pass_path: Option<PathBuf> = None;
            let mut pass_owned: Option<Vec<u8>> = None;

            let passphrase_file = if from_keychain {
                let fp = vault_fingerprint_hex(&backing)?;
                if !has_passphrase(&fp) {
                    bail!(
                        "no keychain item for this vault — unlock with passphrase once and opt in"
                    );
                }
                authenticate_user_presence("Unlock PQK Secure")?;
                let mut pass = load_passphrase(&fp)?;
                let path = write_temp_passphrase_file(&pass)?;
                pass.zeroize();
                temp_pass_path = Some(path.clone());
                Some(path)
            } else if let Some(pf) = passphrase_file {
                Some(pf)
            } else if background {
                bail!("--background requires --passphrase-file or --from-keychain");
            } else {
                None
            };

            if background {
                let Some(pf) = passphrase_file.as_ref() else {
                    bail!("--background requires --passphrase-file or --from-keychain");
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
                if save_keychain {
                    cmd.arg("--save-keychain");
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
                if let Some(tp) = temp_pass_path.take() {
                    let _ = std::fs::remove_file(tp);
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

            let mut pass = if let Some(pf) = passphrase_file.as_ref() {
                read_passphrase(Some(pf.as_path()))?
            } else {
                read_passphrase(None)?
            };
            if let Some(tp) = temp_pass_path.take() {
                let _ = std::fs::remove_file(tp);
            }

            let vault = open_vault(&backing, &pass, key.as_deref())?;
            if save_keychain {
                let fp = hex_lower_fp(&vault.fingerprint);
                store_passphrase(&fp, &pass)?;
                eprintln!("Passphrase saved to login keychain for Touch ID unlock.");
            }
            pass.zeroize();
            if let Some(mut p) = pass_owned.take() {
                p.zeroize();
            }
            run_mount(vault, &mountpoint)
        }
        Commands::KeychainStore {
            backing,
            key: _,
            passphrase_file,
        } => {
            if needs_user_setup(&backing).unwrap_or(true) {
                bail!("complete first-run setup before saving to keychain");
            }
            let mut pass = read_passphrase(passphrase_file.as_deref())?;
            // Verify passphrase unlocks before storing.
            let _vault = open_vault(&backing, &pass, None)?;
            let fp = vault_fingerprint_hex(&backing)?;
            store_passphrase(&fp, &pass)?;
            pass.zeroize();
            eprintln!("Passphrase saved to login keychain.");
            Ok(())
        }
        Commands::KeychainDelete { backing } => {
            let fp = vault_fingerprint_hex(&backing)?;
            delete_passphrase(&fp)?;
            eprintln!("Keychain item removed (if it existed).");
            Ok(())
        }
        Commands::Lock { mountpoint } | Commands::Eject { mountpoint } => {
            let mountpoint = mountpoint.unwrap_or_else(default_mountpoint);
            unmount(&mountpoint)
        }
    }
}

#[cfg(target_os = "macos")]
fn hex_lower_fp(fp: &[u8; 32]) -> String {
    crate::vault::hex_lower(fp)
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
