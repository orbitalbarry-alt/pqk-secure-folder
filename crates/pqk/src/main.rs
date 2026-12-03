//! PQK Secure Folder CLI.

mod exit;
mod passphrase;
mod paths;
mod tree;

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use pqk_crypto::{
    decode_private_blob, encode_private_blob, generate_identity, unwrap_private_blob,
    wrap_private_blob_with_salt_nonce, Argon2Params, DEFAULT_ARGON2_MEMORY_KIB, SALT_LEN,
};
use pqk_format::{
    build_wrapped_key_file, decode_public_key, decode_wrapped_key, encode_public_key,
    encode_wrapped_key, inspect_path, wrapped_key_aad_prefix, DecryptOptions, EncryptOptions,
    ObjectType, PublicKeyFile, DEFAULT_CHUNK_SIZE,
};
use rand::rngs::OsRng;
use rand_core::RngCore;
use zeroize::Zeroize;

use crate::exit::extract_exit_code;
use crate::passphrase::{read_passphrase, read_passphrase_confirmed, PassphraseSource};
use crate::paths::{ensure_parent, refuse_overwrite};
use crate::tree::{decrypt_tree, encrypt_tree};

#[derive(Parser, Debug)]
#[command(
    name = "pqk",
    version,
    about = "PQK Secure Folder — post-quantum hybrid file encryption"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Generate a hybrid ML-KEM-1024 + X25519 identity
    Keygen {
        /// Directory to write name.pqkkey + name.pqkpub
        #[arg(long, default_value = ".")]
        out_dir: PathBuf,
        /// Basename for key files (default: id)
        #[arg(long, default_value = "id")]
        name: String,
        /// Read passphrase from FD (Unix automation)
        #[arg(long)]
        passphrase_fd: Option<i32>,
        /// Read passphrase from a file (portable automation / CI)
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Optional keyfile second factor
        #[arg(long)]
        keyfile: Option<PathBuf>,
        /// Argon2id memory in KiB (default 65536 = 64 MiB)
        #[arg(long, default_value_t = DEFAULT_ARGON2_MEMORY_KIB)]
        argon2_memory_kib: u32,
        /// Overwrite existing key files
        #[arg(long)]
        force: bool,
        /// Optional comment stored in the public key
        #[arg(long, default_value = "")]
        comment: String,
    },
    /// Encrypt a file or directory tree
    Encrypt {
        /// Recipient public key (.pqkpub)
        #[arg(long)]
        recipient: PathBuf,
        /// Input file or directory
        #[arg(long)]
        r#in: PathBuf,
        /// Output file or directory
        #[arg(long)]
        out: PathBuf,
        /// Plaintext bytes per chunk (default 1 MiB)
        #[arg(long, default_value_t = DEFAULT_CHUNK_SIZE)]
        chunk_size: u32,
        /// Overwrite existing outputs
        #[arg(long)]
        force: bool,
    },
    /// Decrypt a file or directory tree
    Decrypt {
        /// Wrapped private key (.pqkkey)
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        passphrase_fd: Option<i32>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long)]
        keyfile: Option<PathBuf>,
        #[arg(long)]
        r#in: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Strict tree mode (default on)
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        strict: bool,
        #[arg(long)]
        force: bool,
    },
    /// Inspect ciphertext or key metadata (no secrets)
    Inspect {
        #[arg(long)]
        r#in: PathBuf,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let code = extract_exit_code(&e);
            eprintln!("error: {e:#}");
            code
        }
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Keygen {
            out_dir,
            name,
            passphrase_fd,
            passphrase_file,
            keyfile,
            argon2_memory_kib,
            force,
            comment,
        } => cmd_keygen(
            &out_dir,
            &name,
            resolve_passphrase_source(passphrase_fd, passphrase_file.as_deref())?,
            keyfile.as_deref(),
            argon2_memory_kib,
            force,
            &comment,
        ),
        Commands::Encrypt {
            recipient,
            r#in,
            out,
            chunk_size,
            force,
        } => cmd_encrypt(&recipient, &r#in, &out, chunk_size, force),
        Commands::Decrypt {
            key,
            passphrase_fd,
            passphrase_file,
            keyfile,
            r#in,
            out,
            strict,
            force,
        } => cmd_decrypt(
            &key,
            resolve_passphrase_source(passphrase_fd, passphrase_file.as_deref())?,
            keyfile.as_deref(),
            &r#in,
            &out,
            strict,
            force,
        ),
        Commands::Inspect { r#in } => cmd_inspect(&r#in),
    }
}

fn resolve_passphrase_source(
    passphrase_fd: Option<i32>,
    passphrase_file: Option<&Path>,
) -> Result<Option<PassphraseSource<'_>>> {
    match (passphrase_fd, passphrase_file) {
        (Some(_), Some(_)) => Err(exit::usage(anyhow::anyhow!(
            "pass --passphrase-fd or --passphrase-file, not both"
        ))),
        (Some(fd), None) => Ok(Some(PassphraseSource::Fd(fd))),
        (None, Some(path)) => Ok(Some(PassphraseSource::File(path))),
        (None, None) => Ok(None),
    }
}

fn cmd_keygen(
    out_dir: &Path,
    name: &str,
    passphrase_source: Option<PassphraseSource<'_>>,
    keyfile: Option<&Path>,
    argon2_memory_kib: u32,
    force: bool,
    comment: &str,
) -> Result<()> {
    fs::create_dir_all(out_dir).context("create out-dir")?;
    let pub_path = out_dir.join(format!("{name}.pqkpub"));
    let key_path = out_dir.join(format!("{name}.pqkkey"));
    refuse_overwrite(&pub_path, force)?;
    refuse_overwrite(&key_path, force)?;

    let mut passphrase = read_passphrase_confirmed(passphrase_source)?;
    let keyfile_bytes = match keyfile {
        Some(p) => Some(fs::read(p).with_context(|| format!("read keyfile {}", p.display()))?),
        None => None,
    };

    let mut kp =
        generate_identity(&mut OsRng, comment.to_string()).map_err(|e| exit::crypto(e.into()))?;
    let fp = kp.public.fingerprint();

    let pub_bytes = encode_public_key(&PublicKeyFile {
        identity: kp.public.clone(),
    })
    .map_err(exit::from_format)?;
    fs::write(&pub_path, &pub_bytes).with_context(|| format!("write {}", pub_path.display()))?;

    let params = Argon2Params {
        memory_kib: argon2_memory_kib,
        ..Argon2Params::default()
    };
    let mut private_blob = encode_private_blob(&kp.private);

    let mut salt = vec![0u8; SALT_LEN];
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);

    let provisional =
        build_wrapped_key_file(0, params.clone(), salt.clone(), nonce, Vec::new(), fp);
    let aad = wrapped_key_aad_prefix(&provisional);
    let ciphertext = wrap_private_blob_with_salt_nonce(
        &passphrase,
        keyfile_bytes.as_deref(),
        &params,
        &salt,
        &nonce,
        &private_blob,
        &aad,
    )
    .map_err(|e| exit::crypto(e.into()))?;

    private_blob.zeroize();
    kp.private.dk_kem.zeroize();
    kp.private.sk_x.zeroize();
    passphrase.zeroize();

    let wrapped = build_wrapped_key_file(0, params, salt, nonce, ciphertext, fp);
    debug_assert_eq!(wrapped_key_aad_prefix(&wrapped), aad);
    let key_bytes = encode_wrapped_key(&wrapped).map_err(exit::from_format)?;
    fs::write(&key_path, key_bytes).with_context(|| format!("write {}", key_path.display()))?;

    eprintln!("wrote {} and {}", pub_path.display(), key_path.display());
    eprintln!("fingerprint: {}", hex_lower(&fp));
    eprintln!("Back up the .pqkkey and passphrase separately from encrypted USB data. See README.");
    Ok(())
}

fn cmd_encrypt(
    recipient: &Path,
    input: &Path,
    output: &Path,
    chunk_size: u32,
    force: bool,
) -> Result<()> {
    let pub_bytes =
        fs::read(recipient).with_context(|| format!("read recipient {}", recipient.display()))?;
    let recipient = decode_public_key(&pub_bytes).map_err(exit::from_format)?;

    if input.is_dir() {
        encrypt_tree(
            &mut OsRng,
            &recipient.identity,
            input,
            output,
            chunk_size,
            force,
        )?;
        return Ok(());
    }
    if !input.is_file() {
        return Err(exit::usage(anyhow::anyhow!(
            "input must be a file or directory: {}",
            input.display()
        )));
    }

    refuse_overwrite(output, force)?;
    ensure_parent(output)?;

    let path_aad = input
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();

    let plaintext_len = fs::metadata(input)
        .with_context(|| format!("stat {}", input.display()))?
        .len();
    let mut infile = File::open(input).with_context(|| format!("open {}", input.display()))?;
    let mut outfile =
        File::create(output).with_context(|| format!("create {}", output.display()))?;
    let opts = EncryptOptions {
        object_type: ObjectType::CipherFile,
        chunk_size,
        path_aad,
    };
    pqk_format::encrypt_reader_to_writer(
        &mut OsRng,
        &recipient.identity,
        &mut infile,
        &mut outfile,
        plaintext_len,
        &opts,
    )
    .map_err(exit::from_format)?;
    eprintln!("encrypted {} -> {}", input.display(), output.display());
    Ok(())
}

fn load_private(
    key_path: &Path,
    passphrase_source: Option<PassphraseSource<'_>>,
    keyfile: Option<&Path>,
) -> Result<(pqk_crypto::PrivateIdentity, [u8; 32])> {
    let bytes = fs::read(key_path).with_context(|| format!("read key {}", key_path.display()))?;
    let (wrapped, aad) = decode_wrapped_key(&bytes).map_err(exit::from_format)?;
    let mut passphrase = read_passphrase(passphrase_source)?;
    let keyfile_bytes = match keyfile {
        Some(p) => Some(fs::read(p).with_context(|| format!("read keyfile {}", p.display()))?),
        None => None,
    };
    let blob = match unwrap_private_blob(
        &passphrase,
        keyfile_bytes.as_deref(),
        &wrapped.params,
        &wrapped.salt,
        &wrapped.wrap_nonce,
        &wrapped.ciphertext,
        &aad,
    ) {
        Ok(b) => b,
        Err(e) => {
            passphrase.zeroize();
            return Err(exit::crypto(e.into()));
        }
    };
    passphrase.zeroize();
    let private = decode_private_blob(&blob).map_err(|e| exit::crypto(e.into()))?;
    Ok((private, wrapped.fingerprint))
}

fn cmd_decrypt(
    key: &Path,
    passphrase_source: Option<PassphraseSource<'_>>,
    keyfile: Option<&Path>,
    input: &Path,
    output: &Path,
    strict: bool,
    force: bool,
) -> Result<()> {
    let (private, fingerprint) = load_private(key, passphrase_source, keyfile)?;

    if input.is_dir() {
        decrypt_tree(&private, &fingerprint, input, output, strict, force)?;
        return Ok(());
    }

    if is_tree_package(input)? {
        let tree_dir = input
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        decrypt_tree(&private, &fingerprint, &tree_dir, output, strict, force)?;
        return Ok(());
    }

    if !input.is_file() {
        return Err(exit::usage(anyhow::anyhow!(
            "input must be a file or directory: {}",
            input.display()
        )));
    }

    refuse_overwrite(output, force)?;
    ensure_parent(output)?;
    let mut infile = File::open(input).with_context(|| format!("open {}", input.display()))?;
    let mut outfile =
        File::create(output).with_context(|| format!("create {}", output.display()))?;
    pqk_format::decrypt_reader_to_writer(
        &private,
        &fingerprint,
        &mut infile,
        &mut outfile,
        &DecryptOptions::default(),
    )
    .map_err(exit::from_format)?;
    eprintln!("decrypted {} -> {}", input.display(), output.display());
    Ok(())
}

fn is_tree_package(path: &Path) -> Result<bool> {
    if !path.is_file() {
        return Ok(false);
    }
    match inspect_path(path) {
        Ok(info) => Ok(info.object_type == ObjectType::CipherTree),
        Err(_) => Ok(false),
    }
}

fn cmd_inspect(input: &Path) -> Result<()> {
    if let Ok(bytes) = fs::read(input) {
        if bytes.starts_with(b"PQKPub00") {
            let pk = decode_public_key(&bytes).map_err(exit::from_format)?;
            println!("kind: public key");
            println!("format_version: 0");
            println!("comment: {}", pk.identity.comment);
            println!("fingerprint: {}", hex_lower(&pk.identity.fingerprint()));
            return Ok(());
        }
        if bytes.starts_with(b"PQKKey00") {
            let (wk, _) = decode_wrapped_key(&bytes).map_err(exit::from_format)?;
            println!("kind: wrapped private key");
            println!("format_version: 0");
            println!(
                "argon2id: memory_kib={} t={} p={}",
                wk.params.memory_kib, wk.params.iterations, wk.params.parallelism
            );
            println!("fingerprint: {}", hex_lower(&wk.fingerprint));
            return Ok(());
        }
    }

    let info = inspect_path(input).map_err(exit::from_format)?;
    let kind = match info.object_type {
        ObjectType::CipherFile => "cipher file",
        ObjectType::CipherTree => "cipher tree package",
        ObjectType::PublicKey => "public key",
        ObjectType::WrappedKey => "wrapped key",
    };
    println!("kind: {kind}");
    println!("format_version: {}", info.format_version);
    println!("flags: 0x{:02x}", info.flags);
    println!("kem/ecdh/aead/kdf: ML-KEM-1024 / X25519 / ChaCha20-Poly1305 / HKDF-SHA-256");
    println!(
        "recipient_fingerprint: {}",
        hex_lower(&info.recipient_fingerprint)
    );
    println!("chunk_size: {}", info.chunk_size);
    println!("plaintext_len: {}", info.plaintext_len);
    println!("path_aad: {}", info.path_aad);
    println!(
        "header_fingerprint: {}",
        hex_lower(&info.header_fingerprint)
    );
    let _ = io::stdout().flush();
    Ok(())
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
