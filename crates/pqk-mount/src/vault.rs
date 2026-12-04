//! PQKVault layout: opaque object store + encrypted path map.

use std::fs::{self, File};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use pqk_crypto::{
    decode_private_blob, encode_private_blob, generate_identity, unwrap_private_blob,
    wrap_private_blob_with_salt_nonce, Argon2Params, PrivateIdentity, PublicIdentity,
    DEFAULT_ARGON2_MEMORY_KIB, SALT_LEN,
};
use pqk_format::{
    build_wrapped_key_file, decode_public_key, decode_wrapped_key, decrypt_reader_to_writer,
    encode_public_key, encode_wrapped_key, encrypt_reader_to_writer, wrapped_key_aad_prefix,
    DecryptOptions, EncryptOptions, ObjectType, PublicKeyFile, DEFAULT_CHUNK_SIZE,
};
use rand::rngs::OsRng;
use rand_core::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub const VAULT_DIR_NAME: &str = ".PQKVault";
/// Legacy un-dotted name (pre–single-app packaging). Still opened if present.
pub const VAULT_DIR_NAME_LEGACY: &str = "PQKVault";
pub const VOLUME_NAME: &str = "PQK Secure";
const MAP_AAD: &str = "pqk-vault-map-v0";
const OBJECT_ID_LEN: usize = 16;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultConfig {
    pub version: u32,
    pub volume_name: String,
    /// Absolute or home-relative path where `.pqkkey` lives (prefer off-stick).
    pub key_path: String,
    pub pub_name: String,
    /// Set true after the user chooses their own passphrase (not the smoke demo).
    #[serde(default)]
    pub user_setup: bool,
    /// True while the vault still uses the known smoke/demo passphrase.
    #[serde(default)]
    pub demo: bool,
}

/// Passphrase used by automated smoke tests. First-run setup replaces it.
pub const DEMO_PASSPHRASE: &str = "smoke-test-passphrase";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    File,
    Dir,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MapEntry {
    pub path: String,
    pub kind: EntryKind,
    /// Hex object id for files; empty for directories.
    #[serde(default)]
    pub object: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub mode: u32,
    #[serde(default)]
    pub mtime: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct PathMap {
    pub version: u16,
    pub entries: Vec<MapEntry>,
}

pub struct OpenVault {
    pub root: PathBuf,
    #[allow(dead_code)]
    pub config: VaultConfig,
    pub public: PublicIdentity,
    pub private: PrivateIdentity,
    pub fingerprint: [u8; 32],
    pub map: PathMap,
}

pub fn vault_root(backing: &Path) -> PathBuf {
    let hidden = backing.join(VAULT_DIR_NAME);
    let legacy = backing.join(VAULT_DIR_NAME_LEGACY);
    if hidden.is_dir() {
        hidden
    } else if legacy.is_dir() {
        legacy
    } else {
        // New vaults are created as a Finder-hidden dot directory.
        hidden
    }
}

pub fn default_key_dir() -> PathBuf {
    dirs_home()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".pqk")
        .join("keys")
}

fn dirs_home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

/// Initialize a new vault under `backing/PQKVault`.
///
/// Wrapped key is written to `key_dir` (default `~/.pqk/keys`), **not** onto the stick
/// unless the caller points `--key-dir` at the USB.
pub fn init_vault(
    backing: &Path,
    key_dir: &Path,
    passphrase: &mut [u8],
    force: bool,
) -> Result<PathBuf> {
    let root = vault_root(backing);
    if root.exists() && !force {
        bail!(
            "vault already exists at {} (pass --force to recreate)",
            root.display()
        );
    }
    if root.exists() && force {
        fs::remove_dir_all(&root).context("remove existing vault")?;
    }

    fs::create_dir_all(&root).context("create PQKVault")?;
    fs::create_dir_all(root.join("objects")).context("create objects/")?;
    fs::create_dir_all(key_dir).context("create key dir")?;

    let mut kp = generate_identity(&mut OsRng, "pqk-mount vault")
        .map_err(|e| anyhow::anyhow!("keygen: {e}"))?;
    let fp = kp.public.fingerprint();
    let fp_hex = hex_lower(&fp);
    let public = kp.public.clone();

    let pub_path = root.join("id.pqkpub");
    let pub_bytes = encode_public_key(&PublicKeyFile {
        identity: public.clone(),
    })
    .map_err(|e| anyhow::anyhow!("encode pub: {e}"))?;
    fs::write(&pub_path, pub_bytes).context("write id.pqkpub")?;

    let key_path = key_dir.join(format!("vault-{fp_hex}.pqkkey"));
    write_wrapped_key(&key_path, &kp.private, &fp, passphrase)?;
    kp.private.dk_kem.zeroize();
    kp.private.sk_x.zeroize();

    let config = VaultConfig {
        version: 0,
        volume_name: VOLUME_NAME.to_string(),
        key_path: key_path.display().to_string(),
        pub_name: "id.pqkpub".to_string(),
        user_setup: true,
        demo: false,
    };
    write_config(&root, &config)?;

    fs::write(
        root.join("README.txt"),
        concat!(
            "PQKVault — opaque encrypted store for the PQK Secure volume.\n",
            "Do not drop plaintext files here. Unlock with: pqk-mount unlock\n",
            "The wrapped private key (.pqkkey) is stored off this stick by default\n",
            "(see vault.cfg.json key_path). Keep passphrase + .pqkkey backed up separately.\n"
        ),
    )?;

    let private = load_private_from_path(&key_path, passphrase)?;
    let mut open = open_vault_with_identity(&root, config, public, private)?;
    open.map = PathMap {
        version: 0,
        entries: vec![],
    };
    flush_map(&mut open)?;

    eprintln!("Initialized vault at {}", root.display());
    eprintln!("Public key:  {}", pub_path.display());
    eprintln!(
        "Private key: {}  (keep off the USB when possible)",
        key_path.display()
    );
    eprintln!("Fingerprint: {fp_hex}");
    Ok(root)
}

fn write_wrapped_key(
    key_path: &Path,
    private: &PrivateIdentity,
    fp: &[u8; 32],
    passphrase: &[u8],
) -> Result<()> {
    let params = Argon2Params {
        memory_kib: DEFAULT_ARGON2_MEMORY_KIB,
        ..Argon2Params::default()
    };
    let mut private_blob = encode_private_blob(private);
    let mut salt = vec![0u8; SALT_LEN];
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let provisional =
        build_wrapped_key_file(0, params.clone(), salt.clone(), nonce, Vec::new(), *fp);
    let aad = wrapped_key_aad_prefix(&provisional);
    let ciphertext = wrap_private_blob_with_salt_nonce(
        passphrase,
        None,
        &params,
        &salt,
        &nonce,
        &private_blob,
        &aad,
    )
    .map_err(|e| anyhow::anyhow!("wrap key: {e}"))?;
    private_blob.zeroize();
    let wrapped = build_wrapped_key_file(0, params, salt, nonce, ciphertext, *fp);
    let bytes = encode_wrapped_key(&wrapped).map_err(|e| anyhow::anyhow!("encode key: {e}"))?;
    fs::write(key_path, bytes).with_context(|| format!("write {}", key_path.display()))?;
    Ok(())
}

fn load_private_from_path(key_path: &Path, passphrase: &[u8]) -> Result<PrivateIdentity> {
    let bytes = fs::read(key_path).with_context(|| format!("read {}", key_path.display()))?;
    let (wrapped, aad) =
        decode_wrapped_key(&bytes).map_err(|e| anyhow::anyhow!("decode key: {e}"))?;
    let blob = unwrap_private_blob(
        passphrase,
        None,
        &wrapped.params,
        &wrapped.salt,
        &wrapped.wrap_nonce,
        &wrapped.ciphertext,
        &aad,
    )
    .map_err(|_| anyhow::anyhow!("wrong passphrase or corrupt key"))?;
    decode_private_blob(&blob).map_err(|e| anyhow::anyhow!("private blob: {e}"))
}

pub fn read_config(backing: &Path) -> Result<VaultConfig> {
    let root = vault_root(backing);
    let cfg_bytes = fs::read(root.join("vault.cfg.json")).context("read vault.cfg.json")?;
    Ok(serde_json::from_slice(&cfg_bytes)?)
}

pub fn write_config(root: &Path, config: &VaultConfig) -> Result<()> {
    let mut json = serde_json::to_vec_pretty(config)?;
    json.push(b'\n');
    fs::write(root.join("vault.cfg.json"), json).context("write vault.cfg.json")?;
    Ok(())
}

pub fn vault_fingerprint_hex(backing: &Path) -> Result<String> {
    let root = vault_root(backing);
    let config = read_config(backing)?;
    let pub_bytes = fs::read(root.join(&config.pub_name)).context("read public key")?;
    let public = decode_public_key(&pub_bytes)
        .map_err(|e| anyhow::anyhow!("decode pub: {e}"))?
        .identity;
    Ok(hex_lower(&public.fingerprint()))
}

pub fn key_path_for(backing: &Path, key_override: Option<&Path>) -> Result<PathBuf> {
    if let Some(k) = key_override {
        return Ok(k.to_path_buf());
    }
    let config = read_config(backing)?;
    Ok(expand_path(&config.key_path))
}

/// Rewrap the existing private key with a new passphrase (keeps vault ciphertext).
pub fn change_passphrase(
    backing: &Path,
    old_passphrase: &[u8],
    new_passphrase: &[u8],
    key_override: Option<&Path>,
) -> Result<()> {
    if new_passphrase.is_empty() {
        bail!("new passphrase must not be empty");
    }
    if new_passphrase == DEMO_PASSPHRASE.as_bytes() {
        bail!("refusing to set the known demo passphrase; choose your own");
    }
    let root = vault_root(backing);
    let mut config = read_config(backing)?;
    let pub_bytes = fs::read(root.join(&config.pub_name)).context("read public key")?;
    let public = decode_public_key(&pub_bytes)
        .map_err(|e| anyhow::anyhow!("decode pub: {e}"))?
        .identity;
    let fp = public.fingerprint();
    let key_path = key_override
        .map(PathBuf::from)
        .unwrap_or_else(|| expand_path(&config.key_path));
    let private = load_private_from_path(&key_path, old_passphrase)?;
    write_wrapped_key(&key_path, &private, &fp, new_passphrase)?;
    config.user_setup = true;
    config.demo = false;
    write_config(&root, &config)?;
    eprintln!(
        "Passphrase updated for vault fingerprint {}",
        hex_lower(&fp)
    );
    eprintln!("Key file: {}", key_path.display());
    Ok(())
}

/// Whether first-run setup is still required (demo vault or never user-configured).
pub fn needs_user_setup(backing: &Path) -> Result<bool> {
    let root = vault_root(backing);
    if !root.is_dir() {
        return Ok(true);
    }
    let config = read_config(backing)?;
    if config.user_setup && !config.demo {
        return Ok(false);
    }
    if config.demo || !config.user_setup {
        return Ok(true);
    }
    Ok(false)
}

/// Try the known demo passphrase; used only to migrate away from smoke vaults.
pub fn try_demo_passphrase(backing: &Path, key_override: Option<&Path>) -> bool {
    let Ok(key_path) = key_path_for(backing, key_override) else {
        return false;
    };
    load_private_from_path(&key_path, DEMO_PASSPHRASE.as_bytes()).is_ok()
}

pub fn open_vault(
    backing: &Path,
    passphrase: &[u8],
    key_override: Option<&Path>,
) -> Result<OpenVault> {
    let root = vault_root(backing);
    if !root.is_dir() {
        bail!(
            "no PQKVault at {} — run `pqk-mount init` first",
            root.display()
        );
    }
    let config = read_config(backing)?;
    let pub_bytes = fs::read(root.join(&config.pub_name)).context("read public key")?;
    let public = decode_public_key(&pub_bytes)
        .map_err(|e| anyhow::anyhow!("decode pub: {e}"))?
        .identity;
    let key_path = key_override
        .map(PathBuf::from)
        .unwrap_or_else(|| expand_path(&config.key_path));
    let private = load_private_from_path(&key_path, passphrase)?;
    open_vault_with_identity(&root, config, public, private)
}

fn open_vault_with_identity(
    root: &Path,
    config: VaultConfig,
    public: PublicIdentity,
    private: PrivateIdentity,
) -> Result<OpenVault> {
    let fingerprint = public.fingerprint();
    let mut open = OpenVault {
        root: root.to_path_buf(),
        config,
        public,
        private,
        fingerprint,
        map: PathMap::default(),
    };
    open.map = load_map(&open)?;
    Ok(open)
}

fn expand_path(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Some(home) = dirs_home() {
            return home.join(rest);
        }
    }
    PathBuf::from(p)
}

fn load_map(vault: &OpenVault) -> Result<PathMap> {
    let map_path = vault.root.join("map.pqk");
    if !map_path.exists() {
        return Ok(PathMap {
            version: 0,
            entries: vec![],
        });
    }
    let mut infile = File::open(&map_path).context("open map.pqk")?;
    let mut out = Vec::new();
    decrypt_reader_to_writer(
        &vault.private,
        &vault.fingerprint,
        &mut infile,
        &mut out,
        &DecryptOptions {
            expect_object: Some(ObjectType::CipherFile),
        },
    )
    .map_err(|e| anyhow::anyhow!("decrypt map: {e}"))?;
    let map: PathMap = serde_json::from_slice(&out).context("parse path map JSON")?;
    Ok(map)
}

pub fn flush_map(vault: &mut OpenVault) -> Result<()> {
    let json = serde_json::to_vec_pretty(&vault.map)?;
    let mut reader = Cursor::new(json);
    let tmp = vault.root.join("map.pqk.tmp");
    let mut outfile = File::create(&tmp).context("create map.tmp")?;
    let opts = EncryptOptions {
        object_type: ObjectType::CipherFile,
        chunk_size: DEFAULT_CHUNK_SIZE,
        path_aad: MAP_AAD.to_string(),
    };
    let len = reader.get_ref().len() as u64;
    encrypt_reader_to_writer(
        &mut OsRng,
        &vault.public,
        &mut reader,
        &mut outfile,
        len,
        &opts,
    )
    .map_err(|e| anyhow::anyhow!("encrypt map: {e}"))?;
    outfile.sync_all()?;
    drop(outfile);
    fs::rename(&tmp, vault.root.join("map.pqk")).context("replace map.pqk")?;
    Ok(())
}

pub fn object_path(vault: &OpenVault, object_hex: &str) -> PathBuf {
    vault.root.join("objects").join(format!("{object_hex}.pqk"))
}

pub fn new_object_id() -> String {
    let mut id = [0u8; OBJECT_ID_LEN];
    OsRng.fill_bytes(&mut id);
    hex_lower(&id)
}

pub fn encrypt_file_bytes(vault: &OpenVault, path_aad: &str, data: &[u8]) -> Result<Vec<u8>> {
    let mut reader = Cursor::new(data);
    let mut out = Vec::new();
    let opts = EncryptOptions {
        object_type: ObjectType::CipherFile,
        chunk_size: DEFAULT_CHUNK_SIZE,
        path_aad: path_aad.to_string(),
    };
    encrypt_reader_to_writer(
        &mut OsRng,
        &vault.public,
        &mut reader,
        &mut out,
        data.len() as u64,
        &opts,
    )
    .map_err(|e| anyhow::anyhow!("encrypt object: {e}"))?;
    Ok(out)
}

pub fn decrypt_object_file(vault: &OpenVault, object_hex: &str) -> Result<Vec<u8>> {
    let path = object_path(vault, object_hex);
    let mut infile = File::open(&path).with_context(|| format!("open {}", path.display()))?;
    let mut out = Vec::new();
    decrypt_reader_to_writer(
        &vault.private,
        &vault.fingerprint,
        &mut infile,
        &mut out,
        &DecryptOptions {
            expect_object: Some(ObjectType::CipherFile),
        },
    )
    .map_err(|e| anyhow::anyhow!("decrypt object: {e}"))?;
    Ok(out)
}

pub fn write_object(vault: &OpenVault, object_hex: &str, ciphertext: &[u8]) -> Result<()> {
    let path = object_path(vault, object_hex);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("pqk.tmp");
    {
        let mut f = File::create(&tmp)?;
        f.write_all(ciphertext)?;
        f.sync_all()?;
    }
    fs::rename(tmp, path)?;
    Ok(())
}

pub fn remove_object(vault: &OpenVault, object_hex: &str) -> Result<()> {
    let path = object_path(vault, object_hex);
    if path.exists() {
        fs::remove_file(path)?;
    }
    Ok(())
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}
