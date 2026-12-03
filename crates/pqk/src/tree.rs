//! Directory tree encrypt/decrypt with encrypted manifest.

use std::fs::{self, File};
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use pqk_crypto::{PrivateIdentity, PublicIdentity};
use pqk_format::{
    decode_manifest, encode_manifest, inspect_path, DecryptOptions, EncryptOptions, Manifest,
    ManifestEntry, ObjectType, TREE_MANIFEST_NAME,
};
use rand_core::CryptoRngCore;
use sha2::{Digest, Sha256};

use crate::exit;
use crate::paths::{ensure_parent, refuse_overwrite, relative_from_root, validate_relative_path};

/// Collect regular files under `root` in deterministic order (depth-first, lexicographic UTF-8).
fn collect_files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    walk(root, root, &mut files)?;
    files.sort_by(|a, b| {
        let ra = relative_from_root(root, a).unwrap_or_default();
        let rb = relative_from_root(root, b).unwrap_or_default();
        ra.cmp(&rb)
    });
    Ok(files)
}

fn walk(_root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("read_dir {}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("read_dir entry {}", dir.display()))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let ft = entry
            .file_type()
            .with_context(|| format!("file_type {}", path.display()))?;
        if ft.is_symlink() {
            return Err(exit::usage(anyhow::anyhow!(
                "refusing symlink {} (secure default)",
                path.display()
            )));
        }
        if ft.is_dir() {
            walk(_root, &path, out)?;
        } else if ft.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

/// Reader adapter that updates a SHA-256 hasher as bytes are pulled for encryption.
struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

/// Writer adapter that updates a SHA-256 hasher as plaintext is decrypted out.
struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub fn encrypt_tree(
    rng: &mut impl CryptoRngCore,
    recipient: &PublicIdentity,
    input_dir: &Path,
    output_dir: &Path,
    chunk_size: u32,
    force: bool,
) -> Result<()> {
    fs::create_dir_all(output_dir)
        .with_context(|| format!("create output dir {}", output_dir.display()))?;

    let files = collect_files(input_dir)?;
    if files.is_empty() {
        return Err(exit::usage(anyhow::anyhow!(
            "no files to encrypt under {}",
            input_dir.display()
        )));
    }

    let mut entries = Vec::new();
    let total = files.len();
    for (i, file) in files.iter().enumerate() {
        let rel = relative_from_root(input_dir, file)?;
        validate_relative_path(&rel)?;
        let out_path = output_dir.join(format!("{rel}.pqk"));
        refuse_overwrite(&out_path, force)?;
        ensure_parent(&out_path)?;

        let file_size = fs::metadata(file)
            .with_context(|| format!("stat {}", file.display()))?
            .len();
        let infile = File::open(file).with_context(|| format!("open {}", file.display()))?;
        let mut hashing = HashingReader {
            inner: infile,
            hasher: Sha256::new(),
        };

        let mut outfile =
            File::create(&out_path).with_context(|| format!("create {}", out_path.display()))?;
        let opts = EncryptOptions {
            object_type: ObjectType::CipherFile,
            chunk_size,
            path_aad: rel.clone(),
        };
        let hdr_fp = pqk_format::encrypt_reader_to_writer(
            rng,
            recipient,
            &mut hashing,
            &mut outfile,
            file_size,
            &opts,
        )
        .map_err(exit::from_format)?;

        let digest = hashing.hasher.finalize();
        let mut content_hash = [0u8; 32];
        content_hash.copy_from_slice(&digest);

        entries.push(ManifestEntry {
            path: rel,
            file_size,
            content_hash,
            member_header_fingerprint: hdr_fp,
        });
        eprintln!("encrypted [{}/{}] {}", i + 1, total, file.display());
    }

    let manifest = Manifest { entries };
    let manifest_bytes = encode_manifest(&manifest).map_err(exit::from_format)?;
    let manifest_out = output_dir.join(TREE_MANIFEST_NAME);
    refuse_overwrite(&manifest_out, force)?;
    let mut mf = File::create(&manifest_out)
        .with_context(|| format!("create {}", manifest_out.display()))?;
    let opts = EncryptOptions {
        object_type: ObjectType::CipherTree,
        chunk_size,
        path_aad: TREE_MANIFEST_NAME.to_string(),
    };
    // Manifests are typically small; Cursor + known length still streams by chunk.
    let manifest_len = manifest_bytes.len() as u64;
    pqk_format::encrypt_reader_to_writer(
        rng,
        recipient,
        &mut Cursor::new(manifest_bytes),
        &mut mf,
        manifest_len,
        &opts,
    )
    .map_err(exit::from_format)?;
    eprintln!("wrote tree package {}", manifest_out.display());
    Ok(())
}

pub fn decrypt_tree(
    identity: &PrivateIdentity,
    fingerprint: &[u8; 32],
    input_dir: &Path,
    output_dir: &Path,
    strict: bool,
    force: bool,
) -> Result<()> {
    let manifest_path = input_dir.join(TREE_MANIFEST_NAME);
    if !manifest_path.is_file() {
        return Err(exit::usage(anyhow::anyhow!(
            "missing tree package {} — is --in a PQK tree directory?",
            manifest_path.display()
        )));
    }

    let mut mf =
        File::open(&manifest_path).with_context(|| format!("open {}", manifest_path.display()))?;
    let mut manifest_pt = Vec::new();
    pqk_format::decrypt_reader_to_writer(
        identity,
        fingerprint,
        &mut mf,
        &mut manifest_pt,
        &DecryptOptions {
            expect_object: Some(ObjectType::CipherTree),
        },
    )
    .map_err(exit::from_format)?;
    let manifest = decode_manifest(&manifest_pt).map_err(exit::from_format)?;

    fs::create_dir_all(output_dir).with_context(|| format!("create {}", output_dir.display()))?;

    let mut expected_members: Vec<PathBuf> = Vec::new();
    let total = manifest.entries.len();
    for (i, entry) in manifest.entries.iter().enumerate() {
        let rel = validate_relative_path(&entry.path)?;
        let member_path = input_dir.join(format!("{rel}.pqk"));
        expected_members.push(member_path.clone());
        if !member_path.is_file() {
            return Err(exit::crypto(anyhow::anyhow!(
                "missing member ciphertext {}",
                member_path.display()
            )));
        }

        // Verify header fingerprint before full decrypt.
        let info = inspect_path(&member_path).map_err(exit::from_format)?;
        if info.header_fingerprint != entry.member_header_fingerprint {
            return Err(exit::crypto(anyhow::anyhow!(
                "header fingerprint mismatch for {rel}"
            )));
        }

        let out_path = output_dir.join(&rel);
        refuse_overwrite(&out_path, force)?;
        ensure_parent(&out_path)?;

        let mut infile =
            File::open(&member_path).with_context(|| format!("open {}", member_path.display()))?;
        let outfile =
            File::create(&out_path).with_context(|| format!("create {}", out_path.display()))?;
        let mut hashing = HashingWriter {
            inner: outfile,
            hasher: Sha256::new(),
        };
        let (header, _) = pqk_format::decrypt_reader_to_writer(
            identity,
            fingerprint,
            &mut infile,
            &mut hashing,
            &DecryptOptions {
                expect_object: Some(ObjectType::CipherFile),
            },
        )
        .map_err(exit::from_format)?;
        if header.plaintext_len != entry.file_size {
            return Err(exit::crypto(anyhow::anyhow!(
                "size mismatch for {rel}: got {} expected {}",
                header.plaintext_len,
                entry.file_size
            )));
        }
        let digest = hashing.hasher.finalize();
        if digest.as_slice() != entry.content_hash {
            return Err(exit::crypto(anyhow::anyhow!(
                "content hash mismatch for {rel}"
            )));
        }
        eprintln!("decrypted [{}/{}] {rel}", i + 1, total);
    }

    if strict {
        // Fail on unexpected .pqk files (other than the manifest).
        let mut extras = Vec::new();
        collect_pqk_files(input_dir, &mut extras)?;
        for p in extras {
            if p == manifest_path {
                continue;
            }
            if !expected_members.iter().any(|e| e == &p) {
                return Err(exit::crypto(anyhow::anyhow!(
                    "unexpected ciphertext in tree (strict): {}",
                    p.display()
                )));
            }
        }
    }

    Ok(())
}

fn collect_pqk_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("read_dir {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            collect_pqk_files(&path, out)?;
        } else if ft.is_file() && path.extension().and_then(|s| s.to_str()) == Some("pqk") {
            out.push(path);
        }
    }
    Ok(())
}
