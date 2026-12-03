# PQK Secure Folder

Portable, post-quantum hybrid file encryption for sensitive data on USB/external drives.

**Suite (format v0):** ML-KEM-1024 + X25519 → HKDF-SHA-256 · ChaCha20-Poly1305 · Argon2id key wrap  
**No AES** anywhere in the intended stack (`cargo tree -i aes` / `cargo deny` bans).

## Build

Requires Rust 1.100+ (see `rust-toolchain.toml`).

```bash
cargo build --release -p pqk
./target/release/pqk --help
```

## Quick start

```bash
# Generate identity (writes id.pqkpub + id.pqkkey)
printf 'test-passphrase\n' > /tmp/pqk-pass
pqk keygen --out-dir ./keys --name id --passphrase-fd 3 3</tmp/pqk-pass

# Encrypt a file
pqk encrypt --recipient ./keys/id.pqkpub --in secret.txt --out secret.txt.pqk

# Encrypt a directory tree (per-file .pqk + __pqk_tree__.pqk manifest)
pqk encrypt --recipient ./keys/id.pqkpub --in ./photos --out ./photos-pqk

# Decrypt
pqk decrypt --key ./keys/id.pqkkey --passphrase-fd 3 --in secret.txt.pqk --out secret-out.txt 3</tmp/pqk-pass
pqk decrypt --key ./keys/id.pqkkey --passphrase-fd 3 --in ./photos-pqk --out ./photos-out 3</tmp/pqk-pass

# Inspect (no secrets)
pqk inspect --in secret.txt.pqk
```

## Workspace crates

| Crate | Role |
|-------|------|
| `pqk` | CLI (`keygen`, `encrypt`, `decrypt`, `inspect`) |
| `pqk-crypto` | Hybrid KEM, HKDF, AEAD, Argon2id wrap, zeroize |
| `pqk-format` | Magic/`PQKFldr0` framing, AAD, streaming, tree manifest |

Design docs (Project store): architecture format v0, requirements, project context.

## Backup & recovery (no escrow)

Lock-out is permanent without passphrase + wrapped key (+ optional keyfile). Recommended:

1. After `keygen`, copy `*.pqkkey` (and optionally `*.pqkpub`) to **at least two** offline locations **separate** from the USB ciphertext.
2. Store the **passphrase** separately from both the USB data and the `.pqkkey` backup.
3. If using `--keyfile`, back it up with the same care as the passphrase.
4. Periodically decrypt a small canary file with the backup material.
5. **Never** store raw unwrapped private keys next to ciphertext on the USB.

## Security notes

- Threat model: physical access to the drive + harvest-now/decrypt-later. Host compromise at decrypt time is out of scope for v1.
- Symlinks are refused by default during tree encrypt.
- Overwrite requires `--force`.
- Format version / algorithm IDs are fail-closed.
- Encrypt/decrypt stream with **chunk-sized buffers** only (default 1 MiB). Format v0 still stores `plaintext_len` in the header; file size comes from metadata (or seek) so the whole plaintext is never buffered.

## Tests

```bash
cargo test --workspace
```

Includes hybrid KDF vectors, AEAD/wrap round-trips, empty + multi-chunk / large-file streaming round-trips, and CLI e2e coverage.

## License

MIT OR Apache-2.0
