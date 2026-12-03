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
pqk keygen --out-dir ./keys --name id --passphrase-file /tmp/pqk-pass
# (Unix automation can instead use --passphrase-fd 3 3</tmp/pqk-pass)

# Encrypt a file
pqk encrypt --recipient ./keys/id.pqkpub --in secret.txt --out secret.txt.pqk

# Encrypt a directory tree (per-file .pqk + __pqk_tree__.pqk manifest)
pqk encrypt --recipient ./keys/id.pqkpub --in ./photos --out ./photos-pqk

# Decrypt
pqk decrypt --key ./keys/id.pqkkey --passphrase-file /tmp/pqk-pass --in secret.txt.pqk --out secret-out.txt
pqk decrypt --key ./keys/id.pqkkey --passphrase-file /tmp/pqk-pass --in ./photos-pqk --out ./photos-out

# Inspect (no secrets)
pqk inspect --in secret.txt.pqk
```

## Workspace crates

| Crate | Role |
|-------|------|
| `pqk` | CLI (`keygen`, `encrypt`, `decrypt`, `inspect`) |
| `pqk-crypto` | Hybrid KEM, HKDF, AEAD, Argon2id wrap, zeroize |
| `pqk-format` | Magic/`PQKFldr0` framing, AAD, streaming, tree manifest |
| `pqk-mount` | macOS **PQK Secure** FUSE volume via **fuse-t** (prototype) |

Design docs (Project store): architecture format v0, requirements, project context.

## PQK Secure mount (macOS prototype)

Encrypt-on-write volume backed by an opaque `PQKVault/` on a USB stick or test directory. Requires [fuse-t](https://www.fuse-t.org/) (`brew install --cask fuse-t`). See **[docs/pqk-mount.md](docs/pqk-mount.md)** for init / unlock / lock.

```bash
export PKG_CONFIG_PATH="$(pwd)/third_party/fuse-t-pkgconfig:/Library/Application Support/fuse-t/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
cargo build -p pqk-mount --release
printf 'pass\n' > /tmp/pqk-pass
./target/release/pqk-mount init --backing /path/to/usb-or-testdir --passphrase-file /tmp/pqk-pass
./target/release/pqk-mount unlock --backing /path/to/usb-or-testdir --passphrase-file /tmp/pqk-pass \
  --mountpoint /tmp/pqk-secure --background
# write into /tmp/pqk-secure (Finder volume name: PQK Secure)
./target/release/pqk-mount lock --mountpoint /tmp/pqk-secure
```

The wrapped `.pqkkey` defaults to `~/.pqk/keys/` (off the stick).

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
./scripts/check-no-aes.sh
cargo deny check bans   # requires cargo-deny; bans the aes crate family
```

Includes hybrid KDF vectors, AEAD/wrap round-trips, empty + multi-chunk / large-file streaming round-trips, and CLI e2e (`crates/pqk/tests/cli_roundtrip.rs`).

CI runs build/test/CLI round-trip on Linux, macOS, and Windows, plus AES bans and a short `cargo fuzz` smoke on Linux.

## Fuzzing (format parsers)

Parser fuzz targets live under `fuzz/` and exercise header, chunk, key-file, and manifest decode only — they must not panic on malformed input and never unwrap private keys or decrypt ciphertext.

Requires nightly, a C++ toolchain (`build-essential` / `g++`), and [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz).
The repo pins a stable toolchain in `rust-toolchain.toml`, so override with `RUSTUP_TOOLCHAIN=nightly` (libFuzzer needs nightly `-Z` flags):

```bash
rustup install nightly
cargo install cargo-fuzz
# If link fails with missing -lstdc++, ensure libstdc++.so exists, e.g.:
#   sudo ln -sf /usr/lib/x86_64-linux-gnu/libstdc++.so.6 /usr/lib/x86_64-linux-gnu/libstdc++.so
export RUSTUP_TOOLCHAIN=nightly
cargo fuzz run parse_cipher_header
cargo fuzz run parse_chunk_frame
cargo fuzz run parse_key_files
cargo fuzz run parse_manifest
# optional time-box, as in CI:
cargo fuzz run parse_cipher_header -- -max_total_time=60
```


## License

MIT OR Apache-2.0
