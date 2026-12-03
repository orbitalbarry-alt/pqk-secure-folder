# pqk-mount — PQK Secure volume (macOS / fuse-t)

Prototype Stage A: a FUSE volume named **PQK Secure** whose reads/writes encrypt and decrypt with existing PQK v0 crypto (ML-KEM-1024 + X25519 + ChaCha20-Poly1305). The physical backing path (USB or a test directory) only stores an opaque `PQKVault/` tree — never plaintext user files written through the mount.

**Prefer fuse-t** (kext-less) over macFUSE. This crate does not use AES.

## Prerequisites

1. Rust toolchain (see repo `rust-toolchain.toml`).
2. **fuse-t** installed:

```bash
brew install --cask fuse-t
```

The installer needs an administrator password. Prefer fuse-t over macFUSE. If install fails, approve prompts in **System Settings → Privacy & Security**, then retry.

3. When building, point `pkg-config` at the vendored fuse → fuse-t shim:

```bash
export PKG_CONFIG_PATH="$(pwd)/third_party/fuse-t-pkgconfig:/Library/Application Support/fuse-t/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
cargo build -p pqk-mount --release
# If dyld cannot find libfuse-t.dylib:
#   install_name_tool -add_rpath /usr/local/lib target/release/pqk-mount
```

The binary is at `target/release/pqk-mount` (or `$CARGO_TARGET_DIR/release/pqk-mount`). Repo `.cargo/config.toml` adds `-rpath,/usr/local/lib` on Apple targets.

## Key storage

- **Passphrase:** entered at unlock (or `--passphrase-file`); never stored on the stick.
- **`.pqkkey` (wrapped private key):** by default written under `~/.pqk/keys/` (**off the stick**). `PQKVault/vault.cfg.json` records the path. You may set `--key-dir` on init to put the key on the USB for portability (weaker if the passphrase is weak).
- **`.pqkpub`:** lives inside `PQKVault/` (non-secret).

## Commands

```bash
# Init vault on a USB volume or test directory
printf 'your-passphrase\n' > /tmp/pqk-pass
pqk-mount init --backing "/Volumes/USB 16Gb" --passphrase-file /tmp/pqk-pass
# Key lands in ~/.pqk/keys/vault-<fingerprint>.pqkkey by default

# Unlock (foreground — Ctrl-C or lock from another terminal to stop)
pqk-mount unlock --backing "/Volumes/USB 16Gb" --passphrase-file /tmp/pqk-pass \
  --mountpoint /tmp/pqk-secure

# Or detach after mount:
pqk-mount unlock --backing "/Volumes/USB 16Gb" --passphrase-file /tmp/pqk-pass \
  --mountpoint /tmp/pqk-secure --background

# Use the volume (Finder shows "PQK Secure", or list /tmp/pqk-secure)
echo 'secret' > /tmp/pqk-secure/note.txt

# Lock / eject
pqk-mount lock --mountpoint /tmp/pqk-secure
# alias: pqk-mount eject --mountpoint /tmp/pqk-secure
```

After lock, browse `BACKING/PQKVault/objects/` — only `.pqk` ciphertext and vault metadata. No plaintext `note.txt`.

## On-disk layout

```
BACKING/
  PQKVault/
    README.txt
    vault.cfg.json      # key_path hint, volume name
    id.pqkpub
    map.pqk             # encrypted path map (random object IDs)
    objects/<id>.pqk    # per-file CIPHER_FILE objects
```

## How to unlock (short)

1. Install fuse-t once per Mac.
2. Plug the stick (or choose a test backing dir with an existing `PQKVault`).
3. `pqk-mount unlock --backing <path> --passphrase-file <file> --mountpoint /tmp/pqk-secure [--background]`
4. Work in the mounted volume; then `pqk-mount lock --mountpoint /tmp/pqk-secure`.

## Notes / limits (prototype)

- Vendored `third_party/fuser` includes stream-socket framing patches required for fuse-t 1.2.x (see `third_party/fuser/PQK-PATCHES.md`).
- Single-threaded FUSE loop; open files buffered in memory until flush/release (fine for personal docs; not for multi-GB streaming yet).
- macOS-only binary; other platforms get a clear stub error.
- If fuse-t is missing, `unlock` prints install steps and may attempt `brew install --cask fuse-t`.
