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
  PQK Secure.app/       # preferred end-user package (see packaging/macos/)
  .PQKVault/            # Finder-hidden (legacy name PQKVault also accepted)
    README.txt
    vault.cfg.json      # key_path hint, volume name
    id.pqkpub
    map.pqk             # encrypted path map (random object IDs)
    objects/<id>.pqk    # per-file CIPHER_FILE objects
```

End-user sticks should expose only **PQK Secure.app**. Build with `./packaging/macos/build-app.sh --dest /Volumes/Stick --bin target/release/pqk-mount`.

## How to unlock (short)

1. Install fuse-t once per Mac.
2. Plug the stick (or choose a test backing dir with an existing `PQKVault`).
3. **First run:** `pqk-mount setup --backing <path>` (choose your own passphrase; rewraps demo keys when possible). Optionally `--save-keychain`.
4. **Later:** `pqk-mount unlock --backing <path> --mountpoint ~/pqk-secure --from-keychain --background`  
   or unlock with `--passphrase-file` / interactive prompt (foreground).
5. Lock: `pqk-mount lock --mountpoint ~/pqk-secure`.

On the USB stick, prefer double-click **Unlock PQK Secure.command** / **Lock PQK Secure.command** (see Project store `docs/pqk-usb-mac-guide.md`).

### Status / keychain helpers

```bash
pqk-mount status --backing <path>          # JSON: needs_setup, keychain, fingerprint
pqk-mount keychain-store --backing <path>  # save passphrase to login keychain
pqk-mount keychain-delete --backing <path>
```

Touch ID gating uses LocalAuthentication before reading the login-keychain item.

## Notes / limits (prototype)

- Vendored `third_party/fuser` includes stream-socket framing patches required for fuse-t 1.2.x (see `third_party/fuser/PQK-PATCHES.md`).
- Single-threaded FUSE loop; open files buffered in memory until flush/release (fine for personal docs; not for multi-GB streaming yet).
- macOS-only binary; other platforms get a clear stub error.
- If fuse-t is missing, `unlock` prints install steps and may attempt `brew install --cask fuse-t`.
