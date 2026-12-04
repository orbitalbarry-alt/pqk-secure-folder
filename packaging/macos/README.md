# PQK Secure.app (macOS USB package)

Single double-clickable app for a USB / memory stick.

## Build onto a volume

```bash
cargo build -p pqk-mount --release
./packaging/macos/build-app.sh --dest "/Volumes/YourStick" --bin target/release/pqk-mount
```

Then remove any leftover visible helpers (`pqk/`, `*.command`, `README.txt`). The vault lives as hidden `.PQKVault` on the same volume (created on first run for a blank stick).

## Blank-stick deploy

Copy **only** `PQK Secure.app` to the blank volume root. First launch creates the vault on that volume and requires a passphrase (with an explicit permanent-loss warning).

## Lock before eject

After unlock the app stays on an **unlocked session** dialog with a **Lock** button and “Lock, then eject USB” guidance. A background `eject-watch.sh` holds an open file on the vault so Finder often blocks eject while unlocked.

## Layout

```text
YourStick/
  PQK Secure.app/          # visible
    Contents/MacOS/PQK Secure
    Contents/Resources/pqk-mount
  .PQKVault/               # hidden; created on first run
```
