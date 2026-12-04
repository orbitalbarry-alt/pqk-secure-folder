#!/bin/bash
# Assemble PQK Secure.app for a target volume (or staging dir).
# Usage:
#   ./packaging/macos/build-app.sh --dest "/Volumes/MyStick" [--bin path/to/pqk-mount]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TEMPLATE="$ROOT/packaging/macos/PQK Secure.app"
DEST=""
BIN=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dest) DEST="$2"; shift 2 ;;
    --bin) BIN="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
done

[[ -n "$DEST" ]] || { echo "Usage: $0 --dest /Volumes/Stick [--bin pqk-mount]" >&2; exit 1; }
[[ -d "$DEST" ]] || { echo "dest not a directory: $DEST" >&2; exit 1; }

if [[ -z "$BIN" ]]; then
  for cand in \
    "$DEST/pqk/pqk-mount" \
    "$ROOT/target/release/pqk-mount" \
    "$DEST/PQK Secure.app/Contents/Resources/pqk-mount"
  do
    if [[ -x "$cand" ]]; then BIN="$cand"; break; fi
  done
fi
[[ -x "${BIN:-}" ]] || { echo "pqk-mount binary not found; pass --bin" >&2; exit 1; }

APP="$DEST/PQK Secure.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$TEMPLATE/Contents/Info.plist" "$APP/Contents/Info.plist"
cp "$TEMPLATE/Contents/PkgInfo" "$APP/Contents/PkgInfo"
cp "$TEMPLATE/Contents/MacOS/PQK Secure" "$APP/Contents/MacOS/PQK Secure"
chmod 755 "$APP/Contents/MacOS/PQK Secure"
cp -p "$BIN" "$APP/Contents/Resources/pqk-mount"
chmod 755 "$APP/Contents/Resources/pqk-mount"

# Clear quarantine so double-click works more often
xattr -cr "$APP" 2>/dev/null || true

echo "Built: $APP"
echo "Binary: $APP/Contents/Resources/pqk-mount"
