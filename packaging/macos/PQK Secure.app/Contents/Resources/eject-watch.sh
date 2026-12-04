#!/bin/bash
# Best-effort: while unlocked, hold an open file on the USB vault so Finder
# reports the disk "in use" on eject, and force-lock if the volume vanishes.
set -euo pipefail

VOLUME_ROOT="${1:?}"
MOUNTPOINT="${2:?}"
BIN="${3:?}"
HOLD="${4:?}"

mkdir -p "$(dirname "$HOLD")" 2>/dev/null || true
# Keep FD 9 open on the vault for the life of this watcher (blocks casual eject).
exec 9>>"$HOLD" || exit 0
printf 'pqk-secure-session %s\n' "$$" >&9 || true

alert() {
  local msgfile
  msgfile="$(mktemp "${TMPDIR:-/tmp}/pqk-ej.XXXXXX")"
  printf '%s' "$1" >"$msgfile"
  osascript \
    -e "set msg to read (POSIX file \"$msgfile\") as «class utf8»" \
    -e 'display alert "PQK Secure" message msg as warning' \
    >/dev/null 2>&1 || true
  rm -f "$msgfile"
}

is_mounted() {
  mount | grep -F " on ${MOUNTPOINT} " >/dev/null 2>&1
}

volume_present() {
  [[ -d "$VOLUME_ROOT" ]] && { [[ -d "$VOLUME_ROOT/.PQKVault" ]] || [[ -d "$VOLUME_ROOT/PQKVault" ]] || [[ -d "$VOLUME_ROOT/PQK Secure.app" ]]; }
}

while is_mounted; do
  if ! volume_present; then
    # USB went away (forced eject / yank) — try to tear down FUSE mount.
    "$BIN" lock --mountpoint "$MOUNTPOINT" >/dev/null 2>&1 || true
    umount "$MOUNTPOINT" >/dev/null 2>&1 || diskutil unmount force "$MOUNTPOINT" >/dev/null 2>&1 || true
    alert "The USB was removed while PQK Secure was still unlocked.

The encrypted volume has been force-locked if possible.
Next time: Lock in PQK Secure.app before ejecting."
    break
  fi
  sleep 1
done

exec 9>&- 2>/dev/null || true
rm -f "$HOLD" 2>/dev/null || true
exit 0
