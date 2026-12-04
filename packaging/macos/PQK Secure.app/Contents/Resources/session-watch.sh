#!/bin/bash
# While unlocked: hold USB (Finder "in use"); auto-lock on idle, sleep, or eject.
set -euo pipefail

VOLUME_ROOT="${1:?}"
MOUNTPOINT="${2:?}"
BIN="${3:?}"
HOLD="${4:?}"
IDLE_SECONDS="${5:-600}"

ACTIVITY_FILE="${TMPDIR:-/tmp}/pqk-activity.${USER}.stamp"
LS_SNAP="${TMPDIR:-/tmp}/pqk-ls.${USER}.snap"
STATE_DIR="${HOME}/.pqk"
mkdir -p "$STATE_DIR" 2>/dev/null || true
printf '%s\n' "$IDLE_SECONDS" >"$STATE_DIR/idle-seconds" 2>/dev/null || true

mkdir -p "$(dirname "$HOLD")" 2>/dev/null || true
exec 9>>"$HOLD" || exit 0
printf 'pqk-secure-session %s idle=%s\n' "$$" "$IDLE_SECONDS" >&9 || true
touch "$ACTIVITY_FILE" 2>/dev/null || true
ls -la "$MOUNTPOINT" >"$LS_SNAP" 2>/dev/null || true

notify() {
  local title="$1" body="$2"
  osascript -e "display notification \"${body//\"/\\\"}\" with title \"${title//\"/\\\"}\"" >/dev/null 2>&1 || true
}

alert() {
  local msgfile
  msgfile="$(mktemp "${TMPDIR:-/tmp}/pqk-sw.XXXXXX")"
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
  [[ -d "$VOLUME_ROOT" ]] && {
    [[ -d "$VOLUME_ROOT/.PQKVault" ]] || [[ -d "$VOLUME_ROOT/PQKVault" ]] || [[ -d "$VOLUME_ROOT/PQK Secure.app" ]]
  }
}

hid_idle_seconds() {
  local ns
  ns="$(ioreg -c IOHIDSystem 2>/dev/null | awk '/HIDIdleTime/ { gsub(/[^0-9]/,"",$NF); print $NF; exit }')"
  [[ -n "${ns:-}" ]] || { echo 0; return; }
  echo $((ns / 1000000000))
}

probe_mount_activity() {
  local tmp
  tmp="$(mktemp "${TMPDIR:-/tmp}/pqk-ls.XXXXXX")"
  ls -la "$MOUNTPOINT" >"$tmp" 2>/dev/null || true
  if [[ -f "$LS_SNAP" ]] && ! cmp -s "$LS_SNAP" "$tmp" 2>/dev/null; then
    touch "$ACTIVITY_FILE" 2>/dev/null || true
  fi
  mv -f "$tmp" "$LS_SNAP" 2>/dev/null || rm -f "$tmp"
  # Top-level file mtimes (cheap)
  local now t f
  now="$(date +%s)"
  for f in "$MOUNTPOINT"/* "$MOUNTPOINT"/.*; do
    [[ -e "$f" ]] || continue
    [[ "$(basename "$f")" == "." || "$(basename "$f")" == ".." ]] && continue
    t="$(stat -f %m "$f" 2>/dev/null || echo 0)"
    if (( now - t < 45 )); then
      touch "$ACTIVITY_FILE" 2>/dev/null || true
      break
    fi
  done
}

seconds_since_activity_stamp() {
  local m now
  now="$(date +%s)"
  if [[ -f "$ACTIVITY_FILE" ]]; then
    m="$(stat -f %m "$ACTIVITY_FILE" 2>/dev/null || echo "$now")"
    echo $((now - m))
  else
    echo 999999
  fi
}

effective_idle_seconds() {
  probe_mount_activity
  local hid stamp
  hid="$(hid_idle_seconds)"
  stamp="$(seconds_since_activity_stamp)"
  # Idle only when BOTH HID and mount are quiet; use the smaller quiet-time.
  if (( stamp < hid )); then
    echo "$stamp"
  else
    echo "$hid"
  fi
}

screen_or_saver_locked() {
  # Screensaver running
  if pgrep -xq ScreenSaverEngine 2>/dev/null; then
    return 0
  fi
  # Best-effort loginwindow lock bit in ioreg
  if ioreg -n Root -d1 2>/dev/null | grep -qi 'CGSSessionScreenIsLocked.*=.*Yes'; then
    return 0
  fi
  return 1
}

do_force_lock() {
  local reason="$1"
  "$BIN" lock --mountpoint "$MOUNTPOINT" >/dev/null 2>&1 || true
  umount "$MOUNTPOINT" >/dev/null 2>&1 || diskutil unmount force "$MOUNTPOINT" >/dev/null 2>&1 || true
  exec 9>&- 2>/dev/null || true
  rm -f "$HOLD" 2>/dev/null || true
  # Brief notification only (no modal) so work isn't interrupted by a stuck dialog.
  case "$reason" in
    idle)
      notify "PQK Secure locked" "Auto-locked after idle (${IDLE_SECONDS}s). Open app to Unlock (Touch ID if saved)."
      ;;
    sleep)
      notify "PQK Secure locked" "Locked on sleep / screen lock. Open app to Unlock (Touch ID if saved)."
      ;;
    eject)
      notify "PQK Secure locked" "USB removed/ejected — force-locked. Open app to Unlock when ready."
      ;;
  esac
}

LAST_WALL="$(date +%s)"
POLL=2

while is_mounted; do
  if ! volume_present; then
    do_force_lock eject
    exit 0
  fi

  NOW="$(date +%s)"
  DELTA=$((NOW - LAST_WALL))
  if (( DELTA > POLL + 12 )); then
    do_force_lock sleep
    exit 0
  fi
  LAST_WALL=$NOW

  if screen_or_saver_locked; then
    do_force_lock sleep
    exit 0
  fi

  IDLE="$(effective_idle_seconds)"
  if (( IDLE >= IDLE_SECONDS )); then
    do_force_lock idle
    exit 0
  fi

  sleep "$POLL"
done

exec 9>&- 2>/dev/null || true
rm -f "$HOLD" 2>/dev/null || true
exit 0
