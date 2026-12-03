#!/usr/bin/env bash
# Fail if the `aes` crate appears in the workspace dependency graph.
set -euo pipefail
cd "$(dirname "$0")/.."
if cargo tree -i aes >/tmp/pqk-aes-tree.txt 2>/tmp/pqk-aes-tree.err; then
  echo "ERROR: aes crate is present in the dependency graph:" >&2
  cat /tmp/pqk-aes-tree.txt >&2
  exit 1
fi
# cargo tree exits non-zero when package not found — that is success for us.
if grep -qi 'did not match any packages' /tmp/pqk-aes-tree.err; then
  echo "OK: no aes crate in dependency graph"
  exit 0
fi
echo "ERROR: unexpected cargo tree failure:" >&2
cat /tmp/pqk-aes-tree.err >&2
exit 1
