#!/usr/bin/env bash
# Always snapshot the commit, never include the worktree or local configuration.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
out="${1:?output .tar.gz path required}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
for field in commit time version; do bash scripts/sdk/metadata.sh "$field"; done > "$tmp/SDK-SOURCE-INFO"
# A real file is used rather than shell assignments; its mtime is deterministic.
python3 - "$tmp/SDK-SOURCE-INFO" "$(git show -s --format=%ct HEAD)" <<'STAMP'
import os, sys
ts = int(sys.argv[2])
os.utime(sys.argv[1], (ts, ts))
STAMP
git archive --format=tar.gz --prefix=Citrus/ --add-file="$tmp/SDK-SOURCE-INFO" -o "$out" HEAD
