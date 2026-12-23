#!/usr/bin/env python3
"""Create deterministic SHA256SUMS for all regular files in an SDK directory."""
import hashlib
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
if not root.is_dir():
    raise SystemExit(f"missing SDK directory: {root}")
manifest = root / "SHA256SUMS"
lines = []
for path in sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix()):
    if path == manifest or not path.is_file():
        continue
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    lines.append(f"{digest}  {path.relative_to(root).as_posix()}\n")
if not lines:
    raise SystemExit("SDK directory is empty")
manifest.write_text("".join(lines), encoding="utf-8", newline="\n")
