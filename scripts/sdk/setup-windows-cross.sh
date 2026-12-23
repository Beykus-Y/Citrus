#!/usr/bin/env bash
# Pin the official LLVM-MinGW UCRT archive and verify SHA-256 before use.
set -euo pipefail
version=20261215
sha=7f4e94c4c3a22644d55d161c15c3c0cb4aae2373a83af87e460bb8c0af7058be
name="llvm-mingw-${version}-ucrt-ubuntu-22.04-x86_64"
dest="${RUNNER_TEMP:?}/$name"
archive="$dest.tar.xz"
curl --fail --silent --show-error --location --retry 3 \
    "https://github.com/mstorsjo/llvm-mingw/releases/download/$version/$name.tar.xz" \
    -o "$archive"
printf '%s  %s\n' "$sha" "$archive" | sha256sum --check
tar -xJf "$archive" -C "$RUNNER_TEMP"
rm "$archive"
test -x "$dest/bin/x86_64-w64-mingw32-clang"
test -x "$dest/bin/aarch64-w64-mingw32-clang"
printf '%s\n' "$dest/bin" >> "${GITHUB_PATH:?}"
printf 'DLLTOOL=%s\n' "$dest/bin/llvm-dlltool" >> "${GITHUB_ENV:?}"
