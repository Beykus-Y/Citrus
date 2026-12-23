#!/usr/bin/env bash
# Keep version names consistent with Citrus' main/dev builds. On a clean tag,
# expose the same release version; pre-release builds get the full git ref.
set -euo pipefail
if [[ -n "${CITRUS_VERSION:-}" ]]; then
    version="$CITRUS_VERSION"
elif tag="$(git describe --tags --exact-match --match 'v[0-9]*' HEAD 2>/dev/null)"; then
    version="$tag"
else
    ref="${GITHUB_REF_NAME:-$(git branch --show-current)}"
    ref="${ref:-dev}"
    version="$(printf %s "$ref" | tr "[:upper:]" "[:lower:]")"
    version="${version//\//-}-$(git rev-parse --short HEAD)"
fi
if [[ ! "$version" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
    echo "Invalid SDK version: $version" >&2
    exit 1
fi
printf '%s\n' "$version"
