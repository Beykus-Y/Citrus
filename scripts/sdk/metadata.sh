#!/usr/bin/env bash
# Read (never execute) the three provenance fields embedded by source-archive.sh.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
if [[ -e .git ]]; then
    commit=$(git rev-parse --verify HEAD)
    stamp=$(git show -s --format=%cI HEAD)
    if ! version=$(git describe --tags --exact-match --match 'v[0-9]*' HEAD 2>/dev/null); then
        ref="${GITHUB_REF_NAME:-$(git branch --show-current)}"
        ref="$(printf %s "${ref:-dev}" | tr '[:upper:]' '[:lower:]')"
        version="${ref//\//-}-$(git rev-parse --short HEAD)"
    fi
elif [[ -f SDK-SOURCE-INFO ]]; then
    { IFS= read -r commit && IFS= read -r stamp && IFS= read -r version; } < SDK-SOURCE-INFO
else
    echo 'Missing SDK-SOURCE-INFO (use the corresponding Citrus SDK source artifact or git checkout)' >&2
    exit 1
fi
version="${CITRUS_VERSION:-$version}"
[[ "$commit" =~ ^[0-9a-f]{40}$ && "$stamp" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(Z|[+-][0-9]{2}:[0-9]{2})$ && "$version" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || {
    echo 'Invalid SDK source commit, timestamp or version' >&2
    exit 1
}
case "${1:?expected commit, time or version}" in
    commit) printf '%s\n' "$commit" ;;
    time) printf '%s\n' "$stamp" ;;
    version) printf '%s\n' "$version" ;;
    *) exit 2 ;;
esac
