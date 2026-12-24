#!/usr/bin/env bash
# Add version, license, source provenance and hashes to an artifact directory.
# Arguments: target-dir, space-separated goos/goarch list, Go package pattern.
# For gomobile builds, the generated bindings also carry the Go mobile license.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
out="${1:?artifact directory required}"
platforms="${2:?platforms required}"
package="${3:?Go package required}"
test -d "$out"
export GOTOOLCHAIN=local
cp LICENSE "$out/LICENSE"
cp docs/sdk/README.en.md docs/sdk/README.ru.md "$out/"
commit="$(bash scripts/sdk/metadata.sh commit)"
test -s "$out/VERSION" || { echo "missing build VERSION" >&2; exit 1; }
test -s "$out/SOURCE-COMMIT" || { echo "missing build SOURCE-COMMIT" >&2; exit 1; }
if [[ "$(cat "$out/SOURCE-COMMIT")" != "$commit" ]]; then
    echo "stale SDK artifact from a different source commit" >&2
    exit 1
fi
printf 'Corresponding source commit: %s\n' "$commit" >"$out/SOURCE.txt"
if [[ -n "${GITHUB_REPOSITORY:-}" ]]; then
    printf 'Repository source: https://github.com/%s/tree/%s\n' "$GITHUB_REPOSITORY" "$commit" >>"$out/SOURCE.txt"
fi
printf 'Build scripts: scripts/sdk/\nModule/dependency pins: go.mod, go.sum, .github/go-toolchains.txt\n' >>"$out/SOURCE.txt"
# -platforms configures go-list subprocesses, but 'go run' itself must be
# compiled for this host even on cross builds. Mobile uses the same isolated
# MVS graph as gomobile, including its generated binding runtime. Otherwise
# notices from the root module can refer to an older selected dependency.
if [[ "$platforms" == android/* || "$platforms" == ios/* ]]; then
    source scripts/sdk/mobile-env.sh
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    prepare_citrus_mobile_module "$PWD" "$work/module"
    # Capture the exact graph used by packaging and omit temporary paths.
    sed "s|$PWD|<Citrus source>|g" "$work/module/module-versions.txt" > "$out/NOTICE-MODULE-VERSIONS.txt"
    cmp "$out/module-versions.txt" "$out/NOTICE-MODULE-VERSIONS.txt" || {
        echo "SDK build and notice module graphs differ" >&2; exit 1;
    }
    export GOFLAGS=-mod=mod
    tags=with_gvisor
    if [[ "$platforms" == ios/* ]]; then tags=""; fi
    CGO_ENABLED=0 GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" \
        go run -mod=readonly .github/scripts/notices/main.go -name "Citrus SDK" \
        -C "$work/module" -exclude github.com/metacubex/mihomo \
        -tags "$tags" -cgo 1 -platforms "$platforms" \
        -o "$out/THIRD-PARTY-NOTICES.txt" github.com/metacubex/mihomo/sdk golang.org/x/mobile/bind/seq
    moddir="$(cd "$work/module" && go mod download -json "golang.org/x/mobile@$CITRUS_GOMOBILE_VERSION" | python3 -c 'import json,sys; print(json.load(sys.stdin)["Dir"])')"
    cp "$moddir/LICENSE" "$out/GOMOBILE-LICENSE"
else
    CGO_ENABLED=0 GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" \
        go run -mod=readonly .github/scripts/notices/main.go -name "Citrus SDK" \
        -tags with_gvisor -cgo 1 -platforms "$platforms" \
        -o "$out/THIRD-PARTY-NOTICES.txt" "$package"
fi
python3 scripts/sdk/checksums.py "$out"
