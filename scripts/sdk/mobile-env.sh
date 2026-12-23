#!/usr/bin/env bash
# Source this file. Keep the Go Mobile build-only dependencies in a temporary
# module, so server/desktop go.mod, go.sum and MVS remain unchanged.
CITRUS_GOMOBILE_VERSION=v0.0.0-20261210021432-8278c22f72ca
prepare_citrus_mobile_module() {
  local root=$1 module=$2
  mkdir -p "$module"
  cp "$root/go.mod" "$root/go.sum" "$module/"
  (
    cd "$module"
    export GOTOOLCHAIN=local GOWORK=off GOFLAGS=-mod=mod
    go mod edit -module=github.com/getmikan/citrus-sdk-build \
      -require=github.com/metacubex/mihomo@v0.0.0 \
      "-replace=github.com/metacubex/mihomo=$root" \
      "-require=golang.org/x/mobile@$CITRUS_GOMOBILE_VERSION"
    go mod download golang.org/x/mobile
    # Resolve the selected module graph before gomobile copies it into
    # private build modules. All direct versions/replacements stay pinned.
    go list -m all > module-versions.txt
    go list golang.org/x/mobile/bind >/dev/null
  )
}
