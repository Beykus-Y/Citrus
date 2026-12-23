#!/usr/bin/env bash
# Pin both tools, because generator/runtime ABI must match.
set -euo pipefail
version=v0.0.0-20261210021432-8278c22f72ca
export GOTOOLCHAIN=local
export GOWORK=off
go install "golang.org/x/mobile/cmd/gomobile@$version" "golang.org/x/mobile/cmd/gobind@$version"
