#!/usr/bin/env bash
# Usage: ANDROID_HOME=/path/to/sdk bash scripts/sdk/build-android.sh
# API 24+, NDK r28c, JDK 17+; toolchain uses the upstream Go manifest.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUTPUT="${1:-$ROOT/dist/android/Citrus.aar}"
mkdir -p "$(dirname "$OUTPUT")"
OUTPUT="$(cd "$(dirname "$OUTPUT")" && pwd)/$(basename "$OUTPUT")"
: "${ANDROID_HOME:?Set ANDROID_HOME to the Android SDK directory}"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/28.2.13676358}"
if ! grep -Eq '^Pkg.Revision[[:space:]]*=[[:space:]]*28\.2\.13676358[[:space:]]*$' "$ANDROID_NDK_HOME/source.properties"; then
  echo "Android SDK requires NDK r28c (28.2.13676358)" >&2; exit 1
fi
BOOT="$ANDROID_HOME/platforms/android-36/android.jar"
test -f "$BOOT" || { echo "Install Android SDK platform android-36" >&2; exit 1; }
command -v javac >/dev/null
export GOTOOLCHAIN=local GOWORK=off
# shellcheck source=./mobile-env.sh
source "$ROOT/scripts/sdk/mobile-env.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export GOBIN="$WORK/bin"
export PATH="$GOBIN:$PATH"
mkdir -p "$GOBIN"
bash "$ROOT/scripts/sdk/install-gomobile.sh"
prepare_citrus_mobile_module "$ROOT" "$WORK/module"
VERSION="${CITRUS_SDK_VERSION:-$(cd "$ROOT" && bash scripts/sdk/version.sh)}"
BUILDTIME="$(bash "$ROOT/scripts/sdk/metadata.sh" time)"
SOURCE_COMMIT="$(bash "$ROOT/scripts/sdk/metadata.sh" commit)"
(
 cd "$WORK/module"
 export GOFLAGS=-mod=mod
 gomobile bind -target=android/arm64,android/arm,android/amd64,android/386 \
    -androidapi=24 -bootclasspath="$BOOT" -javapkg=io.github.getmikan.citrus \
    -tags=with_gvisor -trimpath \
    -ldflags="-s -w -buildid= -X github.com/metacubex/mihomo/constant.Version=$VERSION -X github.com/metacubex/mihomo/constant.BuildTime=$BUILDTIME" \
    -o "$OUTPUT" github.com/metacubex/mihomo/sdk
)
# Capture the resolved mobile-only graph. Do not copy the temporary root path.
sed "s|$ROOT|<Citrus source>|g" "$WORK/module/module-versions.txt" > "$(dirname "$OUTPUT")/module-versions.txt"
printf "%s\n" "$VERSION" > "$(dirname "$OUTPUT")/VERSION"
printf "%s\n" "$SOURCE_COMMIT" > "$(dirname "$OUTPUT")/SOURCE-COMMIT"
echo "Built $OUTPUT"
