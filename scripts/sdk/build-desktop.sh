#!/usr/bin/env bash
# Build the C ABI for the selected GOOS/GOARCH. Set CC to a suitable native or
# cross C compiler. Do not silently substitute a non-cgo core binary.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
export GOTOOLCHAIN=local CGO_ENABLED=1
export GOOS="${GOOS:-$(go env GOHOSTOS)}" GOARCH="${GOARCH:-$(go env GOHOSTARCH)}"
export GOAMD64=v1
case "$GOOS/$GOARCH" in
    linux/amd64|linux/arm64) lib=libcitrus.so ;;
    windows/amd64|windows/arm64) lib=citrus.dll ;;
    darwin/amd64|darwin/arm64)
        lib=libcitrus.dylib
        export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-12.0}"
        # Go's Darwin cgo driver selects clang -arch from GOARCH, including
        # Intel-to-ARM64 cross-builds. The Mach-O header is checked below.
        ;;
    *) echo "Unsupported desktop target $GOOS/$GOARCH" >&2; exit 1 ;;
esac
out="dist/desktop/$GOOS-$GOARCH"
mkdir -p "$out/include"
version="$(bash scripts/sdk/version.sh)"
# Use the source commit time instead of the current time; both build flags and
# Go dependencies are fixed per source tree. Native compiler/SDK may differ.
buildtime="$(bash scripts/sdk/metadata.sh time)"
go build -mod=readonly -tags with_gvisor -trimpath -buildvcs=false \
    -buildmode=c-shared \
    -ldflags "-s -w -buildid= -X github.com/metacubex/mihomo/constant.Version=$version -X github.com/metacubex/mihomo/constant.BuildTime=$buildtime" \
    -o "$out/$lib" ./sdk/desktop
if [[ "$GOOS" == darwin ]]; then
    install_name_tool -id @rpath/libcitrus.dylib "$out/$lib"
    codesign --force --sign - "$out/$lib"
fi
# cgo's generated compiler-specific header isn't the SDK's stable C header.
rm -f "$out/${lib%.*}.h"
cp sdk/desktop/include/citrus.h "$out/include/"
if [[ "$GOOS" == windows ]]; then cp sdk/desktop/include/citrus.def "$out/include/"; fi
cp sdk/desktop/examples/smoke.c "$out/"
cp LICENSE "$out/"
echo "$version" > "$out/VERSION"
bash scripts/sdk/metadata.sh commit > "$out/SOURCE-COMMIT"
python3 scripts/sdk/verify-artifacts.py desktop "$out/$lib" "$GOOS" "$GOARCH"
