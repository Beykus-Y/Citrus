#!/usr/bin/env bash
# Build the static Citrus SDK and compile the unsigned example on iOS targets.
# Requires the pinned Citrus Go toolchain, gomobile installer and full Xcode.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
[[ "$(uname -s)" == Darwin ]] || { echo "iOS SDK requires macOS and Xcode" >&2; exit 1; }
xcodebuild -version
ROOT="$PWD"
version="${CITRUS_SDK_VERSION:-$(bash "$ROOT/scripts/sdk/version.sh")}"
commit="$(bash scripts/sdk/metadata.sh commit)"
buildtime="$(bash scripts/sdk/metadata.sh time)"
out="$ROOT/dist/ios"
mkdir -p "$out"
export GOTOOLCHAIN=local GOWORK=off
source "$ROOT/scripts/sdk/mobile-env.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export GOBIN="$WORK/bin"
export PATH="$GOBIN:$PATH"
mkdir -p "$GOBIN"
bash "$ROOT/scripts/sdk/install-gomobile.sh"
prepare_citrus_mobile_module "$ROOT" "$WORK/module"
(
    cd "$WORK/module"
    export GOFLAGS=-mod=mod
    gomobile bind -target=ios/arm64,iossimulator/arm64,iossimulator/amd64 \
        -iosversion=15.0 -prefix=CI -trimpath \
        -ldflags="-s -w -X github.com/metacubex/mihomo/constant.Version=$version -X github.com/metacubex/mihomo/constant.BuildTime=$buildtime -buildid=" \
        -o "$out/Citrus.xcframework" github.com/metacubex/mihomo/sdk
)
sed "s|$ROOT|<Citrus source>|g" "$WORK/module/module-versions.txt" > "$out/module-versions.txt"

# Verify exact slices rather than relying solely on xcodebuild metadata.
python3 - "$out/Citrus.xcframework" <<'PY'
import os, plistlib, subprocess, sys
root=sys.argv[1]
with open(os.path.join(root,'Info.plist'),'rb') as f:
    libs=plistlib.load(f)['AvailableLibraries']
expected={('ios',''):{'arm64'},('ios','simulator'):{'arm64','x86_64'}}
actual={}
for lib in libs:
    key=(lib['SupportedPlatform'],lib.get('SupportedPlatformVariant',''))
    assert key not in actual,key
    binary=os.path.join(root,lib['LibraryIdentifier'],lib['LibraryPath'],'Citrus')
    actual[key]=set(subprocess.check_output(['xcrun','lipo','-archs',binary],text=True).split())
    assert actual[key]==set(lib['SupportedArchitectures']), lib
assert actual==expected,actual
print(actual)
PY
# gomobile writes wall-clock time in inner Info.plists. Replace this metadata
# with deterministic version fields, without modifying binary contents.
python3 - "$out/Citrus.xcframework" "$version" <<'PY'
from pathlib import Path
import plistlib, re, sys
root=Path(sys.argv[1])
m=re.match(r"^v?(\d+)\.(\d+)\.(\d+)",sys.argv[2])
v=".".join(m.groups()) if m else "0.0.0"
for info in root.glob("*/Citrus.framework/Info.plist"):
    with info.open("rb") as f: data=plistlib.load(f)
    data["CFBundleShortVersionString"]=v
    data["CFBundleVersion"]=v
    with info.open("wb") as f: plistlib.dump(data,f)
PY
printf 'version=%s\ncommit=%s\n' "$version" "$commit" > "$out/VERSION.txt"
printf '%s\n' "$version" > "$out/VERSION"
printf '%s\n' "$commit" > "$out/SOURCE-COMMIT"
# These are link/compile checks, not claims that a provisioned VPN has run.
for sdk in iphonesimulator iphoneos; do
    xcodebuild -project examples/ios/CitrusDemo.xcodeproj -scheme CitrusDemo \
        -configuration Release -sdk "$sdk" -destination "generic/platform=$( [[ "$sdk" == iphoneos ]] && echo iOS || echo 'iOS Simulator' )" \
        -derivedDataPath "$out/example-build-$sdk" CODE_SIGNING_ALLOWED=NO \
        ARCHS=arm64 ONLY_ACTIVE_ARCH=NO build
done
