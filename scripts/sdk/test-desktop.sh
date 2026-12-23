#!/usr/bin/env bash
# Build and execute the real example against the packaged C ABI.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
os="${GOOS:-$(go env GOHOSTOS)}"
arch="${GOARCH:-$(go env GOHOSTARCH)}"
out="$(cd "dist/desktop/$os-$arch" && pwd)"
cc="${CC:-cc}"
case "$os" in
    linux)
        "$cc" -Wall -Wextra -Werror -I"$out/include" "$out/smoke.c" \
            -L"$out" -Wl,-rpath,'$ORIGIN' -lcitrus -o "$out/smoke"
        ;;
    darwin)
        "$cc" -Wall -Wextra -Werror -I"$out/include" "$out/smoke.c" \
            -L"$out" -Wl,-rpath,@loader_path -lcitrus -o "$out/smoke"
        ;;
    windows)
        # GNU-compatible import archive generated from the stable export list.
        # Visual Studio consumers can use the same .def via lib.exe /def.
        dlltool="${DLLTOOL:-llvm-dlltool}"
        case "$arch" in amd64) machine=i386:x86-64 ;; arm64) machine=arm64 ;; esac
        "$dlltool" -m "$machine" -D citrus.dll -d "$out/include/citrus.def" \
            -l "$out/libcitrus.dll.a"
        "$cc" -Wall -Wextra -Werror -I"$out/include" "$out/smoke.c" \
            "$out/libcitrus.dll.a" -o "$out/smoke.exe"
        if [[ "$(go env GOHOSTOS)" != windows ]]; then
            echo "Windows smoke executable cross-compiled; run on Windows."
            exit 0
        fi
        ;;
esac
state="$(mktemp -d)"
trap 'rm -rf "$state"' EXIT
"$out/smoke" "$state"
python3 sdk/desktop/tests/abi_test.py "$out"
