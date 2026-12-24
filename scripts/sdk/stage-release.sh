#!/usr/bin/env bash
# Stage the SDK matrix from this workflow run for the existing release publisher.
set -euo pipefail

src="$(realpath -e "${1:?SDK artifacts directory required}")"
out="$(realpath -e "${2:?release staging directory required}")"
version="${3:?release version required}"
commit="${4:?source commit required}"
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-.][a-zA-Z0-9.]+)?$ && "$commit" =~ ^[0-9a-f]{40}$ ]]
staged="$(mktemp -d "$out/.sdk-release.XXXXXX")"
trap 'rm -rf "$staged"' EXIT

for bundle in Android iOS linux-amd64 linux-arm64 darwin-amd64 darwin-arm64 windows-amd64 windows-arm64 source; do
    dir="$src/Citrus-SDK-$bundle"
    name="citrus-sdk-${bundle,,}-$version.zip"
    case "$bundle" in
        Android) payload=Citrus.aar ;;
        iOS) payload=Citrus.xcframework.zip ;;
        linux-*) payload=libcitrus.so ;;
        darwin-*) payload=libcitrus.dylib ;;
        windows-*) payload=citrus.dll ;;
        source) payload=Citrus-source.tar.gz ;;
    esac
    if [[ ! -s "$dir/$payload" || ! -s "$dir/SHA256SUMS" ||
          "$(cat "$dir/SOURCE-COMMIT")" != "$commit" || "$(cat "$dir/VERSION")" != "$version" ||
          -e "$out/$name" ]]; then
        echo "Missing, stale or duplicate SDK release bundle: $bundle" >&2
        exit 1
    fi
    (
        cd "$dir"
        sha256sum --strict -c SHA256SUMS
        # Artifact transport strips Unix mode bits, including the example's.
        case "$bundle" in linux-*|darwin-*) chmod +x smoke ;; esac
        zip -qry "$staged/$name" .
    )
done

mv "$staged/"*.zip "$out/"
