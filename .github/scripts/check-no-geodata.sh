#!/usr/bin/env bash
# Fails when a release package holds a GEO database: the core downloads them,
# and the packages stay free of data under other licenses.
# usage: check-no-geodata.sh PACKAGE...
set -euo pipefail

status=0
for package in "$@"; do
  case "$package" in
    *.zip) files="$(unzip -Z1 "$package")" ;;
    *.deb) files="$(dpkg-deb --fsys-tarfile "$package" | tar -t)" ;;
    *.rpm) files="$(rpm -qpl "$package")" ;;
    *.pkg.tar.zst) files="$(tar --zstd -tf "$package")" ;;
    *.tar.gz) files="$(tar -tzf "$package")" ;;
    *.gz) continue ;; # the binary alone
    *) echo "unknown package type: $package" >&2; exit 1 ;;
  esac
  if found="$(grep -iE '\.(mmdb|metadb|mrs)$|(^|/)(geoip|geosite|country|asn)[^/]*\.(dat|db)$' <<<"$files")"; then
    echo "::error::$package holds GEO databases:" $found
    status=1
  fi
done
exit "$status"
