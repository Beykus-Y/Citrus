#!/bin/sh
# Builds one Citrus revision for the revision comparison (run.sh with REVS),
# inside golang:<pinned>: its tree comes as a tar on standard input, the
# harness of this checkout is mounted at /harness. The flags are those of
# build.sh, the linux-amd64 release build. udpsat (test/bench/cmd/udpsat) is
# this checkout's, compiled into the revision's own module.
set -eu
out=${1:?usage: build-rev.sh OUTDIR LABEL COMMIT}
label=${2:?}
commit=${3:?}
mkdir -p /work "$out"
cd /work
tar -xf -
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v3 GOTOOLCHAIN=local GOFLAGS=-buildvcs=false
go build ${GO_P:+-p "$GO_P"} -o "$out/rev-$label" -tags "with_gvisor" -trimpath \
	-ldflags "-extldflags --static -X 'github.com/metacubex/mihomo/constant.Version=$commit' -X 'github.com/metacubex/mihomo/constant.BuildTime=bench' -w -s -buildid=" .
"$out/rev-$label" -v | head -1
mkdir -p /work/zz_udpsat
cp /harness/cmd/udpsat/*.go /work/zz_udpsat/
go build ${GO_P:+-p "$GO_P"} -o "$out/udpsat-$label" -tags "with_gvisor" -trimpath -ldflags "-w -s -buildid=" ./zz_udpsat
