#!/usr/bin/env bash
# Server comparison: Xray-core vs sing-box vs upstream mihomo vs Citrus. One
# command:
#
#   test/bench/compare/run.sh
#
# Needs bash and Docker (Linux engine); works from Git Bash on Windows with
# Docker Desktop. See README.md for the knobs (environment variables below).
#
# With REVS it compares Citrus revisions instead:
#
#   REVS="A=f10af0ca B=45f4c11d C=HEAD" test/bench/compare/run.sh
set -euo pipefail
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' # Git Bash: keep /paths as they are

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)

# REVS: "label=commit ...", the Citrus revisions to compare. All get the same
# config, client and sink; every repetition runs all of them one after the
# other, in rotating order, and cmp revs pairs the repetitions.
REVS=${REVS:-}
if [ -n "$REVS" ]; then
	REPS=${REPS:-8}
	for r in $REVS; do
		case $r in
		[A-Za-z0-9]*=?*) SERVERS_REVS="${SERVERS_REVS:-} rev-${r%%=*}" ;;
		*)
			echo "bad REVS entry $r, want label=commit" >&2
			exit 2
			;;
		esac
	done
	SERVERS=${SERVERS_REVS# }
	PROTOS=${PROTOS:-"reality xhttp trojan ss2022 hy2 tun-udp"}
	PHASES=${PHASES:-mem,hs,hsc,bulk,fixed,lat,cold,life}
	SETTLE=${SETTLE:-3s}
	if [ "${BUILD:-}" = host ]; then
		echo "REVS builds in a container, not with BUILD=host" >&2
		exit 2
	fi
fi
REPS=${REPS:-3}
# REP_FROM: number of the first repetition. A run into the OUT of an earlier
# one, with REP_FROM past its last repetition, adds to its runs/ instead of
# replacing them (the CI perf check measures a failed protocol again so).
REP_FROM=${REP_FROM:-1}
SERVERS=${SERVERS:-"xray singbox mihomo citrus"}
PROTOS=${PROTOS:-"reality reality-x25519 reality-tlsin xhttp trojan ss2022 hy2 tuic anytls"}
# Combinations a server cannot do beyond the inbounds it lacks (those are
# skipped as n/a: cmp gen writes no config for them). Xray's REALITY server
# rejects the Xray client's X25519-only fingerprints ("authentication failed
# or validation criteria not met"), see results/2026-10-16/RESULTS.md.
SKIP=${SKIP:-"xray:reality-x25519"}
DUR=${DUR:-10s}
RAMP=${RAMP:-2s}
IDLE=${IDLE:-1000,5000}
SERVER_CPUS=${SERVER_CPUS:-2,4} # two vCPUs on different (virtual) cores; their siblings stay idle
CLIENT_CPUS=${CLIENT_CPUS:-6-19}
SINK_CPUS=${SINK_CPUS:-20-27}
SERVER_MEM=${SERVER_MEM:-2g}
OUT=${OUT:-$here/results/$(date +%F)}
GO_IMAGE=${GO_IMAGE:-golang:1.26.9}
ALPINE_IMAGE=${ALPINE_IMAGE:-alpine:3.24.2}
# Names of what this script creates, so that two setups can share a host:
# containers $NAME-server, $NAME-client, $NAME-sink; network $NET on
# $SUBNET.0/24; image $IMAGE; Go caches in the volumes $IMAGE-gomod and
# $IMAGE-gocache.
NAME=${NAME:-cmp}
NET=${NET:-citrus-cmp}
SUBNET=${SUBNET:-10.77.0}
IMAGE=${IMAGE:-citrus-cmp}
# ALONE=1: before every run, wait until no other container runs on the host
# besides ours and those matching the extended regex ALONE_IGNORE (names).
ALONE=${ALONE:-}
ALONE_IGNORE=${ALONE_IGNORE:-}
# Volumes with the Go module and build caches.
GOMOD_VOL=${GOMOD_VOL:-$IMAGE-gomod}
GOCACHE_VOL=${GOCACHE_VOL:-$IMAGE-gocache}
# NETEM: arguments of tc netem ("delay 40ms 5ms loss 1%") for a slow or lossy
# network between the client and the server, applied to each direction. The
# server's traffic with the sink is not touched.
NETEM=${NETEM:-}
# Phase knobs of cmp measure and udpsat.
HS_WORKERS=${HS_WORKERS:-}
HS_HIGH=${HS_HIGH:-}
COLD_CLIENTS=${COLD_CLIENTS:-}
UDP_SOURCES=${UDP_SOURCES:-}
UDP_RATE=${UDP_RATE:-}

# Docker Desktop on Windows wants C:/... for bind mounts.
hostpath() { (cd "$1" && (pwd -W 2>/dev/null || pwd)); }

build="$here/.build"
mkdir -p "$build/bin" "$build/cfg" "$OUT/runs" "$OUT/logs" "$OUT/configs"

# Results are never written over: a second session goes to another OUT, or
# adds repetitions to this one (REP_FROM), or repeats the named runs (ONLY).
if [ -n "$REVS" ] && [ "$REP_FROM" = 1 ] && [ -z "${ONLY:-}" ] && [ -n "$(ls "$OUT/runs")" ]; then
	echo "$OUT/runs has results already: set OUT, or REP_FROM to add repetitions" >&2
	exit 2
fi

image_args=()
[ -z "$NETEM" ] || image_args=(--build-arg "TOOLS=iproute2")

if [ -n "$REVS" ] && [ -z "${SKIP_BUILD:-}" ]; then
	echo "== fetch Xray and sing-box (clients; pinned, sha256 checked)"
	docker run --rm -v "$(hostpath "$here"):/c" "$ALPINE_IMAGE" sh /c/fetch.sh /c/.build/bin
	rm -f "$build/bin"/rev-* "$build/bin"/udpsat-*
	git_repo=$(hostpath "$repo")
	: >"$build/revs.txt"
	for r in $REVS; do
		label=${r%%=*}
		commit=$(git -C "$git_repo" rev-parse --verify "${r#*=}^{commit}")
		echo "== build $label = $(git -C "$git_repo" log -1 --format='%h %s' "$commit")"
		git -C "$git_repo" log -1 --format="$label = %h, %cs, %s" "$commit" >>"$build/revs.txt"
		# git archive, not a checkout: the commit as it is, nothing uncommitted
		git -C "$git_repo" -c core.autocrlf=false archive --format=tar "$commit" |
			docker run --rm -i ${BUILD_CPUS:+--cpus "$BUILD_CPUS"} -e GO_P="${GO_P:-}" \
				-v "$GOMOD_VOL:/go/pkg/mod" -v "$GOCACHE_VOL:/root/.cache/go-build" \
				-v "$(hostpath "$here/.."):/harness" "$GO_IMAGE" \
				sh /harness/compare/build-rev.sh /harness/compare/.build/bin "$label" "$(git -C "$git_repo" rev-parse --short "$commit")"
	done
	echo "== build cmp"
	docker run --rm -e CGO_ENABLED=0 -e GOAMD64=v3 -e GOTOOLCHAIN=local -v "$GOCACHE_VOL:/root/.cache/go-build" \
		-v "$(hostpath "$here"):/c" -w /c "$GO_IMAGE" go build -buildvcs=false -trimpath -o .build/bin/cmp ./cmd/cmp
	cp "$here/Dockerfile" "$build/Dockerfile"
	docker build -q ${image_args[@]+"${image_args[@]}"} -t "$IMAGE" "$(hostpath "$build")" >/dev/null
fi
[ -z "$REVS" ] || cp "$build/revs.txt" "$OUT/revs.txt"

if [ -z "$REVS" ] && [ -z "${SKIP_BUILD:-}" ]; then
	echo "== fetch Xray, sing-box and mihomo (pinned, sha256 checked)"
	docker run --rm -v "$(hostpath "$here"):/c" "$ALPINE_IMAGE" sh /c/fetch.sh /c/.build/bin
	echo "== build Citrus (release flags) and cmp"
	ver=$(git -C "$(hostpath "$repo")" rev-parse --short HEAD 2>/dev/null || echo unknown)
	if [ -n "$(git -C "$(hostpath "$repo")" status --porcelain -- . ':!test/bench/compare' 2>/dev/null)" ]; then ver="$ver-dirty"; fi
	if [ "${BUILD:-}" = host ]; then
		# the host's Go (CI: the pinned toolchain of .github/scripts/setup-go.sh)
		CITRUS_VERSION="$ver" SRC="$repo" sh "$here/build.sh" "$build/bin"
	else
		docker run --rm -e CITRUS_VERSION="$ver" \
			-v "$GOMOD_VOL:/go/pkg/mod" -v "$GOCACHE_VOL:/root/.cache/go-build" \
			-v "$(hostpath "$repo"):/src" "$GO_IMAGE" sh /src/test/bench/compare/build.sh /src/test/bench/compare/.build/bin
	fi
	cp "$here/Dockerfile" "$build/Dockerfile"
	docker build -q ${image_args[@]+"${image_args[@]}"} -t "$IMAGE" "$(hostpath "$build")" >/dev/null
fi

server=$NAME-server client=$NAME-client sink=$NAME-sink
cleanup() {
	docker rm -f "$server" "$client" "$sink" >/dev/null 2>&1 || true
	docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup
docker network create --subnet "$SUBNET.0/24" "$NET" >/dev/null

cfg=$(hostpath "$build/cfg")
out=$(hostpath "$OUT")
rm -rf "$build/cfg"/*
docker run --rm -e CMP_NET="$SUBNET" -v "$cfg:/cfg" -v "$out:/results" "$IMAGE" /opt/bin/cmp gen -out /cfg -redacted /results/configs

# NET_ADMIN lets the QUIC servers and clients (Hysteria2, TUIC) raise their
# UDP socket buffers past net.core.rmem_max (SO_RCVBUFFORCE), as they do on a
# real host; it does not change anything for TCP.
common=(--network "$NET" --ulimit nofile=1048576:1048576 --cap-add NET_ADMIN -e CMP_NET="$SUBNET"
	--sysctl net.ipv4.ip_local_port_range="1024 65000" --sysctl net.ipv4.tcp_tw_reuse=1
	--sysctl net.ipv4.ip_local_reserved_ports="1080-1082,9000-9099")

docker run -d --name "$sink" "${common[@]}" --ip "$SUBNET.20" --cpuset-cpus "$SINK_CPUS" --memory 4g \
	-v "$cfg:/cfg:ro" "$IMAGE" /opt/bin/cmp sink -cfg /cfg >/dev/null
# The client reads the server's cgroup (CPU, memory) and /proc (RSS) of the host VM.
docker run -d --name "$client" "${common[@]}" --ip "$SUBNET.30" --cpuset-cpus "$CLIENT_CPUS" --memory 8g \
	--cgroupns=host --pid=host -v /sys/fs/cgroup:/hostcg:ro \
	-v "$cfg:/cfg:ro" -v "$out:/results" "$IMAGE" sleep infinity >/dev/null

# impair container peer: NETEM on the container's traffic to the peer, the
# rest goes out as before. One segment per packet (gso_max_segs 1), so that a
# loss takes one TCP segment and not a burst of up to 64 KiB.
impair() {
	docker exec "$1" sh -ec '
		ip link set dev eth0 gso_max_segs 1
		tc qdisc add dev eth0 root handle 1: prio bands 4 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
		tc qdisc add dev eth0 parent 1:4 handle 40: netem limit 100000 '"$NETEM"'
		tc filter add dev eth0 parent 1: protocol ip u32 match ip dst '"$2"'/32 flowid 1:4'
}
[ -z "$NETEM" ] || impair "$client" "$SUBNET.10"

cgdir() {
	local id
	id=$(docker inspect -f '{{.Id}}' "$1")
	for d in "/hostcg/docker/$id" "/hostcg/system.slice/docker-$id.scope"; do
		if docker exec "$client" test -d "$d"; then echo "$d"; return; fi
	done
	echo "no cgroup directory for $1" >&2
	exit 1
}
client_cg=$(cgdir "$client")
sink_cg=$(cgdir "$sink")

# the environment of the first repetitions stays in env.txt
envtxt=$OUT/env.txt
[ "$REP_FROM" = 1 ] || envtxt=$OUT/env-rep$REP_FROM.txt
{
	echo "date: $(date -u +%FT%TZ)"
	if [ -n "$REVS" ]; then
		cat "$OUT/revs.txt"
	else
		echo "citrus: $(docker run --rm "$IMAGE" /opt/bin/citrus -v | head -1)"
		echo "mihomo: $(docker run --rm "$IMAGE" /opt/bin/mihomo -v | head -1)"
	fi
	[ -z "$NETEM" ] || echo "netem, each direction between client and server: $NETEM"
	echo "sing-box: $(docker run --rm "$IMAGE" /opt/bin/sing-box version | tr '\n' ' ' | sed 's/  */ /g')"
	echo "xray: $(docker run --rm "$IMAGE" /opt/bin/xray version | head -1)"
	echo "cpu: $(docker run --rm "$IMAGE" sh -c 'grep -m1 "model name" /proc/cpuinfo | cut -d: -f2' | sed 's/^ //')"
	echo "docker: $(docker version --format 'server {{.Server.Version}}, client {{.Client.Version}}')"
	echo "engine: $(docker info --format '{{.OperatingSystem}}, kernel {{.KernelVersion}}, {{.NCPU}} CPUs, {{.MemTotal}} bytes, cgroup v{{.CgroupVersion}} ({{.CgroupDriver}})')"
	echo "cpusets: server $SERVER_CPUS (memory $SERVER_MEM), client $CLIENT_CPUS, sink $SINK_CPUS"
	echo "skip: $SKIP"
	echo "params: reps $REPS, window $DUR, ramp $RAMP, idle $IDLE, protos [$PROTOS], servers [$SERVERS]"
	if [ "${BUILD:-}" = host ]; then echo "images: host $(go version 2>/dev/null | cut -d" " -f3) (build), $ALPINE_IMAGE (runtime)"; else echo "images: $GO_IMAGE (build), $ALPINE_IMAGE (runtime)"; fi
} | tee "$envtxt"

# server_cfg server proto: the server's config file for the protocol, if it
# has such an inbound (cmp gen writes none otherwise).
server_cfg() {
	local base=${2%-x25519}
	base=${base%-tlsin}
	case $1 in
	xray | singbox) echo "$1/$base.json" ;;
	rev-*) echo "rev/$base.yaml" ;; # one file for all revisions
	*) echo "$1/$base$sfx.yaml" ;;
	esac
}

server_cmd() { # server proto
	local f
	f=/cfg/$(server_cfg "$1" "$2")
	case $1 in
	xray) echo "/opt/bin/xray run -c $f" ;;
	singbox) echo "/opt/bin/sing-box run -c $f" ;;
	mihomo) echo "/opt/bin/mihomo -d /tmp -f $f" ;;
	citrus) echo "/opt/bin/citrus -d /tmp -f $f" ;;
	rev-*) echo "/opt/bin/$1 -d /tmp -f $f" ;;
	esac
}

others() { # running containers besides ours and ALONE_IGNORE
	docker ps --format '{{.Names}}' | grep -vxE "$server|$client|$sink" |
		{ if [ -n "$ALONE_IGNORE" ]; then grep -vE "$ALONE_IGNORE"; else cat; fi; } || true
}

# Waits until the host runs nothing but our containers (and ALONE_IGNORE).
wait_alone() {
	[ -n "$ALONE" ] || return 0
	local others waited=0
	while :; do
		others=$(others)
		[ -z "$others" ] && break
		if [ $waited = 0 ]; then
			echo "   waiting for other containers to finish: $(echo $others)"
			echo "$(date -u +%FT%TZ) $1 waits for: $(echo $others)" >>"$OUT/waits.txt"
		fi
		waited=$((waited + 10))
		sleep 10
	done
	if [ $waited != 0 ]; then
		echo "$(date -u +%FT%TZ) $1 waited ${waited}s" >>"$OUT/waits.txt"
		sleep 5
	fi
}

# PPROF=1: mihomo and Citrus start with log-level debug (which mounts
# /debug/pprof on the external controller); cmp turns the level back to
# warning and saves a CPU profile of every handshake and bulk window to
# $OUT/pprof. Not for the reference numbers: the controller is extra.
if [ -n "${PPROF:-}" ]; then
	for s in mihomo citrus; do
		for f in "$build/cfg/$s"/*.yaml; do
			sed 's|^  "log-level": "warning",|  "external-controller": "0.0.0.0:9090",\n  "secret": "bench",\n  "log-level": "debug",|' "$f" >"${f%.yaml}-pprof.yaml"
		done
	done
fi

# A run that left no result (killed, crashed) is on record too.
record_failure() {
	[ -s "$OUT/runs/$tag.json" ] ||
		printf '{"server": "%s", "proto": "%s", "rep": %d, "error": "the run left no result, see logs/"}\n' \
			"$s" "$proto" "$rep" >"$OUT/runs/$tag.json"
}

read -r -a servers <<<"$SERVERS"
for rep in $(seq "$REP_FROM" $((REP_FROM + REPS - 1))); do
	for proto in $PROTOS; do
		# rotate the server order every repetition, so drift (thermal, the host)
		# does not always hit the same server
		n=${#servers[@]}
		for i in $(seq 0 $((n - 1))); do
			s=${servers[$(((i + rep - 1) % n))]}
			tag="$s-$proto-rep$rep"
			if [ -n "${ONLY:-}" ]; then
				case " $ONLY " in *" $tag "*) ;; *) continue ;; esac
			fi
			case " $SKIP " in *" $s:$proto "*)
				echo "== $tag skipped (SKIP)"
				continue
				;;
			esac
			sfx="" pprof_args=""
			if [ -n "$REVS" ]; then
				pprof_args="-api http://$SUBNET.10:9090 -api-secret bench${PPROF:+ -pprof -pprof-dir /results/pprof}"
			elif [ -n "${PPROF:-}" ] && [ "$s" != xray ] && [ "$s" != singbox ]; then
				sfx=-pprof pprof_args="-pprof -api http://$SUBNET.10:9090 -api-secret bench -pprof-dir /results/pprof"
			fi
			if [ "$proto" != tun-udp ] && [ ! -f "$build/cfg/$(server_cfg "$s" "$proto")" ]; then
				echo "== $tag n/a (no such inbound)"
				continue
			fi
			wait_alone "$tag"
			if [ -e "$OUT/runs/$tag.json" ]; then # repeated by hand: the first result stays on record
				mkdir -p "$OUT/replaced"
				mv "$OUT/runs/$tag.json" "$OUT/replaced/$tag.$(date +%s).json"
			fi
			echo "== $tag ($(date +%T))"
			if [ "$proto" = tun-udp ]; then
				# udpsat is the core and its load in one process, on the server's CPUs
				docker run --name "$server" "${common[@]}" --ip "$SUBNET.10" \
					--cpuset-cpus "$SERVER_CPUS" --memory "$SERVER_MEM" --memory-swap "$SERVER_MEM" \
					-v "$out:/results" "$IMAGE" "/opt/bin/udpsat-${s#rev-}" -server "$s" -rep "$rep" \
					-out "/results/runs/$tag.json" -sink "$SUBNET.20:9000" -dur "$DUR" \
					${UDP_SOURCES:+-sources "$UDP_SOURCES"} ${UDP_RATE:+-rate "$UDP_RATE"} \
					>"$OUT/logs/$tag-server.log" 2>&1 ||
					echo "!! $tag failed" | tee -a "$OUT/failures.txt"
				record_failure
				docker inspect -f 'oom={{.State.OOMKilled}} running={{.State.Running}} restarts={{.RestartCount}} exit={{.State.ExitCode}}' "$server" >"$OUT/logs/$tag-server.state"
				docker rm -f "$server" >/dev/null
				sleep 2
				continue
			fi
			# shellcheck disable=SC2046
			docker run -d --name "$server" "${common[@]}" --ip "$SUBNET.10" \
				--cpuset-cpus "$SERVER_CPUS" --memory "$SERVER_MEM" --memory-swap "$SERVER_MEM" \
				-v "$cfg:/cfg:ro" "$IMAGE" $(server_cmd "$s" "$proto") >/dev/null
			server_cg=$(cgdir "$server")
			[ -z "$NETEM" ] || impair "$server" "$SUBNET.30"
			# ALONE: watch for containers that start during the run
			watch_pid=
			if [ -n "$ALONE" ]; then
				rm -f "$build/others"
				while :; do
					o=$(others)
					[ -n "$o" ] && echo "$o" >>"$build/others"
					sleep 2
				done &
				watch_pid=$!
			fi
			docker exec "$client" /opt/bin/cmp measure -server "$s" -proto "$proto" -rep "$rep" \
				-out "/results/runs/$tag.json" -logs /results/logs \
				-server-cg "$server_cg" -client-cg "$client_cg" -sink-cg "$sink_cg" \
				-dur "$DUR" -ramp "$RAMP" -idle "$IDLE" ${SETTLE:+-settle "$SETTLE"} ${PHASES:+-phases "$PHASES"} ${FP:+-fp "$FP"} \
				${HS_WORKERS:+-hs-workers "$HS_WORKERS"} ${HS_HIGH:+-hs-high "$HS_HIGH"} ${COLD_CLIENTS:+-cold-clients "$COLD_CLIENTS"} $pprof_args ||
				echo "!! $tag failed" | tee -a "$OUT/failures.txt"
			record_failure
			if [ -n "$watch_pid" ]; then
				kill "$watch_pid" 2>/dev/null || true
				wait "$watch_pid" 2>/dev/null || true
				if [ -s "$build/others" ]; then
					echo "!! $tag disturbed by: $(sort -u "$build/others" | tr '\n' ' ')" | tee -a "$OUT/waits.txt"
				fi
			fi
			docker inspect -f 'oom={{.State.OOMKilled}} running={{.State.Running}} restarts={{.RestartCount}} exit={{.State.ExitCode}}' "$server" >"$OUT/logs/$tag-server.state"
			docker logs "$server" >"$OUT/logs/$tag-server.log" 2>&1 || true
			docker rm -f "$server" >/dev/null
			sleep 2
		done
	done
done

if [ -n "$REVS" ]; then
	docker exec "$client" /opt/bin/cmp revs -dir /results
else
	docker exec "$client" /opt/bin/cmp report -dir /results
fi
echo "results in $OUT"
