# Citrus SDK — Powered by Citrus

Citrus is an embeddable proxy core, not a GUI client. The SDK uses the
existing Citrus engine for protocols, rules, DNS, listeners and traffic; it
does not run a second proxy implementation. The engine is process-global:
load one SDK instance per process and give it an application-owned state
directory. Do not mix it with another independently initialized Citrus core.

## Obtain the SDK

The **Citrus SDK** GitHub Actions workflow produces artifacts for the exact
checked-out source commit. A successful build alone is not device or network
compatibility certification.

| Platform | Artifact | Native targets |
| --- | --- | --- |
| Android | `Citrus-SDK-Android` containing `Citrus.aar` | arm64-v8a, armeabi-v7a, x86_64, x86; Android API 24+ |
| iOS | `Citrus-SDK-iOS` containing `Citrus.xcframework.zip` | arm64 device; arm64/x86_64 simulator; iOS 15+ |
| Linux | `Citrus-SDK-linux-{amd64,arm64}` | x86_64 (v1), AArch64 |
| Windows | `Citrus-SDK-windows-{amd64,arm64}` | x86_64 (v1), ARM64; UCRT |
| macOS | `Citrus-SDK-darwin-{amd64,arm64}` | x86_64 (v1), Apple Silicon; macOS 12+ |

Each package contains the core version, exact source commit, license and
third-party notices, and `SHA256SUMS`. Download and verify alongside the
corresponding source archive. From the extracted directory:

```sh
sha256sum -c SHA256SUMS
# macOS: shasum -a 256 -c SHA256SUMS
```

The version follows Citrus's tag or a development reference plus commit hash;
desktop's `citrus_abi_version()` is independent of the core version. The
workflow uploads immutable Actions artifacts, not automatic public releases.
Inspect each run: a failed platform job may not have an artifact.

The corresponding source artifact contains `SDK-SOURCE-INFO` inside the tarball.
Keep it alongside `go.mod` to build without a Git checkout. Named TUN listeners
are rejected in embedded mode; use the top-level TUN and supply the platform
device through the SDK. Apply Android app filters in `VpnService.Builder`.

## Shared API and lifecycle

Go package: `github.com/metacubex/mihomo/sdk`. The mobile bindings expose the
same service through Go Mobile. Refer to the generated Objective-C/Java
headers and the platform examples for exact language names.

| Go function | Purpose |
| --- | --- |
| `Initialize(homeDir)` | Initialize the engine with its private, writable state directory |
| `ValidateConfig(yaml)` | Parse and validate configuration while stopped |
| `Start(yaml, tunFD)` | Start from YAML; pass -1 when no external TUN descriptor is supplied |
| `UpdateConfig(yaml)` | Apply an updated YAML configuration |
| `Restart(yaml, tunFD)` | Stop and start under the SDK lifecycle |
| `Stop()` | Stop listeners and release active connection/tunnel resources |
| `ResetNetwork()` | Notify core when underlying network changes |
| `Version()`, `State()` | Core build version, lifecycle state |
| `Proxies()`, `Rules()`, `Connections()`, `Traffic()`, `Logs()` | UTF-8 JSON snapshots; not a new network controller |
| `SelectProxy(group, proxy)`, `SetMode(mode)` | Select a member of a group and change rule/global/direct mode |
| `CloseConnection(id)` | Close an existing tracked connection |
| `SetSocketProtector(protector)` | Android platform callback for excluding outbound sockets from its own VPN |

Handle errors from all fallible operations. Keep UI threads free: starting and
updating can require I/O. Use only a configuration the app/user trusts; YAML
can configure listeners, remote providers, DNS and routing. Validating against
core config mechanisms is not a security sandbox and may need resources.
Keep state/config/logs private; avoid logging credentials or sending raw
diagnostics off-device without consent. Embedded mode rejects the external
controller/UI, host iptables/system-clock mutation, automatic geodata updates, standalone redir/tproxy,
server listeners and standalone tunnels. Named client listeners may be http, socks or mixed. It also rejects `dns.listen` (internal
resolver and TUN DNS hijack remain part of the engine). Mobile platform-TUN
geometry is immutable on UpdateConfig; restart to replace it. A parser error
keeps the active configuration. Full parsing and application of a new configuration
quiesce the current traffic generation; existing TCP/UDP flows may reconnect
even after a rejected candidate, and datagrams overlapping the transition may
be dropped. SOCKS/mixed UDP listeners rebind their same endpoints before
readiness; new datagrams after a completed transition are not discarded by an
old blocking receive. The old DNS generation is canceled and its upstream
sockets closed before state/configuration changes. An apply/runtime error can stop the engine,
so check State and recover explicitly. Stop releases the active engine, but
the process-global home and persistent cache identity remain. Recent log
capture is bounded to 256 entries.

Minimal trusted YAML for an application-owned loopback proxy (not a system
VPN):

```yaml
mixed-port: 7890
allow-lan: false
bind-address: 127.0.0.1
mode: rule
dns:
  enable: false
tun:
  enable: false
proxy-groups:
  - name: Example
    type: select
    proxies: [DIRECT, REJECT]
rules:
  - MATCH,Example
```

Use a free port; never enable a LAN listener or administrative controller by
accident. The application owns the UI, OS permissions, route policies and
network lifecycle.

## Android (Kotlin / Java)

Copy the AAR into the app's `libs/` and declare it in the application's Gradle
module:

```kotlin
dependencies {
    implementation(files("libs/Citrus.aar"))
}
```

For app proxy mode, use `io.github.getmikan.citrus.sdk.Sdk` (Java static methods, also available in Kotlin), initialize a
private state directory, and call `Start(yaml, -1)`. For full VPN mode, obtain
user consent through Android's `VpnService.prepare()`, construct and establish
the VPN interface with `VpnService.Builder`, install a socket protector using
`VpnService.protect(fd)` **before** starting the engine, and pass the
established descriptor. Keep the original descriptor owned by the service;
the core uses its own duplicate. Do not pass an arbitrary file descriptor.
Stop core before closing the original interface and handle `onRevoke()`.
Configure actual DNS, IPv4/IPv6 routes, MTU and excluded applications to match
the intended policy. Follow Android's foreground-service and VPN disclosure
requirements. See the Android SDK example under `sdk/examples/android/` in the source tree.

Build from the source checkout with the checksum-pinned Go toolchain described
below, JDK 17, Android compile SDK 36 and NDK r28c (28.2.13676358):

```sh
bash scripts/sdk/build-android.sh
```

AAR verification checks the Java classes and ELF machine/class for all four
native ABIs. It does not prove routing, socket protection, OS permission
handling or traffic on a device.

## iOS (Swift / Objective-C)

Unzip `Citrus.xcframework.zip` and add the XCFramework to the Xcode project and link it to the Network Extension
target. Create a packet-tunnel extension with
`com.apple.developer.networking.networkextension` entitlement
(`packet-tunnel-provider`), a suitable provisioning profile and App Group
only if sharing config/state with the host app. Use a private, writable
container directory. The supplied `NEPacketTunnelProvider` integration
example uses public `NEPacketTunnelFlow` APIs to feed packets to the core and
write responses back; do not use KVC or extract a private utun descriptor.

The provider must set the intended `NEPacketTunnelNetworkSettings`
(DNS, IPv4 and IPv6 routes, MTU), start the packet-flow bridge after settings
are installed, and release the bridge on stop. Forward path changes to the
core. The calling app manages entitlements, VPN configuration and user consent.
Swift and Objective-C callers use the generated framework interface.

Build on macOS with Xcode 16.4 or newer and the pinned Go toolchain. CI uses
`macos-26-intel` and pins Xcode 26.3, cross-compiling the iOS device and
simulator slices:

```sh
bash scripts/sdk/install-gomobile.sh
export PATH="$(go env GOPATH)/bin:$PATH"
bash scripts/sdk/build-ios.sh
```

The framework's device/simulator slices and example compilation can be checked
on CI. A simulator cannot establish that real PacketTunnelProvider TCP/UDP,
DNS, IPv6, network handover, reconnect or memory pressure behavior meets a
physical device's constraints. Use the iOS example and manual acceptance
instructions under `examples/ios/` in the source tree before deployment.

## Desktop (C, C++, Rust, Python, etc.)

Reference ABI: `sdk/desktop/include/citrus.h`. It uses fixed-width status
codes, NUL-terminated UTF-8 input strings, and caller-supplied output pointers.
No Go type crosses the ABI; call `citrus_free_string()` for every allocated
result and error (do not use the caller's allocator). `citrus_abi_version()`
must be 1 before calling v1 methods. Queries return JSON following core data;
do not assume its shape never evolves. Status 0 is success; nonzero codes
indicate core, invalid argument or internal error. If an internal panic occurs,
restart the host instead of assuming state is reusable.

The sample `smoke.c` uses the real shared library, starts a configuration,
selects a proxy and queries results, then stops the core. Pass an existing
application-owned directory for state.

Linux, from the extracted SDK directory:

```sh
cc -Iinclude smoke.c -L. -Wl,-rpath,'$ORIGIN' -lcitrus -o smoke
mkdir -p app-state
./smoke "$(pwd)/app-state"
```

macOS:

```sh
cc -Iinclude smoke.c -L. -Wl,-rpath,@loader_path -lcitrus -o smoke
mkdir -p app-state
./smoke "$(pwd)/app-state"
```

Windows: link via the supplied GNU import archive
(`libcitrus.dll.a`) with mingw/LLVM-Mingw, or generate an MSVC import
library with `lib /def:include\citrus.def /machine:x64 /out:citrus.lib`
(use `arm64` for ARM64). Ship the matching `citrus.dll` with the app.
A dynamic-loading client can instead use `LoadLibraryW` / `GetProcAddress`
and check the ABI. Use trusted absolute library paths and avoid DLL search
path hijacking. The library uses cdecl and is intended to stay loaded for
the application lifetime; repeatedly unloading the embedded Go runtime is
not supported. Stop before process exit.

Core-native desktop TUN remains a configuration/OS capability. Desktop
caller-owned FDs are not interchangeable with Windows handles, and the SDK
does not automatically arrange system VPN privilege, route setup, firewall
rules, VPN permissions or installer packaging.

Build a native target on its host:

```sh
bash scripts/sdk/build-desktop.sh
bash scripts/sdk/test-desktop.sh
```

Cross-build with an appropriate C compiler: e.g.
`GOOS=windows GOARCH=arm64 CC=aarch64-w64-mingw32-clang bash scripts/sdk/build-desktop.sh`.
Use the locked LLVM-MinGW compiler in CI. When hosted macOS ARM64 runners
are unavailable, the Darwin ARM64 dylib and C example are cross-compiled on
Intel macOS, and both binaries' architectures are checked without executing ARM64 code.
Native tests exercise initialization, validation, lifecycle and C ABI
allocation/error behavior; Linux (both architectures), macOS Intel and
Windows x64 also run loopback HTTP through the core. Native ARM64 macOS
execution remains unverified in this fallback. This is not a complete
protocol/TUN acceptance matrix.

## Toolchain, updates and licensing

Use the exact Go archive/checksum in `.github/go-toolchains.txt` via
`.github/scripts/setup-go.sh 1.26` on Actions, and the pinned gomobile
installer in `scripts/sdk/install-gomobile.sh`. Go module versions and
checksums are locked in `go.mod` / `go.sum`; build with `-mod=readonly`.
CI records compiler and target versions (GCC 13 on Ubuntu 24.04, Xcode 26.3 for Apple builds, checksum-pinned LLVM-MinGW on Windows builds), outputs binary architecture checks
and uses the source commit time for the desktop build metadata. Platform
SDKs and runner image revisions can affect binary bytes; do not assume
bit-for-bit identity across different toolchain installations.

Update only after verifying the source commit, checksums, target architecture,
core version, ABI version and release notes. Stop the process before replacing
its library. Preserve app state separately and test old configuration on the
new version. Re-test applicable physical devices for networking and resource
usage; no arbitrary device has been certified by compilation alone.

Citrus is GPL-3.0; the SDK remains part of Citrus and retains its license and
credits. Distribution of an application linked with this library requires
evaluating GPL-3.0 obligations (including corresponding source), not merely
including a badge. Review the licenses in the package, retain applicable
notices and provide corresponding source in the manner required by GPL-3.0.
No proprietary-linking exception is granted by the SDK. Review dependencies
and any platform store's distribution terms before shipping. Credit
**Powered by Citrus** with a link to [Citrus](https://github.com/getmikan/Citrus).

### Lifecycle and provider failures

An unavailable proxy or rule provider is reported in the core logs, not as a
fatal Start/UpdateConfig error; a listener or TUN bind failure is fatal.
State is non-blocking and may return `starting` or `stopping`. Stop cancels
in-flight provider requests. If a third-party transport still owns a worker
after the bounded drain, Stop, ResetNetwork, or UpdateConfig reports a timeout.
Intake stays suspended; retry Stop before starting a new configuration.
Logs respect the configured level (silent means no captured destinations).

The Android AAR rejects `system` DNS (including `dhcp://system` and policy
entries). Use explicit upstream addresses, e.g. from the underlying network's
`LinkProperties.getDnsServers()`; update them when the active network changes.

### In-process controller

Call `Control(method, path, body)` for JSON responses, without opening a
controller TCP or Unix socket. It dispatches the native routes for proxies,
groups, rules, connections and providers. For example, GET a proxy's
`/proxies/{name}/delay?url=...&timeout=...`, or PUT
`/providers/rules/{name}` to refresh it. Percent-encode path segments.
Use `OpenControlStream("/logs")`, `"/traffic"` or `"/events"`; read one
NDJSON record at a time with `Next()` (empty means end) and always `Close()`.
Stop/reload also cancels old streams. The C ABI equivalents are
`citrus_control` and `citrus_control_stream_{open,next,close}`. Only
app-owned control routes are mounted; there is no remote administration API.
