# Citrus SDK for iOS — Powered by Citrus

## Build and installation

The SDK requires macOS with full Xcode 16.4 or newer, the pinned Citrus
Go toolchain, and the gomobile version installed by `scripts/sdk/install-gomobile.sh`.
Use the same toolchain manifest as Android/desktop builds. From the repository
root, make the Go bin directory and pinned gomobile/gobind available on PATH:

```sh
bash scripts/sdk/build-ios.sh
```

The output is `dist/ios/Citrus.xcframework`, a **static** framework with an
arm64 device slice and arm64/x86_64 simulator slice. The script verifies actual
architectures with `lipo` and compiles the unsigned demo for device and
simulator. It does not sign, install or execute a VPN. The supported minimum
deployment target is iOS 15.

Link the XCFramework in the **Packet Tunnel Provider extension target**
("Do Not Embed" for a static framework). Add Network Extension capability
(Packet Tunnel) to app and extension, and provision both bundle identifiers
through your Apple Developer team. Use `import Citrus` from Swift and
`#import <Citrus/Citrus.h>` from Objective-C. The public shared SDK API is
exported with the `CISdk` prefix:

```swift
import Citrus
let sdkVersion = CISdkVersion()
```

## Public packet interface

The existing shared SDK remains the control API. The additional handle is
specific to hosts that own IP packet delivery and cannot directly supply a
kernel TUN FD.

1. Initialize once per process, with a writable private Application Support
   directory: `CISdkInitialize(home, &error)`.
2. Call `CISdkStartPacketFlow(yaml, &error)`. The singleton core starts
   before OS settings are installed and returns its own packet-flow handle.
   YAML must configure `tun.enable: true` and `dns.enable: true`.
3. Read `[handle settings]` (JSON: `mtu`, `ipv4`, `ipv6`,
   `dns`, `includedRoutes`, `excludedRoutes`). Install exactly these
   values through `NEPacketTunnelNetworkSettings`, including DNS host routes.
   If a route or settings change fails, stop the core; never report successful
   startup before Network Extension confirms its settings.
4. Feed packets from `readPacketsWithCompletionHandler:` to
   `[handle pushBatch:frames]`; the result is the number accepted. At most
   64 raw IPv4/IPv6 packets per call. Each frame is the unsigned 16-bit
   big-endian byte length followed by raw IP bytes, **not** the utun header.
   Packets are validated for family/length and copied synchronously.
5. On a separate serial worker call `[handle readBatch:64 error:&error]`
   and pass decoded packets and corresponding AF_INET / AF_INET6 families
   into `writePackets:withProtocols:`. ReadBatch waits for the first packet
   and drains currently available packets; it closes with an error on Stop.
6. On underlying network changes call `CISdkResetNetwork(&error)` to flush
   interface/DNS connection caches. A path change cannot preserve arbitrary
   upstream TCP flows; apps should reconnect those flows as necessary.
7. `CISdkStop(&error)` closes the device, unblocks its readers, and releases
   the existing stack. Never reuse a packet-flow handle after Stop.
   UpdateConfig may update rules and proxies while running; changes to TUN
   geometry require stopping, creating a new handle and installing new OS
   settings.

The packet device uses the production `sing_tun` listener and Mipstack,
including its TCP, UDP, DNS-hijack and routing handlers. No private utun
inspection, KVC on packetFlow, or socket scanning is used. Network Extension
owns routes; the provider's outbound sockets use the system uplink. Do not
enable includeAllNetworks or force outbound core sockets through the virtual
interface without confirming the resulting routing behavior.

## Memory and limitations

Each direction holds at most 128 packets; MTU is constrained to 1280–4096
(default 1500 for PacketFlow). Worst-case queued payload is 1 MiB across both
directions, excluding short-lived batch copies and Mipstack/core allocations.
Queue overflow drops packets rather than expanding memory without bound.
`ingressDropped` / `egressDropped` expose these events. The demo reads at
most one outstanding packet-flow batch at a time and uses a synchronous
serialized output write, so it does not accumulate unbounded dispatch work.
These limits are **not** a measurement of total Network Extension RSS.

The iOS build intentionally uses the Mipstack configuration, without the
`with_gvisor` build tag. Consequently the gVisor native stack and Tailscale
outbound (which depends on that tag in Citrus) are not available in this
iOS build. The external PacketFlow adapter itself accepts only Mipstack.
This is not full upstream protocol parity. The adapter only uses public
Network Extension APIs; no full App Store static-symbol audit of all linked
dependencies has been performed.

External packet mode requires Mipstack and static OS route lists; automatic
route management, dynamic route-address-set, and platform-specific UID/MAC
filters are not supported. Citrus rules still route TCP/UDP inside the core.
With `ipv6: true`, install the configured IPv6 tunnel prefix and its routes
even if the first uplink is IPv4-only. An empty IPv6 tunnel prefix fails
startup instead of silently omitting protection. The extension must report
network-settings installation failures and must not signal VPN readiness
until the OS accepts both families. Intentional split routes still apply.

## Manual acceptance on a physical iPhone

1. Build SDK; open `examples/ios/CitrusDemo.xcodeproj`. In Signing &
   Capabilities choose your Team and replace the demo bundle identifiers
   with unique identifiers; suffix the extension ID with `.PacketTunnel`.
2. Confirm Network Extension entitlement is granted in both provisioning
   profiles. Run the CitrusDemo scheme on a physical iPhone.
3. Connect with the sample direct YAML; approve the VPN prompt and confirm
   the app shows Connected. Verify the device VPN indicator.
4. Exercise HTTPS/TCP and UDP (including DNS and QUIC) using a test server
   under your control; inspect IPv4 and IPv6 traffic separately on a dual-stack
   uplink, then repeat with a proxy configured.
5. Switch Wi-Fi ↔ mobile data, including temporary loss of service. Confirm
   new connections work and document any existing connection interruption.
6. Disconnect, confirm no tunnel indicator or continued traffic. Repeat
   connect/disconnect and record extension memory with Xcode Instruments
   or Xcode debugger under a sustained upload/download.
7. Check the Console error log and packet-drop counters on stop; repeat
   with malformed YAML and ensure no VPN is left active.

The demo configuration is intentionally DIRECT and contains no credentials.
Production host apps must store their confidential configuration securely
rather than persist plaintext in VPN providerConfiguration.

Technical references (architecture only, no source copied): ProjectClash
Clash (GPL-3.0), Clash-Adapter (GPL-3.0, public PacketFlow/socketpair design),
swihomo (AGPL-3.0, packet delivery via a core bridge). The implementation
uses Citrus and its own existing Mipstack dependency instead. Citrus is
GPL-3.0; redistribution of a linked SDK must comply with its license and
included dependency notices.
