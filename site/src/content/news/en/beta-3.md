---
title: "The third beta: direct connections through DPI, Xray-style fallbacks and a second audit"
description: The desync outbound reaches sites directly where DPI filters TLS. The server hides behind a real site as in Xray, keeps users out of its own network and does not trust intercepting CAs. And the whole core went through a second audit.
date: 2026-11-11
---

The third beta release, [`v1.0.0-beta.3`](https://github.com/getmikan/Citrus/releases/tag/v1.0.0-beta.3), is out. It is about networks with DPI: the client can reach sites directly through the filtering, and the server hides behind a real site. The full list of changes is in the [changelog](/Citrus/en/changelog/).

## The desync outbound ([#163](https://github.com/getmikan/Citrus/pull/163), [#172](https://github.com/getmikan/Citrus/pull/172), [#180](https://github.com/getmikan/Citrus/pull/180))

`type: desync` is a direct connection for networks with DPI: the first TLS ClientHello goes out transformed by the [desync](https://github.com/Nemu-x/desync) library. The methods are `tlsrec`, `split`, `split-delay`, `split-wait`, `disorder`, `oob`, `fake` and a UDP burst; it runs on Windows, Linux, macOS and Android.

- The global DIRECT is unchanged. Rules and groups pick desync like DIRECT; fallback and url-test groups with a VPN node in reserve switch over when desync does not get through.
- Each method is checked against what the OS can do, and an unsupported one is a config error that says why.
- The egress guard applies to the outbound.

More in [Desync](/Citrus/en/start/desync/).

## Server

- **Xray-style fallbacks** ([#159](https://github.com/getmikan/Citrus/pull/159)). On VLESS and Trojan over plain TCP a stream that is not the inbound's own goes, after TLS, to `dest`: a port, `host:port` or a unix socket, with `xver` for PROXY protocol. It is chosen by SNI, ALPN and path. Port 443 can be shared with a website, and Xray configs with fallbacks carry over. See [Fallbacks](/Citrus/en/start/fallbacks/).
- **`fallback-page`** ([#153](https://github.com/getmikan/Citrus/pull/153)). On WebSocket, gRPC and XHTTP, requests to `/` that are not the inbound's own get an HTML page instead of a 404.
- **XHTTP over HTTP/3** ([#160](https://github.com/getmikan/Citrus/pull/160)). A VLESS inbound with `xhttp-config` takes `alpn`, like `tlsSettings.alpn` in Xray: `[h3]` is QUIC on UDP only, `h3` next to `h2` or `http/1.1` is UDP on the same port as TCP.
- **Egress guard** ([#162](https://github.com/getmikan/Citrus/pull/162)), on by default. Users of server inbounds cannot reach private and local networks, the host's own addresses and cloud metadata through DIRECT. Addresses are checked after resolution, right before the connect, so DNS rebinding does not get around it. `allow-ips` opens single addresses or ports.
- **Root certificates** ([#161](https://github.com/getmikan/Citrus/pull/161)). `tls.ca-roots: both | bundle | system` and `tls.ca-denylist`: chains through the Russian Trusted Root/Sub CA and the Kazakh interception roots are rejected.
- **Limits** ([#151](https://github.com/getmikan/Citrus/pull/151), [#187](https://github.com/getmikan/Citrus/pull/187)). `speed-group` is one speed shared by several users on any inbounds. One sing-mux connection holds at most 1024 sub-streams, changed with `mux-option: { max-streams: N }`.
- **Access after a subscription ends** ([#189](https://github.com/getmikan/Citrus/pull/189)). Instead of being cut off, the user gets only Telegram, the payment page and the subscription page, at a low speed and quota, all on the node. See [Access after a subscription ends](/Citrus/en/start/grace-access/).

## A second audit of the core ([#166](https://github.com/getmikan/Citrus/pull/166)–[#171](https://github.com/getmikan/Citrus/pull/171), [#176](https://github.com/getmikan/Citrus/pull/176)–[#178](https://github.com/getmikan/Citrus/pull/178))

It covered `common/`, DNS, `adapter/`, `listener/`, TUN, the transports, the rules with the tunnel and self-update. Some of the fixes:

- The REALITY, ShadowTLS, JLS and restls listeners no longer go dark for good when sockets run out; the accept loops of all inbounds retry temporary errors with back-off.
- A failed reload no longer leaves an inbound closed after the rollback.
- The XDrive modes `local` and `template` are rejected for proxies from subscriptions: they could send requests to localhost and the LAN and write to any path on disk.
- A broken MRS DomainSet no longer crashes the core; `DOMAIN,youtube.com` also matches `YouTube.COM.`.
- Self-update replaces the core atomically, with a rollback.

Apart from the audit, fixes from a scan of the server side ([#155](https://github.com/getmikan/Citrus/pull/155), [#156](https://github.com/getmikan/Citrus/pull/156)): controller authorization, SSRF through redirects, Ed25519-signed self-update manifests, SHA-256 pins for GEO data.

## Fixes

- Windows: TUN with `auto-route` notices Forwarding and WeakHostSend on the outbound adapter, logs a warning and sends a `tun.forwarding` event ([#157](https://github.com/getmikan/Citrus/pull/157)).
- The egress guard checks an IPv6 address without its zone; ShadowTLS with `wildcard-sni` checks the SNI of an authorized client too ([#183](https://github.com/getmikan/Citrus/pull/183)).
- A race in provider updates ([#188](https://github.com/getmikan/Citrus/pull/188)).
- `client-fingerprint: chrome` is now Chrome 155, as in Xray 26.11.9; the previous profile is `chrome133` ([#194](https://github.com/getmikan/Citrus/pull/194)).

## Sync with mihomo ([#182](https://github.com/getmikan/Citrus/pull/182), [#197](https://github.com/getmikan/Citrus/pull/197))

Snell v6 (inbound and outbound), `dns-mode` for TUN, the rewritten Sudoku transport with Citrus limits, the changes of mihomo v1.19.34.

## Tests and CI

- A sing-box v1.14.4 client and server against Citrus in CI ([#158](https://github.com/getmikan/Citrus/pull/158)).
- The whole inbound suite under `-race` ([#150](https://github.com/getmikan/Citrus/pull/150)).
- Xray compatibility is checked against v26.11.9 ([#193](https://github.com/getmikan/Citrus/pull/193)).

## What changes for existing configs

- A server whose users reached the LAN or the host's localhost needs `allow-ips` or `egress-guard.enable: false`.
- Snell v6 `mode: unsafe-raw` is a config error; a provider skips such a node with a warning.
- TUN with `auto-route` and a prefix with no address for DNS does not start; it used to start without DNS.

The rest is on [Migrating from mihomo](/Citrus/en/migration/).

## Known issues

The TUIC server accepts at most 2048 streams per QUIC connection.
