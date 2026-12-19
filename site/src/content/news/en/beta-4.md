---
title: "The fourth beta: port ranges without the memory bill, and a node that keeps its domain to itself"
description: A QUIC inbound on a thousand ports now takes 5–8 MiB instead of 100–140. The node shows its certificate only to its own names, clients can split the ClientHello, and REALITY's dest can be held to the internet.
date: 2026-12-05
---

The fourth beta release, [`v1.0.0-beta.4`](https://github.com/getmikan/Citrus/releases/tag/v1.0.0-beta.4), is out. It is for those who run nodes: QUIC port ranges no longer eat memory, and a node does not give its domain away to scanners. The full list of changes is in the [changelog](/Citrus/en/changelog/).

## QUIC on a port range ([#200](https://github.com/getmikan/Citrus/pull/200))

Hysteria2, TUIC, shadowquic and the HTTP/3 side of trusttunnel with `port: 20000-40000` run one QUIC server for the whole range. Before, there was a server per port.

- A reply leaves from the port the client last sent to. A Hysteria2 client that hops ports no longer loses its connection on the first hop.
- On 1000 ports without clients: 1005 goroutines instead of 5000, 5–8 MiB of memory instead of 100–140 MiB.
- A single-port inbound is unchanged. Hysteria2 with `realm` keeps a server per port, as before.

The fix follows a report from the mikan panel: on 20,001 ports a node held 100 thousand goroutines and 2.4 GB of heap.

## Splitting the ClientHello ([#204](https://github.com/getmikan/Citrus/pull/204))

`fragment-opts` on VLESS (with TLS or REALITY), Trojan and AnyTLS, with the keys and meaning of ClashFest and SlothClash. The first ClientHello of each TCP connection to the server goes out as TLS records of `length` bytes: all in one write to the socket or, with `delay`, each in a write of its own after a pause. The cuts are made by the desync library, as for the desync outbound.

With `dialer-proxy` there is no splitting. The mikan panel sends `fragment-opts` with its "Split the TLS handshake" setting. More in [Splitting the ClientHello](/Citrus/en/start/fragment/).

## Server

- **`server-names`** ([#205](https://github.com/getmikan/Citrus/pull/205)). VLESS, Trojan and AnyTLS with a certificate give it only to the listed SNIs: an exact name or `*.example.com` for one label. Without SNI (a connection to the bare IP) and with another name the handshake ends in an alert before the certificate is sent, and a scanner does not see the node's domain. An empty list behaves as before.
- **`public-dest` in `reality-config`** ([#206](https://github.com/getmikan/Citrus/pull/206)). Dest is declared a host on the internet. Before each connection its name is looked up, addresses of the host itself and of local networks are dropped, and the address that passed is dialed instead of the name. A name that later starts to resolve into the internal network (DNS rebinding) does not lead there.
- **ALPN `h2` together with a fallback** ([#207](https://github.com/getmikan/Citrus/pull/207), [#208](https://github.com/getmikan/Citrus/pull/208)). VLESS and Trojan on plain TCP offer `h2` when there is a fallback with `alpn: h2`, and those connections get the site in HTTP/2. Without one no ALPN is negotiated. The code is unchanged: the behaviour is pinned by tests, and mihomo, sing-box and Xray clients on such listeners are checked in interop. Why AnyTLS and WebSocket have no `h2` is on the [Fallbacks](/Citrus/en/start/fallbacks/) page.

## utls on `v1.9.0-alpha.1` ([#199](https://github.com/getmikan/Citrus/pull/199))

The getmikan/utls fork is rebuilt on metacubex/utls `v1.9.0-alpha.1`, which mihomo v1.19.34 requires. Fingerprints are unchanged: the ClientHello of every `client-fingerprint` was compared with the old fork, and `chrome` is still Chrome 155.

## What changes for existing configs

- A QUIC inbound on a port range works without batched reads and GSO/ECN from quic-go.
- `fragment-opts`, which used to be skipped, is now applied. `packets` other than `tlshello`, a bad value, a proxy without `tls` or with shadow-tls, restls or jls are config errors.
- `public-dest`, which used to be skipped, is now applied. With it a dest on `localhost`, a loopback or a private address is a config error: REALITY dials dest for every connection, and such an inbound would accept nobody. A dest on the node itself goes without the flag.
- `server-names` without a certificate is a config error.
- Those who embed Citrus as a module need to repeat the new `replace` line for utls.

## Known issues

Hysteria2 with `realm` on a port range still keeps a server per port.

## Next

The plans are on the [Roadmap](/Citrus/en/roadmap/).
