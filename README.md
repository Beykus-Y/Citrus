<h1 align="center">
  <img src="assets/avatars/citrus-lime.png" alt="Citrus" width="160">
  <br>Citrus
</h1>

<p align="center"><b>The core that knows every user.</b></p>

<p align="center">
  <a href="https://getmikan.github.io/Citrus/en/"><img src="https://img.shields.io/badge/docs-getmikan.github.io%2FCitrus-9e8eff?style=flat-square" alt="Docs"></a>
  <a href="https://github.com/getmikan/Citrus/releases/latest"><img src="https://img.shields.io/github/v/release/getmikan/Citrus?include_prereleases&style=flat-square&label=release" alt="Latest release"></a>
  <a href="https://github.com/getmikan/Citrus/actions/workflows/test.yml"><img src="https://github.com/getmikan/Citrus/actions/workflows/test.yml/badge.svg?branch=dev" alt="Tests"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-orange?style=flat-square" alt="GPL-3.0 license"></a>
</p>

<p align="center">
  <a href="https://getmikan.github.io/Citrus/en/">Website</a> ·
  <a href="https://getmikan.github.io/Citrus/">Сайт на русском</a> ·
  <a href="https://getmikan.github.io/Citrus/en/start/getting-started/">Getting started</a> ·
  <a href="https://getmikan.github.io/Citrus/en/changelog/">Changelog</a>
</p>

Citrus is the core of [mikan](https://github.com/Miroshka000/mikan), our fork of
[mihomo](https://github.com/MetaCubeX/mihomo). We taught it to serve many people at once:
it counts everyone's traffic, enforces their limits itself and welcomes both Clash and Xray
apps. The config is the same as mihomo's, so yours will most likely work as it is.

## What Citrus adds to mihomo

mihomo was written as a client: one device, one person. On a mikan node the core is a
server for many people at once, and it needs to know each of them.

- 👥 **[Knows every user.](https://getmikan.github.io/Citrus/en/start/user-stats/)** Each
  person's traffic and addresses are counted inside the core. It reports what matters, such
  as a used-up quota, on its own, and Prometheus metrics show how things are going.
- 🚦 **[Enforces limits itself.](https://getmikan.github.io/Citrus/en/start/user-limits/)**
  Speed, connections, addresses, quota and term are limited on the server, and no client
  config gets around them. When the term ends, a narrow way in can stay open so the person
  can renew without a rush.
- 🔄 **[Changes users on the fly.](https://getmikan.github.io/Citrus/en/start/inbound-users/)**
  A new user connects right away, and a removed one loses their connections at once. The
  listener keeps running, and nobody else notices.
- 🤝 **[Speaks Xray.](https://getmikan.github.io/Citrus/en/compatibility/)** Post-quantum
  REALITY, XHTTP, ECH and fallbacks work the way Xray apps expect. Automated tests run real
  Xray, mihomo and sing-box clients against a Citrus server.
- 🧭 **[Finds a way through.](https://getmikan.github.io/Citrus/en/start/chains/)** A cascade
  carries traffic through several servers and shows which hop broke. Outbound desync and
  ClientHello fragmentation help in networks with DPI.
- 🔒 **[Closed by default.](https://getmikan.github.io/Citrus/en/security/)** The controller
  opens no port without a key, and an update installs only builds that carry the release
  signature. Servers get a profile without root.

Everything else you know from mihomo is still here: the config format, rules, DNS, TUN,
providers and groups. Dashboards such as MetaCubeXD connect to the controller as before.
Only legacy protocols with long-standing replacements are gone, and a few defaults got
stricter: [what to change when moving](https://getmikan.github.io/Citrus/en/migration/).

## Download and run

Citrus is a single file with no dependencies. Take the build for your system from
[Releases](https://github.com/getmikan/Citrus/releases); files are named
`citrus-<os>-<arch>-<version>`, and Linux also gets `.deb`, `.rpm` and `.pkg.tar.zst`
packages with a systemd service. The [download table](https://getmikan.github.io/Citrus/en/#download)
says which file fits which system.

```shell
citrus -d ~/.config/citrus                  # run with the config.yaml in that folder
citrus -t -f ~/.config/citrus/config.yaml   # test a config before a restart
citrus -v                                   # print the version
```

Where the config lives, how to run Citrus as a service and how to connect a dashboard:
[Getting started](https://getmikan.github.io/Citrus/en/start/getting-started/). Every
config key is annotated in [docs/config.yaml](docs/config.yaml).

## Build from source

You need Go 1.26 or newer.

```shell
git clone https://github.com/getmikan/Citrus.git
cd Citrus
go build -tags with_gvisor -trimpath -o citrus .
./citrus -v
go test ./...
```

On Windows, use `-o citrus.exe`. The Go module path stays `github.com/metacubex/mihomo`, and
internal package names follow upstream, so changes move between the two projects easily;
the product, the binary and the release files are called Citrus. The separate `test/`
module holds integration tests that need Docker fixtures and outside services.

Pull requests go to `dev`, where every change is tested and goes into the next release.
Releases are built from `main`. How to send a change:
[Contributing](https://getmikan.github.io/Citrus/en/project/contributing/).

## SDK for app developers

Embed the same Citrus engine rather than spawning the standalone executable.
The SDK provides Android AAR, iOS XCFramework and desktop shared-library
builds with a stable C ABI. See the [integration guide in English](docs/sdk/README.en.md)
or [Russian](docs/sdk/README.ru.md), and the [C header](sdk/desktop/include/citrus.h)
for desktop consumers. SDK builds and test results are published as artifacts
of the **Citrus SDK** workflow. Compilation does not certify device VPN behavior;
the host app owns OS permissions, VPN lifecycle and its data.

Applications using the library should credit **Powered by Citrus** and follow
the GPL-3.0 distribution obligations described in the integration guide.

## Security

Please report a vulnerability privately, not in an issue: [SECURITY.md](SECURITY.md) says how.
What is already protected, from the controller to signed updates, is on the
[Security](https://getmikan.github.io/Citrus/en/security/) page.

## Credits and license

Citrus is an independent fork of the [MetaCubeX](https://github.com/MetaCubeX) network core,
with its Git history and authorship kept. It builds on work from
[Dreamacro](https://github.com/Dreamacro/clash), [SagerNet](https://github.com/SagerNet/sing-box),
[v2fly](https://github.com/v2fly/v2ray-core), [WireGuard](https://github.com/WireGuard/wireguard-go)
and the other dependencies listed in [go.mod](go.mod).

Citrus is free software under the [GNU GPL-3.0](LICENSE). The license and notice files of
the Go modules a release is built with, and of Go itself, are in `THIRD-PARTY-NOTICES.txt`:
an asset of every release, and in the deb, rpm and pacman packages and the Docker images
under `/usr/share/licenses/citrus/`. The Docker image made from `Dockerfile` also carries
`GEODATA-NOTICES.txt` there, for the GeoIP and GeoSite files it comes with.
