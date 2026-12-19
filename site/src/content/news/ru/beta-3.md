---
title: "Третья бета: прямые соединения в сетях с DPI, fallbacks как в Xray и второй аудит"
description: Исходящий desync открывает сайты напрямую там, где DPI фильтрует TLS. Сервер прячется за настоящим сайтом, как в Xray, не пускает пользователей в свою сеть и не доверяет перехватывающим CA. А весь код ядра прошёл второй аудит.
date: 2026-11-11
---

Вышел третий бета-релиз [`v1.0.0-beta.3`](https://github.com/getmikan/Citrus/releases/tag/v1.0.0-beta.3). Он о сетях с DPI: клиент умеет ходить на сайты напрямую сквозь фильтрацию, а сервер прячется за настоящим сайтом. Полный список изменений — в [журнале изменений](/Citrus/changelog/).

## Исходящий desync ([#163](https://github.com/getmikan/Citrus/pull/163), [#172](https://github.com/getmikan/Citrus/pull/172), [#180](https://github.com/getmikan/Citrus/pull/180))

`type: desync` — прямое соединение для сетей с DPI: первый TLS ClientHello уходит преобразованным библиотекой [desync](https://github.com/Nemu-x/desync). Методы: `tlsrec`, `split`, `split-delay`, `split-wait`, `disorder`, `oob`, `fake` и UDP-burst; работает на Windows, Linux, macOS и Android.

- Глобальный DIRECT не меняется. Правила и группы выбирают desync как DIRECT; fallback и url-test с VPN-нодой в резерве переключаются, когда desync не проходит.
- Каждый метод сверяется с возможностями ОС, неподдерживаемый — ошибка конфига с причиной.
- На исходящем действует egress guard.

Подробнее — [Desync](/Citrus/start/desync/).

## Сервер

- **Fallbacks как в Xray** ([#159](https://github.com/getmikan/Citrus/pull/159)). У VLESS и Trojan на обычном TCP поток, который не принадлежит входящему, после TLS уходит в `dest`: порт, `host:port` или unix-сокет, с `xver` для PROXY protocol. Выбор по SNI, ALPN и пути. Порт 443 можно делить с сайтом, конфиги Xray с fallbacks переносятся. См. [Fallbacks](/Citrus/start/fallbacks/).
- **`fallback-page`** ([#153](https://github.com/getmikan/Citrus/pull/153)). На WebSocket, gRPC и XHTTP запросы к `/`, которые не относятся к входящему, получают HTML-страницу вместо 404.
- **XHTTP поверх HTTP/3** ([#160](https://github.com/getmikan/Citrus/pull/160)). VLESS-входящий с `xhttp-config` принимает `alpn`, как `tlsSettings.alpn` в Xray: `[h3]` — только QUIC на UDP, `h3` вместе с `h2` или `http/1.1` — UDP на том же порту, что TCP.
- **Egress guard** ([#162](https://github.com/getmikan/Citrus/pull/162)), по умолчанию включён. Пользователи серверных входящих через DIRECT не достают частные и локальные сети, адреса самого хоста и metadata облаков. Проверяются адреса после резолва, прямо перед connect, поэтому DNS rebinding его не обходит. `allow-ips` открывает отдельные адреса или порты.
- **Корневые сертификаты** ([#161](https://github.com/getmikan/Citrus/pull/161)). `tls.ca-roots: both | bundle | system` и `tls.ca-denylist`: цепочки через Russian Trusted Root/Sub CA и казахстанские перехватывающие корни отклоняются.
- **Лимиты** ([#151](https://github.com/getmikan/Citrus/pull/151), [#187](https://github.com/getmikan/Citrus/pull/187)). `speed-group` — общая скорость для нескольких пользователей на любых входящих. Одно соединение sing-mux держит не больше 1024 подпотоков, меняется через `mux-option: { max-streams: N }`.
- **Доступ после окончания подписки** ([#189](https://github.com/getmikan/Citrus/pull/189)). Вместо отключения пользователь получает только Telegram, оплату и страницу подписки с малыми скоростью и квотой, всё на ноде. См. [Доступ после окончания подписки](/Citrus/start/grace-access/).

## Второй аудит ядра ([#166](https://github.com/getmikan/Citrus/pull/166)–[#171](https://github.com/getmikan/Citrus/pull/171), [#176](https://github.com/getmikan/Citrus/pull/176)–[#178](https://github.com/getmikan/Citrus/pull/178))

Пройдены `common/`, DNS, `adapter/`, `listener/`, TUN, транспорты, правила с туннелем и самообновление. Часть исправлений:

- Listener'ы REALITY, ShadowTLS, JLS и restls больше не гаснут навсегда при нехватке сокетов; accept-циклы всех входящих повторяют временные ошибки с back-off.
- Неудачный reload не оставляет входящий закрытым после отката.
- Режимы XDrive `local` и `template` отклоняются для прокси из подписок: через них можно было слать запросы на localhost и в LAN и писать в любой путь на диске.
- Битый MRS DomainSet больше не роняет ядро; `DOMAIN,youtube.com` срабатывает и на `YouTube.COM.`.
- Самообновление заменяет ядро атомарно, с откатом.

Отдельно — исправления по сканированию серверной части ([#155](https://github.com/getmikan/Citrus/pull/155), [#156](https://github.com/getmikan/Citrus/pull/156)): авторизация контроллера, SSRF через редиректы, подписанные Ed25519 манифесты самообновления, пины SHA-256 для GEO.

## Исправления

- Windows: TUN с `auto-route` замечает Forwarding и WeakHostSend на исходящем адаптере, пишет предупреждение и шлёт событие `tun.forwarding` ([#157](https://github.com/getmikan/Citrus/pull/157)).
- Egress guard проверяет IPv6-адрес без зоны; ShadowTLS с `wildcard-sni` проверяет SNI и у авторизованного клиента ([#183](https://github.com/getmikan/Citrus/pull/183)).
- Гонка в обновлении провайдеров ([#188](https://github.com/getmikan/Citrus/pull/188)).
- `client-fingerprint: chrome` теперь Chrome 155, как в Xray 26.11.9; прежний профиль — `chrome133` ([#194](https://github.com/getmikan/Citrus/pull/194)).

## Синхронизация с mihomo ([#182](https://github.com/getmikan/Citrus/pull/182), [#197](https://github.com/getmikan/Citrus/pull/197))

Snell v6 (входящий и исходящий), `dns-mode` для TUN, переписанный транспорт Sudoku с лимитами Citrus, изменения mihomo v1.19.34.

## Тесты и CI

- Клиент и сервер sing-box v1.14.4 против Citrus в CI ([#158](https://github.com/getmikan/Citrus/pull/158)).
- Весь inbound-набор под `-race` ([#150](https://github.com/getmikan/Citrus/pull/150)).
- Совместимость с Xray проверяется на v26.11.9 ([#193](https://github.com/getmikan/Citrus/pull/193)).

## Что меняется для существующих конфигов

- На сервере, где пользователи ходили в LAN или на localhost хоста, нужен `allow-ips` или `egress-guard.enable: false`.
- Snell v6 `mode: unsafe-raw` — ошибка конфига; провайдер пропускает такой узел с предупреждением.
- TUN с `auto-route` и префиксом без адреса для DNS не запускается; раньше запускался без DNS.

Остальное — на странице [Переход с mihomo](/Citrus/migration/).

## Известное

Сервер TUIC принимает не больше 2048 потоков на одно QUIC-соединение.
