# Upcoming release — черновик

Сюда складываем пункты, которые войдут в следующий релиз. Перед релизом переносим в `X-Y-Z.md` и очищаем этот файл.

## EN
### Highlights
- Embedded Telegram WS Proxy for the desktop launcher (tg-ws-proxy-rs): Telegram TCP traffic from `tun-in` goes to the local SOCKS proxy instead of the VPN tunnel; optional "Telegram WS Only" mode; setting in the Settings tab ("Restart VPN to apply").
- WarpScout: new window in the Sources menu scans Cloudflare WARP endpoints and MASQUE H2 SNI, shows working endpoints and adds them to the WARP folder as `masque://` / `wireguard://` links or WG/AWG configs.
- Auto-update checks, template/locale/wintun downloads and release links now use the fork repository; the sing-box core and WARP/Mesa assets still come from upstream. DNS defaults are unchanged.

### Technical / Internal
- `core/build/tgws.go`: pure config injection (`tgws-out` inbound, `tg-ws-proxy` outbound, Telegram CIDR rule before user rules, original `route.final` for the proxy's own traffic).
- `core/tgws_proxy.go`: on-demand download of pinned tg-ws-proxy-rs v2.9.1 (Windows x64/x86, macOS, Linux) with SHA256SUMS check, process lifecycle tied to the classic core.
- `core/warpscout`: binary downloader, `register`, `scan -stream-json`, sequential MASQUE H2 SNI scan, `masque://` / `wireguard://` URI builder and WG/AWG INI config.
- `ui/configurator/dialogs/warp_scout_dialog.go`: WarpScout window; Sources overflow menu entries.

## RU
### Основное
- Встроенный Telegram WS Proxy для ПК-лаунчера (tg-ws-proxy-rs): TCP-трафик Telegram из `tun-in` идёт в локальный SOCKS-прокси вместо VPN-туннеля; опциональный режим «Только Telegram WS»; переключатели в Настройках («Перезапустите VPN, чтобы применить»).
- WarpScout: новое окно в меню Sources сканирует Cloudflare WARP endpoint'ы и MASQUE H2 SNI, показывает рабочие и добавляет их в папку WARP в виде ссылок `masque://` / `wireguard://` или конфигов WG/AWG.
- Проверка обновлений, загрузка шаблона/локалей/wintun и ссылки на релизы теперь идут через репозиторий форка; ядро sing-box и ассеты WARP/Mesa остаются с апстрима. DNS по умолчанию не менялись.

### Техническое / Внутреннее
- `core/build/tgws.go`: чистая инъекция в конфиг (`tgws-out` inbound, `tg-ws-proxy` outbound, правило Telegram CIDR перед пользовательскими, исходный `route.final` для трафика самого прокси).
- `core/tgws_proxy.go`: загрузка по требованию tg-ws-proxy-rs v2.9.1 (Windows x64/x86, macOS, Linux) с проверкой SHA256SUMS, жизненный цикл процесса привязан к classic-ядру.
- `core/warpscout`: загрузчик бинарника, `register`, `scan -stream-json`, последовательный MASQUE H2 SNI-скан, сборка `masque://` / `wireguard://` URI и WG/AWG INI-конфига.
- `ui/configurator/dialogs/warp_scout_dialog.go`: окно WarpScout; пункты в меню Sources.
