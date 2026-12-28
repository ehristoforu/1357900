# mimify

Локальный кроссплатформенный инструментарий для исследования и модифицирования
собственного сетевого трафика: декларативное изменение формы и порядка пакетов,
потоковые преобразования, диагностика транспортных протоколов и сетевых стеков.
Работает полностью локально — без VPS, внешних хостов и облачных сервисов.
Профили описываются в TOML, расширения подключаются как WASM-плагины.

Проект предназначен для исследовательских и образовательных задач в области
сетевых технологий на собственном оборудовании и в собственных сетях.
Пользователь самостоятельно отвечает за соблюдение законодательства и правил
использования сетей.

## Возможности

- Userspace-уровень без root: локальный SOCKS5-прокси с потоковыми действиями
  `tlsrec`, `split`, `oob`, `disoob`, `http_mix`, `disorder_lite`, `wssize`,
  `rcvbuf`, `mss`, `drop_sack`, `tls_mod`.
- Packet-level: Linux NFQUEUE + nftables, Windows WinDivert; действия `fake`,
  `multisplit`, `multidisorder`, `hostfakesplit`, `syndata`, `quic_fake`,
  `quic_upgrade`, `ip_frag`, `wnd_size`, `rst`, `drop`, `ttl_set`, `ip_id` и
  модификаторы заголовков `ttl`/`autottl`, `badsum`, `badseq`, `badack`,
  `md5sig`, `ts`, `ip_flags`, `datanoack`.
- Цепочки правил с failover-триггерами (`[[chain]]`), ipset-фильтры, L7 `ssh`/`smtp`.
- Каталог служебных форматов трафика (приманок), категории `decoy:<category>`,
  `file:` и `plugin:`.
- Автоподбор, диагностика сети, детектор 16KB-shaper и синтез chain-профилей.
- WASM-плагины ABI v2, Rust SDK (`plugins/sdk/`), локальные паки профилей и списков.
- TUN-стек на `smoltcp` для Android `VpnService`.
- Меню и короткий CLI в одном бинарнике `mimify` (Windows, Linux, macOS): `mimify`
  без аргументов открывает меню.
- Android-приложение на Kotlin/Compose с выбором сетевого профиля и автоподбором.

## Структура

```
crates/          ядро (proto, payloads, core, userspace, packet, wasm, autopilot, tun, ffi)
clients/desktop/ бинарник mimify (меню + короткий CLI)
clients/android/ Kotlin-приложение
strategies/      встроенные TOML-профили (general, services, profiles)
lists/           нейтральные доменные списки и цели
plugins/         пример WASM-плагина
payloads/        пользовательские приманки (file:)
docs/            quickstart, Android, plugin ABI, WinDivert
```

## Установка

Linux / macOS (скачивает релиз, кладёт `mimify` в `~/.local/bin`, добавляет PATH):

```bash
curl -fsSL https://raw.githubusercontent.com/ehristoforu/1357900/main/install.sh | bash
```

Windows PowerShell (кладёт в `%LOCALAPPDATA%\Programs\mimify\bin`, добавляет PATH):

```powershell
irm https://raw.githubusercontent.com/ehristoforu/1357900/main/install.ps1 | iex
```

Сборка из исходников и удаление:

```bash
curl -fsSL https://raw.githubusercontent.com/ehristoforu/1357900/main/install.sh | bash -s -- --source
curl -fsSL https://raw.githubusercontent.com/ehristoforu/1357900/main/install.sh | bash -s -- --uninstall
```

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/ehristoforu/1357900/main/install.ps1))) -FromSource
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/ehristoforu/1357900/main/install.ps1))) -Uninstall
```

Репозиторий и версия задаются через `MIMIFY_REPO`, `MIMIFY_VERSION`, каталог — через `MIMIFY_INSTALL_DIR`.

## Сборка

```bash
cargo build --release -p mimify-cli
```

Бинарник: `target/release/mimify`.

Для packet-level на Windows нужен `WinDivert.dll` рядом с `mimify.exe` и права
администратора. На Linux — root и `nft`.

## Использование

```bash
mimify                          # главное меню
mimify test                     # диагностика сети и проверка профилей
mimify tune --profile mobile-a  # автоподбор профиля под сеть
mimify service status           # статус службы (install/start/stop/restart/uninstall)
mimify run --mode auto          # запуск без меню (этот режим использует служба)
```

Меню покрывает всё остальное: подключение (auto / userspace SOCKS5 / packet),
автопилот, тесты, выбор и проверку профилей, службу, настройки сетевого профиля,
интерфейса, game filter и GSO, списки, пакеты, плагины, приманки, doctor,
explain, сетевые правила nftables и добавление доменов. Публичный CLI сокращён
до `menu` (по умолчанию), `run`, `test`, `tune`, `service`.

Подробности: [docs/quickstart.md](docs/quickstart.md),
[docs/android.md](docs/android.md),
[docs/plugin-abi.md](docs/plugin-abi.md),
[docs/windivert.md](docs/windivert.md).
Правила для нейросетей и разработчиков: [CLAUDE.md](CLAUDE.md),
[strategies/CLAUDE.md](strategies/CLAUDE.md), [plugins/CLAUDE.md](plugins/CLAUDE.md).

## Проверка

```bash
cargo fmt --check
cargo check --workspace
cargo test --workspace
```

## Лицензия

[PolyForm Noncommercial 1.0.0](LICENSE) — использование и распространение разрешены только в некоммерческих целях.
