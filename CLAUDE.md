# mimify — правила работы для Claude и других ИИ-агентов

## Суть проекта

`mimify` — локальный кроссплатформенный инструментарий для исследования и
модифицирования собственного сетевого трафика: декларативное изменение формы и
порядка пакетов, потоковые преобразования и диагностика сетевых стеков.
Работает без VPS, внешних хостов и облачных релеев. Форматы трафика описываются
приманками (Git, почта, БД, CDN, DNS/NTP/STUN, SSH и т.д.), профили задаются в
TOML, расширения подключаются как WASM-плагины.

- Язык общения с пользователем: русский.
- Основной стек: Rust workspace + Kotlin/Compose Android-клиент.
- Профили: декларативные TOML (`strategies/`).
- Расширения: WASM-плагины ABI v1/v2 (`plugins/`).
- Лицензия: PolyForm Noncommercial 1.0.0 (`LICENSE`). Код только для
  некоммерческого использования; не удалять `LICENSE` и уведомления.

## Позиционирование и терминология

Проект позиционируется как нейтральный исследовательский инструментарий для
работы с собственным трафиком. Во всех файлах, UI, описаниях, идентификаторах,
списках и тестовых данных:

- Использовать нейтральные формулировки: «модифицирование/преобразование
  трафика», «сетевые исследования», «профиль», «приманка», «обработка»,
  «диагностика».
- Не использовать лексику из области сетевых ограничений, инспекции
  пакетов, фильтрации и имитации сторонних сервисов — ни по-русски,
  ни по-английски.
- Не указывать в репозитории конкретные внешние сервисы и ресурсы
  как цели обработки. Для примеров и тестов использовать только домены
  `example.com`, `example.org`, `example.net` и их поддомены, а также
  нейтральные `www.iana.org`, `www.rfc-editor.org`.
- Служебные ключевые слова nftables и командлеты PowerShell не переименовывать,
  даже если они совпадают с запрещённой лексикой: это синтаксис платформ.
- Добавляя функцию, зависимость или текст, проверять, что она не меняет
  нейтральное исследовательское позиционирование проекта.

## Жёсткие ограничения

- Не запускать `cargo build`, `cargo test`, `gradle` и другие тяжёлые сборки на
  слабой машине пользователя, если он явно не разрешил. Проверка выполняется в CI.
- Не выполнять `git push` без прямой просьбы пользователя.
- Коммиты — только по просьбе пользователя, атомарные, Conventional Commits,
  с телом `Co-authored-by: Claude <noreply@anthropic.com>`.
- Не коммитить `.env`, ключи, сертификаты, `local.properties`, `*.apk`, `*.so`,
  `*.dll`, `*.sys`, `target/`, `build/`, `.gradle/`, `conf.env`, `examples/`.
- Не использовать `rm -rf` и другие разрушительные системные команды.
- `examples/` — сторонние референсы, только для чтения, всегда в `.gitignore`.
- Не добавлять VPS, прокси-серверы, облачные API и внешние хосты: проект локальный.
- Не добавлять секреты и не печатать их в логах/ошибках.

## Качество кода

- Код без inline-комментариев: смысл раскрывается именами, типами, структурой.
- Явно обрабатывать все ошибки; пустых `catch`/игнорирования ошибок не оставлять.
- Файлы больше 300 строк делить на логические подмодули.
- Держать архитектуру компактной: без лишних абстракций и тяжёлых зависимостей.
- Новые зависимости — только когда они действительно нужны, с обоснованием.
- Публичные типы и функции проектировать типобезопасно; в Kotlin избегать `Any`.
- Не менять несвязанные файлы и не делать косметических переписываний без задачи.
- При изменении поведения обновлять минимально нужную документацию.

## Архитектура и границы

```
crates/mimify-proto/      разбор/сборка TLS, HTTP, QUIC, DNS, STUN, IP/TCP/UDP, pos
crates/mimify-payloads/   встроенные приманки, decoy-категории, file:/plugin:
crates/mimify-core/       TOML-профили, валидатор, движок, ресурсы, реестры
crates/mimify-userspace/  SOCKS5 + потоковые преобразования без root
crates/mimify-packet/     packet-план, модификаторы заголовков, Linux NFQUEUE+nft, Windows WinDivert
crates/mimify-autopilot/  canary-пробы, диагностика, tune, сетевые профили, synth
crates/mimify-wasm/       хост wasmi, ABI v1/v2, лимиты памяти/fuel
crates/mimify-tun/        smoltcp TUN для Android, UDP/DNS/QUIC-политики
crates/mimify-ffi/        JNI и C ABI
clients/desktop/          бинарник mimify: меню + короткий CLI
clients/android/          Kotlin/Compose VpnService-клиент
strategies/               встроенные TOML (general, services, profiles)
lists/                    нейтральные доменные/IP списки и цели
plugins/                  примеры, SDK, ABI-документация
schemas/                  JSON Schema стратегий
scripts/                  release.sh и вспомогательные скрипты
install.sh, install.ps1   установщики через curl/PowerShell в PATH
```

### Платформы

- Linux: userspace SOCKS5 + packet-level NFQUEUE/nftables (root).
- Windows: userspace SOCKS5 + packet-level WinDivert (администратор,
  `WinDivert.dll` и `WinDivert64.sys` рядом с `mimify.exe`).
- macOS: только userspace (packet-level не поддерживается).
- Android: `VpnService` + TUN fd в `mimify-tun` (`smoltcp`), только userspace.

### CLI и меню

Публичный CLI намеренно короткий:

- `mimify` / `mimify menu` — главное интерактивное меню (режим по умолчанию);
- `mimify run` — прямой запуск (используется службой и скриптами);
- `mimify test` — диагностика и проверки;
- `mimify tune` — автопилот/подбор профиля (`--profile` — ключ сетевого профиля);
- `mimify service` — install/uninstall/start/stop/restart/status.

Не возвращать удалённые команды (`tui`, `proxy`, `strategies`, `payloads`,
`plugins`, `lists`, `doctor`, `diagnose`, `explain`, `schema`, `packs`,
`bench`, `version`, команды управления таблицами nftables). Их функции должны
жить в меню. TUI на `ratatui` удалён; меню реализовано на `crossterm` в
`clients/desktop/src/menu/`. Новые пользовательские функции добавлять в меню,
а не раздувать CLI.

## Профили и списки

- Встроенные профили лежат в `strategies/general`, `strategies/services`,
  `strategies/profiles`; подключаются через `crates/mimify-core/build.rs`.
- Пользовательские профили: `<config-dir>/strategies` переопределяют встроенные.
- Встроенные ID сетевых профилей: `profile-mobile-a`…`profile-mobile-e`,
  `profile-mobile-alt`, `profile-home-a`, `profile-home-b`, `profile-generic`.
- Формат строгий: неизвестные поля верхнего уровня и шагов запрещены.
- Все TOML обязаны проходить валидацию (`parse_strategy`, `Strategies -> Проверить все TOML`,
  JSON Schema в `schemas/strategy.schema.json`).
- Правила создания и полный справочник параметров: `strategies/CLAUDE.md`.
- Не смешивать userspace-only и packet-only действия в одном шаге/режиме.
- `lists/reference.txt` — опорный хост диагностики; `lists/targets.txt` — цели
  автопилота; `lists/list-general.txt` — нейтральные домены сценариев;
  `lists/list-direct.txt` — домены, исключаемые из обработки. Держать их
  содержимое нейтральным (только `example.*`, IANA/RFC Editor).

## Плагины

- WASM без WASI; ABI v1/v2, манифест JSON, экспорты `memory`,
  `mimify_manifest`, `mimify_alloc`, `mimify_invoke`, опционально
  `mimify_abi_version`.
- Типы: `payload`, `action`, `matcher`. Лимиты по умолчанию: память 8 MiB,
  fuel 50 000 000, запрос/ответ до 1 MiB.
- Плагины кладутся в `<config-dir>/plugins/*.wasm`.
- SDK: `plugins/sdk/`; примеры: `plugins/rust-example/`, `plugins/example-payload.wat`.
- Подробности ABI: `docs/plugin-abi.md`; правила создания: `plugins/CLAUDE.md`.

## Документация

Оставлять только нужное: `README.md`, `LICENSE`, `docs/quickstart.md`,
`docs/android.md`, `docs/plugin-abi.md`, `docs/windivert.md`,
`CLAUDE.md`, `strategies/CLAUDE.md`, `plugins/CLAUDE.md`.
Не возвращать удалённые архитектурные описания, roadmap, FAQ, бенчмарки и
историю миграций. Документация должна соответствовать текущему CLI и меню.

## Сборка и проверки

Локально запускать только на машине с toolchain и с разрешения пользователя:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo check --workspace --all-targets
cargo test --workspace
cargo build --release -p mimify-cli
```

Отдельные Rust-крейты вне workspace:

```bash
rustup target add wasm32-unknown-unknown
cargo check --manifest-path plugins/sdk/Cargo.toml --target wasm32-unknown-unknown
cargo check --manifest-path plugins/rust-example/Cargo.toml --target wasm32-unknown-unknown
cargo check --manifest-path fuzz/Cargo.toml --bins
```

Android (JDK 17, Android SDK, NDK 27.2.12479018, Rust Android targets):

```bash
cd clients/android
gradle assembleDebug
gradle assembleRelease
```

Нативная сборка Android задаёт `-Wl,-z,max-page-size=16384` и
`-Wl,-z,common-page-size=16384`; не убирать эти флаги.

## CI, репозиторий и релизы

- GitHub-репозиторий: `https://github.com/ehristoforu/1357900` (публичный,
  ветка по умолчанию `main`, текущая версия `0.0.3`).
- Установщики ссылаются на
  `https://raw.githubusercontent.com/ehristoforu/1357900/main/install.sh` и
  `install.ps1`; переменная `MIMIFY_REPO` по умолчанию `ehristoforu/1357900`.
- `.github/workflows/ci.yml` — проверка всего Rust (fmt, clippy, check, tests,
  release build) на Linux/Windows/macOS, отдельные проверки plugin/fuzz крейтов
  и сборка Android debug APK; запускается на push и pull request.
- `.github/workflows/release.yml` — ручной запуск (`workflow_dispatch`):
  входные `version` (например `0.0.1`), `prerelease`, `description`.
  Патчит версию workspace/Android в раннере, собирает Linux x86_64, Windows
  x86_64, macOS x86_64/arm64 и Android APK, генерирует `SHA256SUMS`,
  публикует GitHub Release с тегом `v<version>`.
- Имена релизных архивов должны соответствовать установщикам:
  `mimify-linux-x86_64.tar.gz`, `mimify-windows-x86_64.zip`,
  `mimify-macos-x86_64.tar.gz`, `mimify-macos-arm64.tar.gz`.
- В обоих workflow обязательны кэши (`Swatinem/rust-cache`, Gradle cache,
  кэш Android Rust target). Не удалять кэширующие шаги.
- Для подписи release APK используется опциональный секрет
  `MIMIFY_KEYSTORE_BASE64` (base64 от keystore) и пароли/алиас
  `MIMIFY_KEYSTORE_PASSWORD`, `MIMIFY_KEY_ALIAS`, `MIMIFY_KEY_PASSWORD`.
  Без секрета собирается unsigned release APK.
- `scripts/release.sh` — локальный аналог упаковки; `install.sh`/`install.ps1`
  скачивают эти артефакты и ставят `mimify` в PATH.
- Релиз запускается только после пуша в `main`:
  `gh workflow run release.yml --repo ehristoforu/1357900 --ref main -f version=0.0.1 -f prerelease=false -f description="..."`.
  Локальные сборки для релиза не запускать — сборка идёт в Actions.

## Правила изменений

1. Сначала прочитать затрагиваемые файлы и существующие тесты.
2. Внести минимальные изменения по задаче, не ломая публичный контракт.
3. Добавить/обновить тесты для логики протоколов, профилей и планировщика.
4. Проверить отсутствие секретов, артефактов сборки и `examples/` в diff.
5. Проверить grep-ом отсутствие запрещённой лексики и конкретных сервисов
   в новых изменениях.
6. Сообщить честно, что проверено, а что не запускалось.
