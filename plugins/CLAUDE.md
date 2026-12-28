# Правила создания WASM-плагинов mimify для ИИ-агентов

Плагин — `.wasm`-модуль без WASI, который ядро загружает из
`<config-dir>/plugins/*.wasm` (обычно `~/.config/mimify/plugins`,
Windows `%APPDATA%\mimify\plugins`) и исполняет в `wasmi` с лимитами.
Этот файл — инструкция для нейросетей и разработчиков.

## Типы плагинов

Манифест JSON: `{"name": "...", "kind": "...", "description": "..."}`.

- `payload` — генерирует байты приманки для `payload = "plugin:<name>"`.
- `action` — пользовательское действие для `{ action = "plugin", name = "..." }`.
- `matcher` — дополнительный матчер для `[match] matchers = [{ name = "...", params = {} }]`.

`name` должно быть непустым и уникальным среди загруженных плагинов.
Ядро проверяет, что `kind` совпадает с местом вызова.

## Обязательные экспорты ABI

```
memory                      линейная память
mimify_abi_version() -> i32 опционально; должен вернуть 1 или 2
mimify_manifest() -> i64    упакованный (ptr, len) JSON-манифеста
mimify_alloc(size: i32) -> i32  буфер для запроса; < 0 при ошибке
mimify_invoke(op: i32, ptr: i32, len: i32) -> i64  обработка запроса
```

Упаковка `(ptr, len)`: `((ptr as u64) << 32) | (len as u64)`.
`ptr` — смещение в линейной памяти гостя.

`op`: `1` — payload, `2` — action, `3` — matcher.

## Формат запроса и ответа

Запрос, который хост пишет в память через `mimify_alloc`:

```
u32 meta_len (little-endian) | meta JSON (UTF-8) | raw bytes
```

Ответ лежит в памяти гостя и упакован тем же `(ptr << 32) | len`:

```
u32 meta_len (little-endian) | meta JSON (UTF-8) | raw bytes
```

Метаданные запроса по операциям:

- `op = 1` (payload): `kind`, `name`, `host`, `sni`, `len`, `params`.
  `raw` пуст. Ответ: `raw` — сгенерированные байты; `meta` может быть `{}`.
- `op = 2` (action): `kind`, `name`, `mode` (`userspace`/`packet`), `host`,
  `port`, `proto`, `params`, `payload_len`, `raw_packet_len`.
  `raw` = payload, затем (в packet-режиме) исходный пакет.
  Ответ `meta` понимает поля:
  - `drop_original` (bool) — не отправлять оригинал;
  - `delay_ms` (0..5000) — задержка;
  - `low_ttl_first` (bool) — сначала low-TTL копия;
  - `chunks` (массив длин) — разбить `raw` ответа на части;
  `raw` — данные для отправки. Без `chunks` весь `raw` считается одной частью.
- `op = 3` (matcher): `kind`, `name`, `host`, `port`, `proto`, `params`,
  `payload_len`; `raw` — payload. Ответ `meta`: `{"matched": true|false}`.

## Host-импорты (только ABI v2, опционально)

Модуль импорта `"mimify"`:

- `mimify_random(ptr: i32, len: i32) -> i32` — заполнить память случайными
  байтами, вернуть `len` или отрицательное при ошибке;
- `mimify_log(ptr: i32, len: i32)` — записать до 4096 байт в лог хоста
  (хранится до 128 записей);
- `mimify_payload_resolve(name_ptr: i32, name_len: i32, out_ptr: i32, out_cap: i32) -> i32`
  — получить встроенную приманку по имени; вернуть длину, отрицательное —
  ошибка или нехватка буфера (`-needed`).

Плагин изолирован от сети, файлов, системных часов и окружения.
Не запрашивай другие импорты и не используй WASI.

## Лимиты и безопасность

- Память: 8 MiB; fuel: 50 000 000 на вызов; запрос/ответ: до 1 MiB.
- Выход за границы памяти, переполнение указателей и слишком длинный ответ —
  ошибка загрузки/вызова. Всегда проверяй `len` и границы буферов.
- Нет динамического выделения памяти в `no_std` примерах: используй статические
  буферы или собственную арену.
- `mimify_alloc` должен вернуть валидный указатель на область не меньше `size`
  или отрицательное число.
- Не зависай и не делай тяжёлых циклов: fuel ограничен.
- Возвращай корректный JSON в `meta` (без комментариев и лишних полей).

## Создание плагина

Шаблон в меню: **Материалы → Плагины → Создать шаблон** (тип
`payload`/`action`/`matcher`, язык `wat`/`rust`). Там же: проверка, тест, список.

Rust-плагин (рекомендуется):

- отдельный crate с `[workspace]` в `Cargo.toml`, `crate-type = ["cdylib"]`,
  `panic = "abort"`, `#![no_std]`, без зависимостей;
- цель `wasm32-unknown-unknown`;
- экспорты с `#[no_mangle] pub extern "C"`; память — статические буферы;
- сборка:

```bash
rustup target add wasm32-unknown-unknown
cargo build --release --target wasm32-unknown-unknown \
  --manifest-path plugins/rust-example/Cargo.toml
```

SDK: `plugins/sdk/` (`mimify-plugin-sdk`) даёт `ABI_VERSION`, коды операций,
`pack`, `write_envelope`, `request_parts`, `random_bytes`, `log`,
`payload_resolve` и подключается как path-зависимость или копированием.
Примеры: `plugins/rust-example/`, `plugins/example-payload.wat`.
Подробный ABI: `docs/plugin-abi.md`.

WAT-плагин: скомпилируй `plugins/example-payload.wat` в `.wasm` через
`wat2wasm`/`wasm-tools` и положи в `<config-dir>/plugins/`.

## Использование в стратегиях

```toml
[[rule]]
proto = "tls"
port = 443
mode = "packet"
steps = [
  { action = "fake", payload = "plugin:rust-example", ttl = 5, fooling = ["badseq"] },
]
```

Action-плагин:

```toml
steps = [
  { action = "plugin", name = "my-action", custom_field = "value" },
]
```

Matcher-плагин в `[match]`:

```toml
matchers = [{ name = "my-matcher", params = { mode = "strict" } }]
```

## Требования к качеству

- Детерминированность: payload/action должны зависеть только от входа и
  `mimify_random`/`mimify_payload_resolve`; не использовать время.
- Минимальный ответ: не возвращать лишние байты, проверять длину `raw`.
- Для action разбиение на части должно точно покрывать `raw` (сумма `chunks`
  не больше длины `raw`).
- Для matcher возвращать `matched` булевым значением.
- Не коммитить скомпилированные `.wasm`, если они не являются примером.
- После сборки проверить плагин в меню: **Материалы → Плагины → Проверить
  плагин / Тест плагина**; для payload — **Материалы → Приманки → Показать
  приманку** с `plugin:<name>`.
