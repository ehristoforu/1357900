# Plugin ABI

См. также `plugins/CLAUDE.md`, `plugins/rust-example/` и `plugins/example-payload.wat`.

Версия ABI: `2`. Хост принимает плагины ABI `1` и `2`. Модуль не использует WASI.
В ABI v2 поддерживаются опциональные host-импорты из модуля `"mimify"`:

- `mimify_random(ptr: i32, len: i32) -> i32` — заполняет память случайными байтами;
- `mimify_log(ptr: i32, len: i32)` — пишет строку в лог хоста (до 128 записей);
- `mimify_payload_resolve(name_ptr: i32, name_len: i32, out_ptr: i32, out_cap: i32) -> i32`
  — читает встроенную приманку; возвращает длину, отрицательное значение — ошибка
  или нехватка буфера (`-needed`).

## Экспорты

- `memory` — линейная память.
- `mimify_abi_version() -> i32` — опционально; если есть, должна вернуть `1` или `2`.
- `mimify_manifest() -> i64` — указатель и длина JSON-манифеста.
- `mimify_alloc(size: i32) -> i32` — выделение буфера для запроса.
- `mimify_invoke(op: i32, ptr: i32, len: i32) -> i64` — вызов.

Кодирование пары `(ptr, len)`: `((ptr as u64) << 32) | (len as u64)`.

Манифест:

```json
{"name": "example", "kind": "payload", "description": "..."}
```

`kind`: `payload`, `action`, `matcher`.

## Запрос

Буфер, записанный через `mimify_alloc`, содержит:

```
u32 meta_len (little-endian) | meta JSON | raw bytes
```

`op = 1` (payload): `meta` содержит `name`, `host`, `sni`, `len`, `params`;
`raw` пуст. Ответ: `raw` — сгенерированные байты.

`op = 2` (action): `meta` содержит `name`, `mode`, `host`, `port`, `proto`,
`params`, `payload_len`, `raw_packet_len`; `raw` — payload и, для packet-режима,
исходный пакет. Ответ: `meta` может задавать `drop_original`, `delay_ms`,
`low_ttl_first`, `chunks` (массив длин частей в `raw`).

`op = 3` (matcher): `meta` содержит `name`, `host`, `port`, `proto`, `params`,
`payload_len`; `raw` — payload. Ответ: `meta` содержит `matched`.

## Ответ

```
u32 meta_len (little-endian) | meta JSON | raw bytes
```

Ядро проверяет границы указателей, размер ответа (по умолчанию до 1 MiB),
лимит памяти (8 MiB) и fuel (50 000 000 на вызов).

## SDK

`plugins/sdk/` — no_std крейт `mimify-plugin-sdk` с константами ABI (`ABI_VERSION = 2`,
коды операций) и помощниками `pack`, `write_envelope`, `request_parts` для сборки
ответа. Шаблон нового плагина создаётся в меню: **Материалы → Плагины → Создать шаблон**
(тип `payload`/`action`/`matcher`, язык `wat`/`rust`). Проверка и тест —
там же: **Проверить плагин** и **Тест плагина**.

## Сборка плагина на Rust

Готовый шаблон: `plugins/rust-example/` (`#![no_std]`, без зависимостей,
`crate-type = ["cdylib"]`, `panic = "abort"`, отдельный `[workspace]`).

```bash
rustup target add wasm32-unknown-unknown
cargo build --release --target wasm32-unknown-unknown \
  --manifest-path plugins/rust-example/Cargo.toml
```

Результат:

```
plugins/rust-example/target/wasm32-unknown-unknown/release/mimify_plugin_example.wasm
```

Установка и проверка:

```bash
mkdir -p ~/.config/mimify/plugins
cp plugins/rust-example/target/wasm32-unknown-unknown/release/mimify_plugin_example.wasm \
  ~/.config/mimify/plugins/rust-example.wasm
```

После установки: **Материалы → Плагины → Проверить плагин / Тест плагина /
Список плагинов**, а содержимое `plugin:rust-example` — в **Материалы → Приманки**.

Требования к Rust-плагину:

- цель `wasm32-unknown-unknown`, без WASI и host-импортов;
- экспорты `memory`, `mimify_abi_version`, `mimify_manifest`, `mimify_alloc`,
  `mimify_invoke` с `#[no_mangle] pub extern "C"`;
- память под запрос и ответ — статические буферы либо собственная арена;
  стандартный аллокатор не обязателен;
- сборка только в `cdylib`, чтобы получить `.wasm` с экспортом `memory`;
- если плагин лежит внутри дерева `mimify`, добавляйте `[workspace]` в его
  `Cargo.toml`, иначе Cargo попытается включить его в корневой workspace.

Пример использования в стратегии:

```toml
[[rule]]
proto = "tls"
port = 443
mode = "packet"
steps = [
  { action = "fake", payload = "plugin:rust-example", ttl = 5, fooling = ["badseq"] },
]
```

Для action-плагина в `mimify_invoke` обрабатывайте `op = 2`, читайте запрос из
`mimify_alloc`-буфера и возвращайте в `meta` поля `chunks`, `drop_original`,
`delay_ms`, `low_ttl_first`. Для matcher-плагина — `op = 3` и `{"matched": true}`.
