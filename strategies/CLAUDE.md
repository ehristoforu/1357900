# Правила создания стратегий mimify для ИИ-агентов

Стратегия — TOML-файл, описывающий, какие преобразования применять к трафику.
Ядро компилирует TOML в `CompiledStrategy` и строго валидирует его. Этот файл —
инструкция для нейросетей и разработчиков, которые создают или меняют стратегии.

## Где лежат стратегии

- `strategies/general/` — общие пользовательские и packet-профили.
- `strategies/services/` — прикладные лабораторные профили (`tls-web`, `web-lab`,
  `udp-lab`, `mail-ssh`).
- `strategies/profiles/` — нейтральные сетевые профили (`profile-mobile-a`…
  `profile-mobile-e`, `profile-mobile-alt`, `profile-home-a`, `profile-home-b`,
  `profile-generic`).
- Пользовательские: `<config-dir>/strategies/*.toml` (по умолчанию
  `~/.config/mimify/strategies/`, Windows `%APPDATA%\mimify\strategies\`).
  Файл с тем же относительным путём переопределяет встроенный.
- Встроенные стратегии подключаются сборочным скриптом
  `crates/mimify-core/build.rs`; достаточно положить `.toml` в `strategies/`.
- `id` в `[meta]` должен быть уникальным. Не дублировать существующие id.
- Схема: `schemas/strategy.schema.json`. Точный парсер:
  `crates/mimify-core/src/strategy.rs` — при расхождениях верить коду.

## Обязательная структура

```toml
[meta]
id = "unique-strategy-id"
description = "краткое описание"
mode = "userspace"

[match]
hostlist = ["lists/list-general.txt"]
exclude_hostlist = ["lists/list-direct.txt"]
exclude_iplist = ["lists/ipset-local.txt"]

[[rule]]
name = "tls-userspace"
proto = "tls"
port = [443, 8443]
mode = "userspace"
steps = [
  { action = "tlsrec", split_at = "midsld" },
  { action = "split", pos = ["1", "sni", "midsld"], delay_ms = 4 },
  { action = "oob", pos = "sni+1", byte = "0x00" },
]
```

Правила валидации:

- Корневой объект допускает только `meta`, `match`, `rule`, `chain`, `masquerade`.
- `[meta]` обязателен: `id` (непустой), `mode` (`userspace` или `packet`),
  `description` (строка).
- `[[rule]]` обязателен `proto` и непустой `steps`; `mode` наследуется из `meta`,
  если не указан; `port` — число, массив чисел или строка `"80,443,8000-8100"`.
- `[match]` допускает только `hostlist`, `exclude_hostlist`, `iplist`,
  `exclude_iplist`, `matchers`. Пути к спискам — относительно корня проекта или
  `<config-dir>`; используй существующие `lists/*.txt`.
- Неизвестные поля в `meta`, `match`, `rule`, `chain`, `chain.groups`,
  `masquerade` и параметрах шагов запрещены.
- Должно быть определено хотя бы одно `[[rule]]` или `[[chain]]`.
- В одном правиле/группе нельзя смешивать userspace-only и packet-only actions.

## Протоколы, порты и режимы

`proto`: `tls`, `http`, `quic`, `dns`, `stun`, `ssh`, `smtp`, `tcp`, `udp`, `any`.

`mode`:

- `userspace` — SOCKS5/TUN (без root; Linux/Windows/macOS/Android);
- `packet` — Linux NFQUEUE+nftables или Windows WinDivert (нужны права).

`proto = "tls"` покрывает TLS ClientHello; `http` — HTTP-запрос;
`quic` — QUIC Initial; `dns`, `stun`, `ssh`, `smtp` — соответствующий L7;
`tcp`/`udp` — любые TCP/UDP; `any` — любой протокол.

## Действия userspace

| action | Обязательные поля | Необязательные поля и ограничения |
|---|---|---|
| `tlsrec` | `split_at` (pos) | режет ClientHello на валидные TLS-записи |
| `split` | `pos` (строка или массив) | `delay_ms` (u64, по умолчанию 0) |
| `oob` | `pos` | `byte` (число 0..255 или `"0x00"`, по умолчанию 0) |
| `disoob` | `pos` | `ttl` (1..255, по умолчанию 5), `byte` |
| `disorder_lite` | `pos` (массив) | `ttl` (1..255, по умолчанию 5) |
| `http_mix` | — | `host_case`, `space_after_colon`, `unix_eol`, `method_pad`, `prefix_eol` (bool), `method_spaces` (u8) |
| `wssize` | — | `clamp` (u32 > 0, по умолчанию 1024), `restore` (u32), `auto` (bool) |
| `rcvbuf` | `init` (u32 > 0) | `restore` (u32) |
| `mss` | `bytes` (64..1460) | — |
| `drop_sack` | — | — |
| `tls_mod` | `mods` (непустой массив) | допустимо: `orig`/`o`, `random`/`rand`/`r`, `dupsid`/`d`, `grease`/`g`, `padencap`/`p`, `rndsni`, `randext`, `msize` |

`tls_mod` и `mods` — алиасы одного поля в `action = "tls_mod"`.

## Действия packet

| action | Обязательные поля | Необязательные поля и ограничения |
|---|---|---|
| `fake` | `payload` | `fake_sni`, `fake_host`, `repeats` (1..64, по умолчанию 1), `ttl` (1..255), `autottl` (строка), `fooling` (массив), `tls_mod` (массив) |
| `multisplit` | `pos` (строка или массив) | `seqovl` (u32), `seqovl_pattern` (строка), `delay_ms` (u64, по умолчанию 0) |
| `multidisorder` | `pos` (строка или массив) | `seqovl`, `seqovl_pattern`, `delay_ms` |
| `hostfakesplit` | `fake_host` (непустой) | `midhost` (bool, по умолчанию true), `pos` (по умолчанию `["midsld"]`), `fooling`, `repeats` (1..64), `ttl`, `autottl`, `seqovl` |
| `syndata` | `payload` | `fake_host`, `fake_sni` |
| `quic_fake` | — | `payload`, `repeats` (1..64, по умолчанию 1), `ttl` (1..255) |
| `ip_frag` | `frag_size` (>= 8) | — |
| `wnd_size` | `size` (1..65535) | `restore` (1..65535) |
| `oob` / `packet_oob` | `pos` | `byte` (по умолчанию 0) |
| `rst` | — | `ttl` (1..255) |
| `drop` | — | — |
| `ttl_set` | `ttl` (1..255) | — |
| `ip_id` | — | `mode`: `zero`, `random` (по умолчанию), `const`/`fixed`; для `const` обязателен `value` (u16) |
| `quic_upgrade` | — | `payload`, `repeats` (1..64, по умолчанию 1), `ttl` (1..255) |
| `plugin` | `name` (непустое) | остальные поля передаются в `params` плагина |

Fooling (массив строк, без дублей): `badsum`, `badseq`, `badack`, `md5sig`,
`ts`, `ip_flags`, `datanoack`.

`payload` в `fake`/`syndata`/`quic_fake`/`quic_upgrade`:

- имя встроенной приманки (полный список — **Материалы → Приманки → Список
  приманок**, например `tls_clienthello_chrome`, `git_smart_http`,
  `stun_binding`, `ntp_v4`, `quic_initial_v1`);
- `decoy:<category>`, где category: `cdn`, `tls`, `git`, `mail`, `db`,
  `telemetry`, `dns`, `stun`, `random`;
- `file:<path>` — файл из `<config-dir>/payloads/`;
- `plugin:<name>` — payload-плагин WASM;
- `auto` — допустимо только при наличии `[masquerade]`; подставляется
  `decoy:<category>` по протоколу.

## Позиции `pos`

Синтаксис: `<anchor>[+N|-N][:repeats[:skip]]`.

- целое число `N` — абсолютное смещение от начала payload; отрицательное — от конца;
- `sni`, `sniext`, `midsld`, `host`, `endhost`, `method`, `method_end`,
  `+h` (начало HTTP-заголовков), `+he` (конец HTTP-заголовков);
- относительные смещения: `sni+1`, `sni-2`, `host+4`, `midsld+1`;
- `:repeats:skip` — несколько позиций с шагом (например `"sni:2:4"`).

Позиции привязаны к протоколу: `sni*` требует TLS ClientHello, `host*` —
HTTP-запрос. Не используй неподходящие якоря.

## Цепочки и failover

```toml
[[chain]]
name = "tls-failover"
circular = false
host_cache = false

[[chain.groups]]
name = "primary"
proto = "tls"
port = 443
mode = "userspace"
timeout_ms = 3000
max_bytes = 65536
failover = ["reset", "timeout", "tls_alert", "zero_eof", "16kb", "any"]
steps = [
  { action = "split", pos = ["sni", "midsld"], delay_ms = 3 },
]

[[chain.groups]]
name = "backup"
proto = "tls"
port = 443
mode = "userspace"
failover = ["reset", "timeout", "any"]
steps = [
  { action = "disoob", pos = "sni", ttl = 5, byte = "0x00" },
]
```

- В `[[chain]]` обязателен непустой массив `groups`; поддерживаются `name`,
  `circular` (ротация групп в автопилоте), `host_cache` (запоминать успешную
  группу для хоста). Форсированная группа: `--strategy <id>#<group>`.
- В `[[chain.groups]]` обязателен непустой `steps`; `proto` по умолчанию `any`,
  `mode` наследуется из `meta`.
- Допустимые `failover`: `reset`, `timeout`, `tls_alert`, `http_status`,
  `http_redirect`, `empty`, `connect`, `16kb`, `zero_eof`, `any`.
- `timeout_ms` — положительное целое (рекомендуется >= 100),
  `max_bytes` — положительное целое.

## Профиль приманок (`[masquerade]`)

```toml
[masquerade]
service = "auto"
max_len = 1500
probability = 100
repeats = 2
```

- `service`: `auto` или категория `cdn`, `tls`, `git`, `mail`, `db`,
  `telemetry`, `dns`, `stun`, `random`.
- `max_len`: 16..65535; `probability`: 1..100; `repeats`: 1..64.
- `repeats` переопределяет `repeats` у `fake`, `quic_fake`, `quic_upgrade`.
- `payload = "auto"` без `[masquerade]` — ошибка компиляции.
- Для `auto` категория выбирается по `proto` правила: TLS→`tls`, HTTP→`cdn`,
  QUIC/TCP→`cdn` или `random`, DNS→`dns`, STUN/UDP→`stun`, SSH/SMTP→`mail`.

## Рекомендации по проектированию

- Сначала выбирай userspace-профиль, если он достаточен: он работает без root
  и на всех платформах, включая Android.
- Packet-профили добавляй отдельным `[[rule]]` с `mode = "packet"`; так один
  файл может содержать оба варианта (см. `strategies/profiles/mobile-a.toml`).
- На TLS обычно комбинируют `tlsrec`/`split`/`oob` (userspace) или
  `fake` + `multisplit`/`multidisorder` (packet); `fake` должен иметь `ttl`
  или `autottl` и осмысленный `fooling`.
- Для HTTP используй `http_mix` и `split` по `host`/`midsld`.
- Для QUIC — `fake` + `quic_fake`/`quic_upgrade` с `ttl`; добавляй отдельное
  правило, иначе UDP-поток не будет обработан.
- Не добавляй в правила домены из `lists/list-direct.txt`; для packet всегда
  исключай `lists/ipset-local.txt`.
- Для 16KB-shaper добавляй `wssize` (userspace) или цепочку с `16kb` failover.
- Не дублируй `id`; `description` пиши коротко по-русски или по-английски.
- Не используй неизвестные поля и действия — парсер отклонит стратегию.

## Проверка перед завершением

1. Убедиться, что TOML парсится и все поля соответствуют таблицам выше.
2. Проверить уникальность `id` и путей списков.
3. В меню: **Стратегии → Проверить все TOML**; при наличии `cargo` —
   тесты `crates/mimify-core`, но без тяжёлой сборки на слабой машине.
4. Для отладки выбора: **Материалы → Разбор хоста** или
   **Стратегии → Показать выбранную**.
5. Не оставлять в репозитории временные TOML и бэкапы.
