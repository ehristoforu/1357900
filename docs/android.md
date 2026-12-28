# Android-клиент

`clients/android/` — Kotlin/Compose приложение с `VpnService` и нативным ядром
`libmimify_ffi.so`.

## Компоненты

- `org.mimify.client.core.MimifyNative` — JNI-обёртка над `mimify-ffi`.
- `MimifyVpnService` — создаёт TUN (`10.111.222.2/32`, `fd00:1111::2/128`),
  DNS `10.111.222.1` / `fd00:1111::1`, отдаёт fd в `nativeStartTun`, вызывает
  `nativeSetProtectTarget(this)` для защиты выходных сокетов через
  `protectSocket(fd)`, слушает смену сети и в авторежиме перезапускает подбор.
- `NetworkProfile` — выбор нейтрального сетевого профиля:
  `profile-mobile-a`…`profile-mobile-e`, `profile-mobile-alt`,
  `profile-home-a`, `profile-home-b`, `profile-generic`.
- `MainActivity` — выбор сетевого профиля и стратегии, автоподбор, диагностика,
  подключение/отключение.

## Сборка

Нужны Android SDK, NDK 27.2.12479018, Rust с таргетами Android и JDK 17.

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cd clients/android
gradle assembleDebug
```

Gradle-задача `buildRustAll` сама собирает `mimify-ffi` под каждую ABI через
NDK clang и копирует `libmimify_ffi.so` в `jniLibs` перед упаковкой APK.
Путь к Android SDK задаётся `ANDROID_HOME` или `local.properties`.


## Дополнительно

- Настройки в `SharedPreferences`: исключение локальных сетей (`excludeRoute`),
  отбрасывание QUIC, UDP-профиль STUN, автоподключение после загрузки, список
  пакетов вне VPN.
- Быстрая плитка `MimifyTileService`, `BootReceiver`, Leanback-категория для ТВ.
- Сборка native-ядер с `-Wl,-z,max-page-size=16384` для 16KB-страниц Android.
- Экспорт/импорт настроек через буфер обмена (JSON).

## Экраны приложения

- **Подключение** — сетевой профиль, стратегия, подключение/отключение.
- **Авто** — запуск автоподбора и результаты.
- **Диагноз** — canary-матрица, 16KB, DNS/HTTP/QUIC-признаки.
- **Профили** — сохранённые профили автопилота из `autopilot-state.toml`, применение стратегии.
- **Studio** — загрузка TOML стратегии из ядра, редактирование, валидация и сохранение в `<filesDir>/mimify/strategies/`.
- **Настройки** — исключение локальных сетей, QUIC, UDP-профиль STUN, DoH, автоподключение, ручные interface/ssid профиля, per-app, экспорт/импорт JSON и импорт TOML.
