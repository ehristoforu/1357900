# Быстрый старт

## Установка одной командой

Linux / macOS:
```bash
curl -fsSL https://raw.githubusercontent.com/ehristoforu/1357900/main/install.sh | bash
```

Windows PowerShell:
```powershell
irm https://raw.githubusercontent.com/ehristoforu/1357900/main/install.ps1 | iex
```

Скрипты кладут `mimify` в пользовательский каталог, добавляют его в PATH и
запускают меню. После установки достаточно команды `mimify` (или `mimify menu`).

## Linux
```bash
cargo build --release -p mimify-cli
./target/release/mimify
./target/release/mimify run --mode userspace -s userspace-balanced
curl --proxy socks5h://127.0.0.1:1080 https://example.com/
```
Packet-level (нужен root и nftables):
```bash
sudo ./target/release/mimify run --mode packet -s packet-decoy-services
```
Служба systemd:
```bash
sudo mimify service install -s packet-decoy-services
sudo mimify service start
```

## Windows
Скопируйте `WinDivert.dll` и `WinDivert64.sys` рядом с `mimify.exe`, запустите
терминал от администратора:
```powershell
mimify
mimify run --mode userspace -s userspace-balanced
mimify run --mode packet -s packet-decoy-services
mimify service install -s packet-decoy-services
mimify service start
```

## macOS
Packet-level не поддерживается; используйте меню и userspace-режим:
```bash
mimify
mimify run --mode userspace -s userspace-balanced
```

## Android
Соберите APK в `clients/android` (`gradle assembleDebug`), установите, выберите
сетевой профиль и стратегию, нажмите «Подключить». Для автоподбора — «Автоподбор».
Настройки и экспорт/импорт конфигурации находятся в карточке «Настройки».
