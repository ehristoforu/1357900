# Пользовательские payload-приманки

Файлы `.bin` в этой директории используются стратегиями как `file:<имя.bin>`.
Путь разрешается относительно `<config-dir>/payloads/`; выход за пределы
директории запрещён.

```toml
{ action = "fake", payload = "file:my-decoy.bin", ttl = 5, fooling = ["badseq"] }
```
