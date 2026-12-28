# WinDivert на Windows

1. Скачайте WinDivert нужной версии с официального сайта и распакуйте.
2. Скопируйте `WinDivert.dll` и `WinDivert64.sys` рядом с `mimify.exe` (либо
   поместите каталог с ними в `PATH`).
3. Запускайте `mimify run --mode packet` из консоли администратора.
4. Проверка: **Материалы → Проверка окружения** (doctor) должна показать `windivert: found`.
5. Установка службы: `mimify service install -s <strategy>` (требуются права
   администратора), удаление: `mimify service uninstall`.
