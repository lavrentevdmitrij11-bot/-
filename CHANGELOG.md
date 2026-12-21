# Changelog

Все заметные изменения проекта. Формат — [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/),
версии — [SemVer](https://semver.org/lang/ru/).

## [1.0.0] — 2026-12-21

Первый публичный выпуск: диагностика слоя блокировки и обход SNI-фильтра.

### Добавлено

- **`up`** — одна команда: диагностика → подбор стратегии → запуск прокси.
- **`doctor`** — определение слоя блокировки: `sni_reset`, `sni_timeout`, `throttle_16k`,
  `geo`, `ip_block`, `freeze`, `dns`. Проверка идёт **объёмом, а не пингом**: тянется реальный
  ответ и считается, на каком байте встал поток.
- **`probe`** — параллельный перебор стратегий фрагментации (15 техник), замер успеха и медианы,
  `--fast` (только вероятные) и `--save` (записать победителя в конфиг).
- **`run`** — локальный mixed-прокси: HTTP CONNECT и SOCKS5 на одном порту, desync только для
  доменов ИИ; `--chain socks5://…` для одновременного desync и выхода через зарубежный узел;
  `--all` для всего трафика; подсказка при серии неудачных соединений.
- **`targets` / `presets`** — 84 домена ИИ (суффиксный матчинг) и список техник.
- Фрагментация внутри SNI: `sni1`, `sni2`, `sni3`, `sni-mid`, `sni1+mid`, `sni1+2`,
  `sni1+delay`, `cap1200+sni1`, `cap64+sni2`; произвольные спеки `sni=1,split=2,delay=20,cap=1200`.
- Конфиг `~/.config/neurofree/config.json` (Windows: `%APPDATA%\neurofree\config.json`).

### Инструменты и проверка

- `neurofree/tools/mockdpi.py` — макет ТСПУ в четырёх режимах: `sni`, `stateful`, `drop`,
  `throttle` (обрыв ровно на 16384 байтах расшифрованных данных).
- `neurofree/tools/tlsserver.py` — локальный TLS-сервер для e2e-проверок, без интернета.
- 23 теста: юнит-тесты разбора ClientHello и e2e через макет DPI (`make test`).
- `make demo` — наглядная демонстрация: `direct` → `sni_reset`, `sni1` → HTTP 200 и 40087 байт.

### Запуск и поставка

- Четыре способа: `python3 -m neurofree up`, launcher'ы (`neurofree.sh` / `neurofree.cmd`),
  один файл `dist/neurofree.pyz` (`make pyz`), установка `pip install -e .` и команда `neurofree`.
- `Makefile` с задачами `up/run/probe/doctor/test/demo/pyz/install/clean`.
- CI: Python 3.9 / 3.11 / 3.13, тесты, CLI, сборка `.pyz`, демонстрация, артефакт.
- Release-workflow: по тегу `v*` собирается `.pyz` и публикуется GitHub Release.

### Документация

- `docs/neyroseti-rf-2026-kak-blokiruyut.md` — пять слоёв блокировки нейросетей в РФ,
  с датами и источниками.
- `docs/obhod-blokirovok-rf-2026.md` — обзор профильных GitHub-проектов и идеи улучшений.

### Известные ограничения

- Не обходит гео-отказ сервиса (403/451), троттлинг «16 КБ» и белые списки — нужен `--chain`
  или двойной хоп.
- Бессилен против stateful-DPI, который пересобирает поток (зафиксировано тестом).
- Не меняет IP-адрес и не является VPN; UDP/QUIC пока не поддерживается.

[1.0.0]: https://github.com/lavrentevdmitrij11-bot/-/releases/tag/v1.0.0
