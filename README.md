# neurofree

[![CI](https://github.com/lavrentevdmitrij11-bot/-/actions/workflows/ci.yml/badge.svg)](https://github.com/lavrentevdmitrij11-bot/-/actions/workflows/ci.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![License MIT](https://img.shields.io/badge/license-MIT-green)

Инструмент для доступа к нейросетям (ChatGPT, Claude, Gemini и др.) из сетей с фильтрацией:
локальный прокси с DPI-desync, **послойная диагностика блокировки** и автоподбор стратегии
под вашего провайдера. Python 3.9+, без зависимостей.

```bash
python3 -m neurofree up      # диагностика → подбор стратегии → запуск прокси
```

Дальше прокси `127.0.0.1:8899` в браузере или системе. Подробности —
[`neurofree/README.md`](neurofree/README.md).

Ещё способы запуска:

```bash
./neurofree/neurofree.sh up      # launcher (Linux/macOS); в Windows — neurofree\neurofree.cmd up
make pyz && python3 dist/neurofree.pyz up   # один файл, без установки
pip install -e . && neurofree up            # как обычная команда
make test                        # 23 теста на макете ТСПУ, без интернета
make demo                        # живая демонстрация
```

## Релиз

Версия — в `CHANGELOG.md`, сборка одного файла: `make pyz`. Публикация:

```bash
git tag -a v1.0.0 -m "neurofree 1.0.0" && git push origin v1.0.0
```

По тегу workflow `Release` прогоняет тесты, собирает `neurofree.pyz` и создаёт GitHub Release
с заметками из `CHANGELOG.md`.

## Документы

- [`docs/neyroseti-rf-2026-kak-blokiruyut.md`](docs/neyroseti-rf-2026-kak-blokiruyut.md) — как в 2026-м блокируют нейросети в РФ: пять слоёв, с источниками и датами.
- [`docs/obhod-blokirovok-rf-2026.md`](docs/obhod-blokirovok-rf-2026.md) — обзор GitHub-проектов для обхода блокировок и идеи их улучшения.
