# neurofree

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

## Документы

- [`docs/neyroseti-rf-2026-kak-blokiruyut.md`](docs/neyroseti-rf-2026-kak-blokiruyut.md) — как в 2026-м блокируют нейросети в РФ: пять слоёв, с источниками и датами.
- [`docs/obhod-blokirovok-rf-2026.md`](docs/obhod-blokirovok-rf-2026.md) — обзор GitHub-проектов для обхода блокировок и идеи их улучшения.
