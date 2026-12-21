# -

## Проект: neurofree

`neurofree/` — инструмент для доступа к нейросетям из сетей с фильтрацией: локальный
mixed-прокси (HTTP CONNECT + SOCKS5) с DPI-desync первого пакета, послойная диагностика
блокировки и автоподбор стратегии под провайдера. Python 3.9+, без зависимостей.

```bash
python3 -m neurofree doctor        # какой слой блокировки у вас
python3 -m neurofree probe --save  # подобрать и сохранить стратегию
python3 -m neurofree run           # прокси 127.0.0.1:8899
```

Подробности: [`neurofree/README.md`](neurofree/README.md)

## Документы

- [`docs/neyroseti-rf-2026-kak-blokiruyut.md`](docs/neyroseti-rf-2026-kak-blokiruyut.md) — как в 2026-м блокируют нейросети в РФ: пять слоёв, с источниками и датами.
- [`docs/obhod-blokirovok-rf-2026.md`](docs/obhod-blokirovok-rf-2026.md) — обзор GitHub-проектов для обхода блокировок и идеи их улучшения.
