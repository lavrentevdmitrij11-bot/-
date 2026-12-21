# Как участвовать

## Окружение

Нужен только Python 3.9+ — никаких зависимостей и сборки.

```bash
git clone https://github.com/lavrentevdmitrij11-bot/-.git neurofree
cd neurofree
python3 -m neurofree up --no-start   # диагностика и подбор без запуска прокси
make test                            # 23 теста, интернет не нужен
make demo                            # проверка на макете ТСПУ
```

## Правила кода

- Только стандартная библиотека: проект должен ставиться и работать без `pip install`.
- Совместимость с Python 3.9 (в каждом модуле `from __future__ import annotations`).
- Никаких сетевых обращений в тестах: для этого есть `neurofree/tools/` (макет ТСПУ и TLS-сервер).
- Сообщения CLI и документация — по-русски, код и имена — по-английски.
- Новая техника обхода = запись в `PRESETS`, тест в `tests/test_strategies.py` и строка в
  `presets`/README. Новая проверка слоя = ветка в `_classify` и совет в `ADVICE`.

## Перед PR

```bash
make test && make demo && make pyz
git diff --check
```

В описании PR укажите: что проверяли (провайдер/оператор, если есть) и какой слой блокировки
это затрагивает. Если меняете определение слоя — приложите вывод `neurofree doctor`.

## Релиз

1. Обновите `CHANGELOG.md` и `__version__` в `neurofree/__init__.py`.
2. `make test && make demo`.
3. `git tag -a vX.Y.Z -m "neurofree X.Y.Z" && git push origin vX.Y.Z` — workflow `Release`
   соберёт `.pyz` и опубликует GitHub Release.
