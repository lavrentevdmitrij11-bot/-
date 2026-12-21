PY ?= python3

.PHONY: help up run probe doctor test demo pyz install clean

help:
	@echo "make up       — диагностика + подбор стратегии + запуск прокси"
	@echo "make run      — только запуск прокси (стратегия из конфига)"
	@echo "make probe    — подобрать стратегию и сохранить"
	@echo "make doctor   — показать слой блокировки"
	@echo "make test     — прогнать тесты (без интернета)"
	@echo "make demo     — демонстрация на макете ТСПУ"
	@echo "make pyz      — собрать dist/neurofree.pyz (один файл)"
	@echo "make install  — pip install -e . (появится команда neurofree)"

up:
	$(PY) -m neurofree up $(ARGS)

run:
	$(PY) -m neurofree run $(ARGS)

probe:
	$(PY) -m neurofree probe --save $(ARGS)

doctor:
	$(PY) -m neurofree doctor $(ARGS)

test:
	$(PY) -m unittest discover -s neurofree/tests -t . -v

demo:
	bash neurofree/scripts/demo.sh

pyz:
	$(PY) neurofree/scripts/build_pyz.py

install:
	$(PY) -m pip install -e .

clean:
	rm -rf dist build *.egg-info neurofree/*.egg-info
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
