#!/usr/bin/env python3
"""Собрать один исполняемый файл dist/neurofree.pyz (zipapp, только stdlib).

Запуск:  python3 neurofree/scripts/build_pyz.py
Потом:   python3 dist/neurofree.pyz up
"""

from __future__ import annotations

import shutil
import sys
import tempfile
import zipapp
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent   # корень репозитория
PKG = ROOT / "neurofree"
DIST = ROOT / "dist"

MAIN = '''import sys
from neurofree.cli import main

if __name__ == "__main__":
    sys.exit(main())
'''


def build(target: Path | None = None) -> Path:
    target = target or (DIST / "neurofree.pyz")
    with tempfile.TemporaryDirectory() as tmp:
        staging = Path(tmp) / "app"
        staging.mkdir()
        ignore = shutil.ignore_patterns("__pycache__", "*.pyc", "tests", "certs")
        shutil.copytree(PKG, staging / "neurofree", ignore=ignore)
        (staging / "__main__.py").write_text(MAIN, encoding="utf-8")
        target.parent.mkdir(parents=True, exist_ok=True)
        zipapp.create_archive(
            staging, target=target,
            interpreter="/usr/bin/env python3",
            compressed=True,
        )
    target.chmod(0o755)
    return target


if __name__ == "__main__":
    out = build()
    size = out.stat().st_size / 1024
    print(f"собрано: {out}  ({size:.0f} КБ)")
    print(f"проверка: python3 {out} --version")
    sys.exit(0)
