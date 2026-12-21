#!/usr/bin/env python3
"""Вырезать из CHANGELOG секцию текущей версии — для заметок к GitHub Release."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
CHANGELOG = ROOT / "CHANGELOG.md"


def section(version: str | None = None, path: Path = CHANGELOG) -> str:
    text = path.read_text(encoding="utf-8")
    blocks = re.split(r"(?m)^## ", text)
    for block in blocks[1:]:
        block = "## " + block
        m = re.match(r"##\s*\[?([0-9][^\]\s]*)", block)
        if not m:
            continue
        if version is None or m.group(1) == version.lstrip("v"):
            return block.strip() + "\n"
    raise SystemExit(f"секция для версии {version!r} не найдена в {path}")


if __name__ == "__main__":
    version = sys.argv[1] if len(sys.argv) > 1 else None
    sys.stdout.write(section(version))
