"""Конфиг: простой JSON в ~/.config/neurofree/config.json."""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import List, Optional

from .aihosts import default_hosts
from .strategies import DEFAULT_STRATEGY


def config_dir() -> Path:
    if os.name == "nt":
        base = os.environ.get("APPDATA") or str(Path.home())
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "neurofree"


def config_path() -> Path:
    return config_dir() / "config.json"


@dataclass
class Settings:
    listen: str = "127.0.0.1:8899"
    strategy: str = DEFAULT_STRATEGY
    hosts: List[str] = field(default_factory=default_hosts)
    match_all: bool = False
    chain: Optional[str] = None          # socks5://user:pass@host:port
    connect_override: Optional[str] = None  # host:port — принудительный апстрим
    verbose: bool = False

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, ensure_ascii=False)

    @classmethod
    def load(cls, path: Optional[Path | str] = None) -> "Settings":
        p = Path(path) if path else config_path()
        if not p.exists():
            return cls()
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"[neurofree] не смог прочитать {p}: {exc}", file=sys.stderr)
            return cls()
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})

    def save(self, path: Optional[Path | str] = None) -> Path:
        p = Path(path) if path else config_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(self.to_json() + "\n", encoding="utf-8")
        return p


def override_host(override: Optional[str]):
    """'1.2.3.4:443' -> ('1.2.3.4', 443)."""
    if not override:
        return None
    host, _, port = override.rpartition(":")
    if not host:
        return (override, 443)
    return (host, int(port))
