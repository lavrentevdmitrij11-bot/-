"""Разбор TLS ClientHello и планирование сегментов для DPI-desync.

Идея: DPI (ТСПУ) читает SNI из ClientHello и, если хост в блок-листе,
рвёт соединение. Мы режем первый пакет так, чтобы полного имени хоста
не было ни в одном отдельном сегменте.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

TLS_HANDSHAKE = 0x16
CLIENT_HELLO = 0x01


class SNINotFound(ValueError):
    """В буфере нет полного TLS ClientHello с SNI."""


def is_tls_client_hello(data: bytes) -> bool:
    return len(data) >= 6 and data[0] == TLS_HANDSHAKE and data[5] == CLIENT_HELLO


def tls_record_length(data: bytes) -> Optional[int]:
    """Полная длина первого TLS-записи или None, если заголовка ещё нет."""
    if len(data) < 5:
        return None
    if data[0] != TLS_HANDSHAKE:
        return None
    return 5 + int.from_bytes(data[3:5], "big")


def find_sni(data: bytes) -> Optional[Tuple[str, int, int]]:
    """Вернуть (host, start, end) — позиции имени хоста в SNI внутри data."""
    if len(data) < 6 or data[0] != TLS_HANDSHAKE:
        return None
    rec_len = int.from_bytes(data[3:5], "big")
    if len(data) < 5 + rec_len:
        return None  # ClientHello не поместился целиком — нужно дождаться
    body = data[5:5 + rec_len]
    if len(body) < 4 or body[0] != CLIENT_HELLO:
        return None
    hs_len = int.from_bytes(body[1:4], "big")
    body = body[:4 + hs_len]
    p = 4
    try:
        p += 2                      # legacy_version
        p += 32                     # random
        p += 1 + body[p]            # session_id
        p += 2 + int.from_bytes(body[p:p + 2], "big")   # cipher_suites
        p += 1 + body[p]            # compression_methods
        if p + 2 > len(body):
            return None
        ext_total = int.from_bytes(body[p:p + 2], "big")
        p += 2
        ext_end = min(len(body), p + ext_total)
        while p + 4 <= ext_end:
            etype = int.from_bytes(body[p:p + 2], "big")
            elen = int.from_bytes(body[p + 2:p + 4], "big")
            p += 4
            if etype == 0x0000:  # server_name
                q = p + 2        # список
                q += 1           # name_type
                nlen = int.from_bytes(body[q:q + 2], "big")
                q += 2
                raw = body[q:q + nlen]
                try:
                    host = raw.decode("idna").rstrip(".")
                except UnicodeError:
                    host = raw.decode("ascii", "replace").rstrip(".")
                return host, 5 + q, 5 + q + nlen
            p += elen
    except IndexError:
        return None
    return None


@dataclass
class Strategy:
    """Описание техники фрагментации первого пакета."""

    name: str
    splits: Tuple[int, ...] = ()      # абсолютные смещения реза
    sni_at: Optional[int] = None      # рез внутри SNI: k-й байт хоста
    sni_mid: bool = False             # рез посередине имени хоста
    delay_ms: int = 0                 # пауза между сегментами
    cap: Optional[int] = None         # максимум байт в первом сегменте

    @property
    def active(self) -> bool:
        return bool(self.splits or self.sni_at is not None or self.sni_mid or self.cap)

    def cuts(self, payload: bytes) -> List[int]:
        """Отсортированные точки разреза для конкретного payload."""
        cuts = {s for s in self.splits if 0 < s < len(payload)}
        if self.sni_at is not None or self.sni_mid:
            sni = find_sni(payload)
            if sni:
                _, start, end = sni
                if self.sni_mid:
                    cut = start + max(1, (end - start) // 2)
                else:
                    cut = start + int(self.sni_at or 0)
                if 0 < cut < len(payload):
                    cuts.add(cut)
        if self.cap:
            if 0 < self.cap < len(payload):
                cuts.add(self.cap)
        return sorted(cuts)

    def plan(self, payload: bytes) -> List[Tuple[bytes, float]]:
        """Разбить payload на сегменты: [(байты, пауза_перед_отправкой_сек)]."""
        if not payload:
            return []
        if not self.active:
            return [(payload, 0.0)]
        cuts = self.cuts(payload)
        if not cuts:
            return [(payload, 0.0)]
        out: List[Tuple[bytes, float]] = []
        prev = 0
        for i, c in enumerate(cuts + [len(payload)]):
            chunk = payload[prev:c]
            if not chunk:
                continue
            out.append((chunk, 0.0 if i == 0 else self.delay_ms / 1000.0))
            prev = c
        return out

    def __str__(self) -> str:
        return self.name


# --- Именованные пресеты -------------------------------------------------
# Порядок в PRESET_ORDER = порядок перебора в `neurofree probe`
# (от самого «безобидного» к самому настойчивому).

PRESETS = {
    "direct":    Strategy("direct"),
    "split1":    Strategy("split1", splits=(1,)),
    "split2":    Strategy("split2", splits=(2,)),
    "split4":    Strategy("split4", splits=(4,)),
    "split33":   Strategy("split33", splits=(33,)),
    "sni0":      Strategy("sni0", sni_at=0),
    "sni1":      Strategy("sni1", sni_at=1),
    "sni2":      Strategy("sni2", sni_at=2),
    "sni3":      Strategy("sni3", sni_at=3),
    "sni-mid":   Strategy("sni-mid", sni_mid=True),
    "sni1+mid":  Strategy("sni1+mid", sni_at=1, sni_mid=True),
    "sni1+2":    Strategy("sni1+2", splits=(2,), sni_at=1),
    "sni1+delay": Strategy("sni1+delay", sni_at=1, delay_ms=25),
    "cap1200+sni1": Strategy("cap1200+sni1", sni_at=1, cap=1200),
    "cap64+sni2": Strategy("cap64+sni2", sni_at=2, cap=64),
}

PRESET_ORDER = [
    "direct",
    "split1", "split2", "split4", "split33",
    "sni1", "sni2", "sni0", "sni3",
    "sni-mid", "sni1+mid", "sni1+2",
    "sni1+delay", "cap1200+sni1", "cap64+sni2",
]

DEFAULT_STRATEGY = "sni1"


def parse_strategy(spec: str) -> Strategy:
    """Разобрать спецификацию: имя пресета или `sni=1,split=2,delay=20,cap=1200`."""
    spec = (spec or "").strip()
    if not spec:
        raise ValueError("пустая стратегия")
    if spec in PRESETS:
        return PRESETS[spec]
    kw = {}
    for part in spec.split(","):
        if not part.strip():
            continue
        m = re.match(r"^([a-z_-]+)\s*=\s*(.+)$", part.strip())
        if not m:
            raise ValueError(f"не понял параметр стратегии: {part!r}")
        kw[m.group(1)] = m.group(2)
    splits = ()
    if "split" in kw:
        splits = tuple(int(x) for x in kw["split"].split("+") if x.strip())
    sni_at = int(kw["sni"]) if "sni" in kw else None
    delay = int(kw.get("delay", 0))
    cap = int(kw["cap"]) if "cap" in kw else None
    sni_mid = kw.get("sni_mid", "").lower() in ("1", "true", "yes")
    if not (splits or sni_at is not None or cap or sni_mid):
        raise ValueError(f"в стратегии {spec!r} нет ни одного реза")
    return Strategy(spec, splits=splits, sni_at=sni_at, sni_mid=sni_mid,
                    delay_ms=delay, cap=cap)
