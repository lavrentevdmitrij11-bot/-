"""Автоподбор стратегии: перебираем техники и меряем, где реально проходит TLS."""

from __future__ import annotations

import asyncio
import statistics
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .netio import Chain, HandshakeResult, tls_handshake_probe
from .strategies import PRESET_ORDER, PRESETS, Strategy, parse_strategy


@dataclass
class StrategyScore:
    name: str
    ok: int = 0
    total: int = 0
    times: List[float] = field(default_factory=list)
    errors: Counter = field(default_factory=Counter)

    @property
    def median_ms(self) -> float:
        return statistics.median(self.times) if self.times else 0.0

    @property
    def rate(self) -> float:
        return self.ok / self.total if self.total else 0.0

    def add(self, res: HandshakeResult) -> None:
        self.total += 1
        if res.ok:
            self.ok += 1
            self.times.append(res.ms)
        else:
            self.errors[res.error or "ошибка"] += 1

    def summary(self) -> str:
        if not self.total:
            return "нет данных"
        if self.errors:
            top = self.errors.most_common(1)[0][0]
            top = top[:38]
        else:
            top = "—"
        return f"{self.ok}/{self.total} ok, ~{self.median_ms:.0f} мс, {top}"


def presets_for(names: Optional[Sequence[str]] = None) -> List[Strategy]:
    if names:
        return [PRESETS[n] if n in PRESETS else parse_strategy(n) for n in names]
    return [PRESETS[n] for n in PRESET_ORDER]


async def probe(
    host: str,
    port: int = 443,
    strategies: Optional[Sequence[Strategy]] = None,
    attempts: int = 3,
    chain: Optional[Chain] = None,
    insecure: bool = False,
    timeout: float = 8.0,
    connect_override: Optional[Tuple[str, int]] = None,
    concurrency: int = 4,
    progress=None,
) -> Dict[str, StrategyScore]:
    """Прогнать все стратегии по одному хосту. Возвращает счёт по каждой."""
    strategies = list(strategies or presets_for())
    sem = asyncio.Semaphore(concurrency)
    scores: Dict[str, StrategyScore] = {s.name: StrategyScore(s.name) for s in strategies}
    lock = asyncio.Lock()

    async def one(st: Strategy) -> None:
        for _ in range(attempts):
            async with sem:
                res = await tls_handshake_probe(
                    host, port, st, chain=chain, insecure=insecure,
                    timeout=timeout, connect_override=connect_override,
                )
            async with lock:
                scores[st.name].add(res)
                if progress:
                    progress(st.name, res)

    await asyncio.gather(*(one(s) for s in strategies))
    return scores


async def probe_many(
    hosts: Sequence[str],
    port: int = 443,
    strategies: Optional[Sequence[Strategy]] = None,
    attempts: int = 2,
    chain=None,
    insecure: bool = False,
    timeout: float = 6.0,
    connect_override: Optional[Tuple[str, int]] = None,
    concurrency: int = 5,
) -> Dict[str, Dict[str, StrategyScore]]:
    """Прогнать несколько хостов параллельно (а не по очереди)."""

    async def one(host: str):
        return host, await probe(
            host, port=port, strategies=strategies, attempts=attempts, chain=chain,
            insecure=insecure, timeout=timeout, connect_override=connect_override,
            concurrency=concurrency,
        )

    results = await asyncio.gather(*(one(h) for h in hosts))
    return dict(results)


def rank(scores: Dict[str, StrategyScore]) -> List[StrategyScore]:
    """Лучшие сверху: сначала по доле успеха, потом по медиане (меньше = лучше)."""
    ordered = sorted(
        scores.values(),
        key=lambda s: (-s.ok, -s.rate, s.median_ms),
    )
    return ordered


def pick_best(scores: Dict[str, StrategyScore]) -> Optional[str]:
    for s in rank(scores):
        if s.ok > 0 and s.name != "direct":
            return s.name
    for s in rank(scores):          # если работает только direct — значит DPI нет
        if s.ok > 0:
            return s.name
    return None
