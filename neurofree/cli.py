"""CLI: run / probe / doctor / targets / preset."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
import sys

from . import __version__
from .aihosts import GROUPS, default_hosts
from .config import Settings, config_path, override_host
from .netio import Chain, LayerResult, payload_probe
from .probe import pick_best, presets_for, probe, probe_many, rank
from .proxy import Proxy, log
from .strategies import DEFAULT_STRATEGY, PRESETS, PRESET_ORDER, parse_strategy

DEFAULT_TARGETS = ["chatgpt.com", "claude.ai", "gemini.google.com"]

# «Быстрый» набор: техники, которые чаще всего работают в РФ, в порядке вероятности.
FAST_PRESETS = ["direct", "sni1", "sni2", "sni-mid", "sni1+2", "cap1200+sni1", "sni1+delay"]

_TTY = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _TTY else text


def ok(t):
    return c(t, "32")


def bad(t):
    return c(t, "31")


def dim(t):
    return c(t, "90")


def bold(t):
    return c(t, "1")


# ---------------------------------------------------------------- run ----

def _apply_args(s: Settings, args, ignore_config: bool = True) -> Settings:
    for attr, field_name in (("listen", "listen"), ("strategy", "strategy"),
                             ("chain", "chain"), ("connect_override", "connect_override")):
        val = getattr(args, attr, None)
        if val:
            setattr(s, field_name, val)
    if getattr(args, "all", False):
        s.match_all = True
    hosts = getattr(args, "hosts", None)
    if hosts:
        s.hosts = list(hosts)
    s.verbose = s.verbose or getattr(args, "verbose", False)
    return s


def _banner(s: Settings, strategy) -> None:
    print(bold(f"neurofree {__version__}"))
    print(f"  слушаю        {s.listen}  (HTTP CONNECT + SOCKS5)")
    print(f"  стратегия     {strategy.name}"
          + ("" if strategy.active else dim("  [выключена: просто туннель]")))
    print(f"  целей         {'ВСЁ (--all)' if s.match_all else f'{len(s.hosts)} доменов ИИ'}")
    if s.chain:
        print(f"  цепочка       {s.chain}")
    if s.connect_override:
        print(f"  апстрим       {s.connect_override} (override)")
    print()
    print(dim("  Браузер/система: прокси HTTP и HTTPS = " + s.listen))
    print(dim("  Приложения/Telegram: SOCKS5 " + s.listen))
    print(dim("  Проверка: curl -x http://" + s.listen + " https://chatgpt.com/ -I"))
    print(dim("  Ctrl+C — остановить"))
    print()


def _serve(s: Settings) -> int:
    try:
        strategy = parse_strategy(s.strategy)
    except ValueError as exc:
        print(bad(f"стратегия {s.strategy!r}: {exc}"), file=sys.stderr)
        print(dim("  список стратегий: neurofree presets"), file=sys.stderr)
        return 2

    proxy = Proxy(s)
    try:
        asyncio.run(_run(proxy, on_started=lambda: _banner(s, strategy)))
    except KeyboardInterrupt:
        pass
    except OSError as exc:
        print(bad(f"\nне удалось занять {s.listen}: {exc}"), file=sys.stderr)
        print(dim("  порт занят? выберите другой: neurofree run --listen 127.0.0.1:8901"),
              file=sys.stderr)
        return 1
    except RuntimeError as exc:
        print(bad(f"\n{exc}"), file=sys.stderr)
        return 2
    stats = proxy.stats
    print()
    print(bold("Итог:"))
    total = stats.get("desync", 0) + stats.get("passthrough", 0)
    print(f"  соединений        {total}")
    print(f"  с desync          {stats.get('desync', 0)} (сегментов: {stats.get('segments', 0)})")
    print(f"  напрямую          {stats.get('passthrough', 0)}")
    print(f"  ошибок апстрима   {stats.get('upstream_fail', 0)}")
    return 0


def cmd_run(args) -> int:
    s = Settings() if args.ignore_config else Settings.load(args.config)
    return _serve(_apply_args(s, args))


# ------------------------------------------------------------------ up ----

def cmd_up(args) -> int:
    """Одна команда: диагностика → подбор стратегии → запуск прокси."""
    s = Settings.load(args.config)
    s = _apply_args(s, args)
    chain = Chain.parse(s.chain)
    override = override_host(s.connect_override)
    hosts = args.host or DEFAULT_TARGETS

    print(bold(f"neurofree up {__version__}") + dim(" — диагностика, подбор и запуск"))
    print()

    # 1. Диагноз
    print(bold("1/3 · что с доступом"))
    layers = {}
    for host in hosts:
        res = asyncio.run(payload_probe(
            host, port=args.port, strategy=PRESETS["direct"], chain=chain,
            insecure=args.insecure, timeout=args.timeout, connect_override=override))
        layers[host] = res
        mark = ok("ok") if res.ok else bad(res.layer)
        print(f"  {host:<22} {mark:<22}{dim(res.layer_ru)}")

    blocked = [h for h, r in layers.items() if not r.ok]
    if not blocked:
        print(dim("\n  доступ уже есть — обход не требуется."))

    # 2. Подбор
    winner = s.strategy
    if args.no_probe or not blocked:
        print(dim("\n2/3 · подбор пропущен"))
    else:
        print(bold("\n2/3 · подбираю стратегию") + dim("  (быстрый набор)"))
        strategies = presets_for(FAST_PRESETS if args.fast else None)
        scores_all = asyncio.run(probe_many(
            blocked, port=args.port, strategies=strategies, attempts=args.attempts,
            chain=chain, insecure=args.insecure, timeout=args.timeout,
            connect_override=override))
        votes = {}
        for host, scores in scores_all.items():
            best = pick_best(scores)
            print(f"  {host:<22} {ok(best) if best else bad('ничего не подошло')}")
            for name, sc in scores.items():
                if sc.ok:
                    votes[name] = votes.get(name, 0) + sc.ok
        if votes:
            winner = max(votes.items(), key=lambda kv: (kv[1], -len(kv[0])))[0]
            s.strategy = winner
            path = s.save(args.config)
            print(ok(f"  выбрал {winner!r}") + dim(f" → {path}"))
        else:
            print(bad("  ни одна техника не помогла."))
            _probe_failed_help()

    if args.no_start:
        print(bold("\n3/3 · запуск пропущен") + dim("  (--no-start)"))
        print(dim(f"  дальше: neurofree run --strategy {s.strategy}"))
        return 0

    # 3. Запуск
    print(bold("\n3/3 · запускаю прокси"))
    print()
    return _serve(s)


async def _run(proxy: Proxy, on_started=None) -> None:
    await proxy.start()
    if proxy.port:
        host = proxy.s.listen.rsplit(":", 1)[0]
        proxy.s.listen = f"{host}:{proxy.port}"
    if on_started is not None:
        on_started()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, proxy.close)
        except (NotImplementedError, RuntimeError):
            pass
    try:
        await proxy.serve_forever()
    except (asyncio.CancelledError, KeyboardInterrupt):
        pass
    finally:
        proxy.close()


# -------------------------------------------------------------- probe ----

def _probe_failed_help() -> None:
    print(dim("  что можно сделать:"))
    print(dim("   • проверить слой: neurofree doctor — если geo/throttle_16k/freeze,"))
    print(dim("     локальный desync не поможет и нужен зарубежный выход --chain socks5://…"))
    print(dim("   • если DPI stateful — тоже только туннель"))
    print(dim("   • прогнать полный набор без --fast и с таймаутом побольше: --timeout 10"))


def cmd_probe(args) -> int:
    hosts = args.host or DEFAULT_TARGETS
    if args.fast:
        strategies = presets_for(FAST_PRESETS)
    else:
        strategies = presets_for(args.strategy)
    chain = Chain.parse(args.chain)
    override = override_host(args.connect_override)

    print(dim(f"проверяю {len(hosts)} хост(ов) × {len(strategies)} стратегий, "
              f"попыток {args.attempts}, таймаут {args.timeout:g} с…"))
    scores_all = asyncio.run(probe_many(
        hosts, port=args.port, strategies=strategies, attempts=args.attempts,
        chain=chain, insecure=args.insecure, timeout=args.timeout,
        connect_override=override,
    ))

    serializable = {}
    for host in hosts:
        scores = scores_all.get(host, {})
        print(bold(f"\n== {host}:{args.port}"))
        for sc in rank(scores):
            if sc.ok == 0:
                mark = bad(" ✗ ")
            elif sc.rate >= 0.99:
                mark = ok(" ✓ ")
            else:
                mark = c(" ~ ", "33")
            print(f"{mark}{sc.name:<15} {sc.summary()}")
        print(dim(f"  лучшая: {pick_best(scores) or '—'}"))
        serializable[host] = {k: {"ok": v.ok, "total": v.total,
                                  "median_ms": round(v.median_ms, 1),
                                  "errors": dict(v.errors)} for k, v in scores.items()}

    if args.json:
        print(json.dumps(serializable, ensure_ascii=False, indent=2))

    if args.save:
        votes = {}
        for scores in serializable.values():
            for name, d in scores.items():
                if d["ok"]:
                    votes[name] = votes.get(name, 0) + d["ok"]
        if not votes:
            print(bad("\nни одна стратегия не сработала — сохранять нечего"), file=sys.stderr)
            _probe_failed_help()
            return 1
        winner = max(votes.items(), key=lambda kv: (kv[1], -len(kv[0])))[0]
        st = Settings.load(args.config)
        st.strategy = winner
        path = st.save(args.config)
        print(ok(f"\nсохранил стратегию {winner!r} в {path}"))
    return 0


# ------------------------------------------------------------- doctor ----

ADVICE = {
    "ok": [],
    "dns": [
        "DNS подменяется или не отвечает. Включите DoH/DoT (Quad9, Cloudflare, Comss) —",
        "но помните: DoH не скрывает имя сайта от ТСПУ, только адрес.",
    ],
    "geo": [
        "Сервис сам не пускает российский IP (OpenAI/Anthropic/Google). Локальный desync тут",
        "бесполезен: нужен зарубежный egress — `--chain socks5://...` или свой VPS (Xray/sing-box).",
        "Смена DNS/смарт-DNS тоже подойдёт, если она меняет точку выхода.",
    ],
    "throttle_16k": [
        "Обрыв около 16 КБ уже после успешного рукопожатия — это троттлинг Cloudflare",
        "(с 09.06.2025) или зарубежного хостера (сеть МТС AS30881, ноябрь 2026).",
        "Desync не помогает. Нужен маршрут в обход: exit не на Cloudflare и не на",
        "Hetzner/Vultr/DigitalOcean/OVH/Contabo.",
    ],
    "freeze": [
        "Рукопожатие проходит, а данных нет — похоже на TCP freeze (белый список на мобильном",
        "интернете) или stateful-фильтр. Проверьте Wi-Fi против мобильного: если на Wi-Fi работает,",
        "это режим белых списков. Лечится только входом на российском IP (Yandex Cloud/VK Cloud)",
        "и дальнейшим выходом наружу.",
    ],
    "ip_block": [
        "IP/ASN недоступен целиком (L3). Смените точку выхода: другое облако, другая страна.",
        "В режиме белых списков не поможет ни один зарубежный адрес — нужен вход на RU-IP.",
    ],
    "sni_reset": [
        "Фильтр по имени: соединение рвётся в момент ClientHello. Это ровно тот случай,",
        "который лечится локальным desync — запустите `neurofree probe --save`.",
    ],
    "sni_timeout": [
        "Похоже на дроп пакетов с именем в SNI. Попробуйте другой desync-профиль",
        "(`sni1+delay`, `cap1200+sni1`) или туннель, если провайдер режет stateful.",
    ],
    "tls_error": ["Ошибка TLS: сертификат/протокол. Проверьте, не вмешивается ли антивирус/прокси."],
    "error": ["Неизвестная ошибка, смотрите `--verbose`."],
}


def _layer_line(res: LayerResult) -> str:
    head = ok("OK") if res.ok else bad(res.layer)
    extra = f"{res.bytes_decoded} байт"
    if res.status:
        extra += f", HTTP {res.status}"
    extra += f", {res.ms:.0f} мс"
    return f"{head:<22} {res.layer_ru} ({extra})" + (f" — {res.detail}" if res.detail else "")


def cmd_doctor(args) -> int:
    hosts = args.host or DEFAULT_TARGETS
    s = Settings.load(args.config)
    strategy_spec = args.strategy or s.strategy
    try:
        target_strategy = parse_strategy(strategy_spec)
    except ValueError as exc:
        print(bad(f"стратегия {strategy_spec!r}: {exc}"), file=sys.stderr)
        return 2
    chain = Chain.parse(args.chain or s.chain)
    override = override_host(args.connect_override or s.connect_override)

    print(bold(f"neurofree doctor {__version__}"))
    print(dim(f"  проверяю слои блокировки; стратегия: {strategy_spec}; "
              f"цепочка: {chain.host + ':' + str(chain.port) if chain else 'нет'}\n"))

    failures = 0
    for host in hosts:
        direct = asyncio.run(payload_probe(
            host, port=args.port, strategy=PRESETS["direct"], chain=chain,
            insecure=args.insecure, timeout=args.timeout, connect_override=override))
        cur = asyncio.run(payload_probe(
            host, port=args.port, strategy=target_strategy, chain=chain,
            insecure=args.insecure, timeout=args.timeout, connect_override=override))

        print(bold(host))
        print("  без обхода : " + _layer_line(direct))
        print("  с обходом  : " + _layer_line(cur))

        layer = cur.layer
        if cur.ok:
            if direct.ok:
                print(dim("  = доступен и так; обход не нужен (или DPI уже не тот)"))
            else:
                print(ok("  ✓ обход работает") + dim(f" (было: {direct.layer}, стало: ok)"))
        else:
            failures += 1
            print(bad(f"  ✗ слой: {layer}") + dim(f" — {cur.layer_ru}"))
            for line in ADVICE.get(layer, []):
                print(dim("    " + line))
        print()
    return 0 if failures == 0 else 1


# ------------------------------------------------------------ targets ----

def cmd_targets(args) -> int:
    for name, hosts in GROUPS.items():
        print(bold(name))
        for h in hosts:
            print(f"  {h}")
    print(dim(f"\nвсего: {len(default_hosts())}"))
    return 0


def cmd_presets(args) -> int:
    for name in PRESET_ORDER:
        st = PRESETS[name]
        parts = []
        if st.splits:
            parts.append("split=" + "+".join(map(str, st.splits)))
        if st.sni_at is not None:
            parts.append(f"sni={st.sni_at}")
        if st.sni_mid:
            parts.append("sni_mid=1")
        if st.cap:
            parts.append(f"cap={st.cap}")
        if st.delay_ms:
            parts.append(f"delay={st.delay_ms}")
        print(f"{name:<15} {','.join(parts) or 'без обхода'}")
    return 0


# --------------------------------------------------------------- main ----

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="neurofree",
        description="Обход блокировки нейросетей (ChatGPT, Claude, Gemini и др.) в РФ: "
                    "локальный прокси с DPI-desync + автоподбор стратегии.",
    )
    p.add_argument("--version", action="version", version=f"neurofree {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--config", help="путь к config.json")
        sp.add_argument("--chain", help="внешний SOCKS5: socks5://[user:pass@]host:port")
        sp.add_argument("--connect-override", help="host:port — принудительный апстрим (для тестов)")
        sp.add_argument("--insecure", action="store_true", help="не проверять сертификат (для тестов)")

    r = sub.add_parser("run", help="запустить локальный прокси")
    common(r)
    r.add_argument("--listen", help="адрес:порт (по умолчанию 127.0.0.1:8899)")
    r.add_argument("--strategy", help=f"стратегия (по умолчанию {DEFAULT_STRATEGY}); см. `presets`")
    r.add_argument("--all", action="store_true", help="десинхронизировать весь трафик, не только ИИ")
    r.add_argument("--hosts", nargs="+", help="свой список доменов")
    r.add_argument("--verbose", "-v", action="store_true")
    r.add_argument("--ignore-config", action="store_true", help="не читать config.json")
    r.set_defaults(func=cmd_run)

    pr = sub.add_parser("probe", help="подобрать рабочую стратегию под провайдера")
    common(pr)
    pr.add_argument("--host", action="append", help="цель (можно несколько); по умолчанию chatgpt/claude/gemini")
    pr.add_argument("--port", type=int, default=443)
    pr.add_argument("--attempts", type=int, default=2)
    pr.add_argument("--timeout", type=float, default=6.0)
    pr.add_argument("--fast", action="store_true",
                    help="только самые вероятные стратегии (быстрее)")
    pr.add_argument("--strategy", action="append", help="ограничить набор стратегий (имя или спека)")
    pr.add_argument("--save", action="store_true", help="сохранить победившую стратегию в конфиг")
    pr.add_argument("--json", action="store_true", help="вывести результаты в JSON")
    pr.set_defaults(func=cmd_probe)

    u = sub.add_parser("up", help="одна команда: диагностика → подбор стратегии → запуск")
    common(u)
    u.add_argument("--listen", help="адрес:порт (по умолчанию 127.0.0.1:8899)")
    u.add_argument("--strategy", help="не подбирать, а взять указанную стратегию")
    u.add_argument("--all", action="store_true", help="десинхронизировать весь трафик")
    u.add_argument("--hosts", nargs="+", help="свой список доменов")
    u.add_argument("--host", action="append", help="что проверять (по умолчанию chatgpt/claude/gemini)")
    u.add_argument("--port", type=int, default=443)
    u.add_argument("--attempts", type=int, default=2)
    u.add_argument("--timeout", type=float, default=6.0)
    u.add_argument("--fast", action="store_true", help="подбирать только вероятные стратегии")
    u.add_argument("--no-probe", action="store_true", help="не подбирать, взять стратегию из конфига")
    u.add_argument("--no-start", action="store_true", help="только диагностика и подбор")
    u.add_argument("--verbose", "-v", action="store_true")
    u.set_defaults(func=cmd_up)

    d = sub.add_parser("doctor", help="диагностика: блокирует ли DPI и помогает ли обход")
    common(d)
    d.add_argument("--host", action="append")
    d.add_argument("--port", type=int, default=443)
    d.add_argument("--attempts", type=int, default=1)
    d.add_argument("--timeout", type=float, default=8.0)
    d.add_argument("--strategy")
    d.set_defaults(func=cmd_doctor)

    t = sub.add_parser("targets", help="показать список доменов ИИ")
    t.set_defaults(func=cmd_targets)

    ps = sub.add_parser("presets", help="показать доступные стратегии")
    ps.set_defaults(func=cmd_presets)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
