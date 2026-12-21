"""Сеть: соединение (опционально через SOCKS5), «рваный» первый пакет,
TLS-handshake и послойная диагностика блокировки (SNI / 16 КБ / гео / IP)."""

from __future__ import annotations

import asyncio
import socket
import ssl
import time
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .strategies import PRESETS, Strategy

# Минимальная пауза между сегментами. Без неё стек может склеить две
# записи в один TCP-сегмент, и DPI снова увидит полный SNI.
MIN_GAP_MS = 2.0

# Порог «16 КБ»: Cloudflare (с 09.06.2025) и часть мобильных сетей режут
# передачу ровно около 16384 байт уже после успешного рукопожатия.
THROTTLE_LO = 15800
THROTTLE_HI = 16900


@dataclass
class Chain:
    """Цепочка через внешний SOCKS5 (например, до зарубежного exit-узла)."""

    host: str
    port: int
    username: str = ""
    password: str = ""

    @classmethod
    def parse(cls, s: Optional[str]) -> Optional["Chain"]:
        if not s:
            return None
        s = s.strip()
        if s.startswith("socks5://") or s.startswith("socks5h://"):
            s = s.split("://", 1)[1]
        userinfo = ""
        if "@" in s:
            userinfo, s = s.rsplit("@", 1)
        host, _, port = s.rpartition(":")
        if not host:
            host, port = s, "1080"
        user, _, pwd = userinfo.partition(":")
        return cls(host=host, port=int(port or 1080), username=user, password=pwd)


async def open_connection(
    host: str,
    port: int,
    chain: Optional[Chain] = None,
    timeout: float = 10.0,
) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    if chain is None:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout
        )
    else:
        reader, writer = await asyncio.wait_for(chain_connect(chain, host, port), timeout)
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
    return reader, writer


async def chain_connect(chain: Chain, host: str, port: int):
    reader, writer = await asyncio.open_connection(chain.host, chain.port)
    try:
        methods = b"\x00" if not chain.username else b"\x00\x02"
        writer.write(b"\x05" + bytes([len(methods)]) + methods)
        await writer.drain()
        ver, method = await reader.readexactly(2)
        if ver != 5:
            raise ConnectionError("не SOCKS5-прокси")
        if method == 0x02:
            u, p = chain.username.encode(), chain.password.encode()
            writer.write(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
            await writer.drain()
            if (await reader.readexactly(2))[1] != 0:
                raise ConnectionError("SOCKS5: неверный логин/пароль")
        elif method != 0x00:
            raise ConnectionError(f"SOCKS5: метод авторизации {method} не поддержан")

        raw_host = host.encode("idna")
        writer.write(
            b"\x05\x01\x00\x03" + bytes([len(raw_host)]) + raw_host
            + int(port).to_bytes(2, "big")
        )
        await writer.drain()
        _ver, rep, _rsv, atyp = await reader.readexactly(4)
        if rep != 0:
            raise ConnectionError(f"SOCKS5: отказ в соединении (код {rep})")
        if atyp == 0x01:
            await reader.readexactly(4 + 2)
        elif atyp == 0x04:
            await reader.readexactly(16 + 2)
        elif atyp == 0x03:
            n = (await reader.readexactly(1))[0]
            await reader.readexactly(n + 2)
        return reader, writer
    except Exception:
        writer.close()
        raise


async def send_planned(
    writer: asyncio.StreamWriter,
    plan: List[Tuple[bytes, float]],
    min_gap_ms: float = MIN_GAP_MS,
) -> int:
    """Отправить план: каждый кусок отдельной записью с паузой. Возвращает число сегментов."""
    n = 0
    for chunk, delay in plan:
        gap = delay if delay > 0 else (min_gap_ms / 1000.0 if n else 0.0)
        if gap > 0:
            await asyncio.sleep(gap)
        writer.write(chunk)
        await writer.drain()
        n += 1
    return n


def build_client_hello(host: str, insecure: bool = False):
    """Собрать TLS ClientHello вручную, чтобы применить к нему desync."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx.load_default_certs()
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except NotImplementedError:
        pass
    inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(inb, outb, server_hostname=host)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return obj, inb, outb, outb.read()


# ---------------------------------------------------------------- уровни --

LAYERS = {
    "ok": "доступ есть",
    "dns": "DNS не отвечает / подменён",
    "ip_block": "IP недоступен (L3-фильтр или блок по IP)",
    "sni_reset": "обрыв в TLS-handshake (RST) — фильтр по SNI",
    "sni_timeout": "таймаут в TLS-handshake — фильтр по SNI (drop)",
    "throttle_16k": "обрыв после ~16 КБ — троттлинг Cloudflare/хостинга",
    "freeze": "рукопожатие прошло, данных нет — TCP freeze (белый список)",
    "geo": "сервис сам отказал (403/451) — гео-блок, нужен зарубежный IP",
    "tls_error": "TLS-ошибка (сертификат/протокол)",
    "error": "неизвестная ошибка",
}


@dataclass
class LayerResult:
    ok: bool
    layer: str
    detail: str = ""
    status: Optional[int] = None
    bytes_decoded: int = 0
    ms: float = 0.0
    segments: int = 0
    sni: str = ""

    @property
    def layer_ru(self) -> str:
        return LAYERS.get(self.layer, self.layer)


def _classify(eof: bool, nbytes: int, status: Optional[int], body: bytes,
              handshake_ok: bool) -> Tuple[str, str]:
    """Определить слой блокировки по результату обмена."""
    if not handshake_ok:
        return "sni_reset", ""
    lowered = body[:4096].lower()
    geo_markers = (b"not available in your", b"unsupported_country", b"unsupported country",
                   b"not available in your country", "недоступ".encode(), b"region", b"country")
    if status in (403, 451) and any(m in lowered for m in geo_markers):
        return "geo", "ответ сервиса о недоступности региона"
    if not eof:
        if nbytes == 0:
            return "freeze", "рукопожатие прошло, но данные не пришли"
        if THROTTLE_LO <= nbytes <= THROTTLE_HI:
            return "throttle_16k", f"остановка на {nbytes} байтах"
        if nbytes < THROTTLE_LO:
            return "freeze", f"обрыв после {nbytes} байт"
        return "ok", f"данные идут, но поток не закрылся ({nbytes} байт)"
    if status is None:
        return "freeze", "соединение закрыто без ответа"
    return "ok", ""


async def _tls_handshake(reader, writer, host: str, strategy: Strategy,
                         insecure: bool, timeout: float):
    """Handshake с применением стратегии к ClientHello. -> (obj, inb, outb, segments)"""
    obj, inb, outb, hello = build_client_hello(host, insecure=insecure)
    segments = await send_planned(writer, strategy.plan(hello))
    deadline = time.monotonic() + timeout
    while True:
        try:
            obj.do_handshake()
            break
        except ssl.SSLWantReadError:
            pass
        remain = max(0.1, deadline - time.monotonic())
        raw = await asyncio.wait_for(reader.read(65536), remain)
        if not raw:
            raise ConnectionError("соединение закрыто во время handshake")
        inb.write(raw)
        out = outb.read()
        if out:
            writer.write(out)
            await writer.drain()
    out = outb.read()
    if out:
        writer.write(out)
        await writer.drain()
    return obj, inb, outb, segments


@dataclass
class HandshakeResult:
    ok: bool
    ms: float
    error: str = ""
    segments: int = 0
    alpn: str = ""


async def tls_handshake_probe(
    host: str,
    port: int,
    strategy: Strategy,
    chain: Optional[Chain] = None,
    insecure: bool = False,
    timeout: float = 8.0,
    connect_override: Optional[Tuple[str, int]] = None,
) -> HandshakeResult:
    """Только рукопожатие: быстро, но не видит троттлинг после 16 КБ."""
    t0 = time.monotonic()
    writer = None
    try:
        dial_host, dial_port = connect_override or (host, port)
        reader, writer = await open_connection(dial_host, dial_port, chain=chain, timeout=timeout)
        obj, _inb, _outb, segments = await _tls_handshake(
            reader, writer, host, strategy, insecure, timeout)
        return HandshakeResult(True, (time.monotonic() - t0) * 1000.0,
                               segments=segments, alpn=obj.selected_alpn_protocol() or "")
    except asyncio.TimeoutError:
        return HandshakeResult(False, (time.monotonic() - t0) * 1000.0, "таймаут")
    except (ConnectionResetError, BrokenPipeError):
        return HandshakeResult(False, (time.monotonic() - t0) * 1000.0, "RST / разрыв (похоже на DPI)")
    except (ssl.SSLError, ConnectionError, OSError) as exc:
        return HandshakeResult(False, (time.monotonic() - t0) * 1000.0,
                               f"{type(exc).__name__}: {exc}")
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def payload_probe(
    host: str,
    port: int = 443,
    strategy: Strategy = PRESETS["direct"],
    chain: Optional[Chain] = None,
    insecure: bool = False,
    timeout: float = 10.0,
    connect_override: Optional[Tuple[str, int]] = None,
    path: str = "/",
    max_bytes: int = 131072,
) -> LayerResult:
    """Полная проверка: handshake + реальный GET и подсчёт принятых байт.

    Именно объём отличает «доступ есть» от «16 КБ и тишина» — проверка
    открытого порта в 2026-м ничего не доказывает.
    """
    t0 = time.monotonic()
    writer = None
    segments = 0
    obj = None
    in_handshake = False
    try:
        dial_host, dial_port = connect_override or (host, port)
        reader, writer = await open_connection(dial_host, dial_port, chain=chain, timeout=timeout)
        in_handshake = True
        obj, inb, outb, segments = await _tls_handshake(
            reader, writer, host, strategy, insecure, timeout)
        in_handshake = False

        req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
               f"User-Agent: Mozilla/5.0 (neurofree)\r\nAccept: */*\r\n"
               f"Connection: close\r\n\r\n").encode()
        obj.write(req)
        out = outb.read()
        if out:
            writer.write(out)
            await writer.drain()

        deadline = time.monotonic() + timeout
        got = b""
        eof = False
        while len(got) < max_bytes:
            try:
                chunk = obj.read(max_bytes - len(got))
                if not chunk:
                    eof = True
                    break
                got += chunk
                out = outb.read()
                if out:
                    writer.write(out)
                    await writer.drain()
                continue
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLEOFError:
                eof = True
                break
            remain = deadline - time.monotonic()
            if remain <= 0:
                break
            try:
                raw = await asyncio.wait_for(reader.read(65536), remain)
            except asyncio.TimeoutError:
                break
            if not raw:
                eof = True
                break
            inb.write(raw)

        status = None
        if got[:5] == b"HTTP/":
            try:
                status = int(got.split(b" ")[1])
            except (IndexError, ValueError):
                status = None
        layer, detail = _classify(eof, len(got), status, got, handshake_ok=True)
        return LayerResult(ok=(layer == "ok"), layer=layer, detail=detail, status=status,
                           bytes_decoded=len(got), ms=(time.monotonic() - t0) * 1000.0,
                           segments=segments, sni=host)

    except asyncio.TimeoutError:
        return LayerResult(False, "sni_timeout", "таймаут рукопожатия/чтения",
                           bytes_decoded=0, ms=(time.monotonic() - t0) * 1000.0, segments=segments)
    except (ConnectionResetError, BrokenPipeError):
        return LayerResult(False, "sni_reset", "RST до/во время handshake",
                           ms=(time.monotonic() - t0) * 1000.0, segments=segments)
    except ssl.SSLError as exc:
        return LayerResult(False, "tls_error", f"{exc}", ms=(time.monotonic() - t0) * 1000.0,
                           segments=segments)
    except ConnectionError as exc:
        layer = "sni_reset" if in_handshake else "error"
        return LayerResult(False, layer, f"соединение закрыто: {exc}",
                           ms=(time.monotonic() - t0) * 1000.0, segments=segments)
    except (ConnectionRefusedError, OSError) as exc:
        name = type(exc).__name__
        layer = "dns" if isinstance(exc, socket.gaierror) else "ip_block"
        return LayerResult(False, layer, f"{name}: {exc}", ms=(time.monotonic() - t0) * 1000.0,
                           segments=segments)
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
