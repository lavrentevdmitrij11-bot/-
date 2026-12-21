"""Локальный mixed-прокси (HTTP CONNECT + SOCKS5) с DPI-desync первого пакета."""

from __future__ import annotations

import asyncio
import socket
import sys
import time
from collections import Counter
from typing import Optional, Tuple

from .aihosts import HostMatcher
from .config import Settings, override_host
from .netio import Chain, open_connection, send_planned
from .strategies import Strategy, find_sni, parse_strategy, tls_record_length


def log(msg: str) -> None:
    print(f"[neurofree] {msg}", file=sys.stderr, flush=True)


class Proxy:
    def __init__(self, settings: Settings):
        self.s = settings
        self.strategy: Strategy = parse_strategy(settings.strategy)
        self.matcher = HostMatcher(settings.hosts, match_all=settings.match_all)
        self.chain = Chain.parse(settings.chain)
        self.override = override_host(settings.connect_override)
        self.stats: Counter = Counter()
        self._server: Optional[asyncio.AbstractServer] = None
        self.port: int = 0
        self._hint_shown = False

    # -- lifecycle -------------------------------------------------------
    async def start(self) -> None:
        host, _, port = self.s.listen.rpartition(":")
        try:
            port_num = int(port or 8899)
        except ValueError:
            raise RuntimeError(f"не понимаю адрес {self.s.listen!r}: нужен вид 127.0.0.1:8899")
        self._server = await asyncio.start_server(
            self.handle, host or "127.0.0.1", port_num, reuse_address=True
        )
        self.port = self._server.sockets[0].getsockname()[1]
        self.stats["started"] = time.time()

    async def serve_forever(self) -> None:
        assert self._server is not None
        async with self._server:
            await self._server.serve_forever()

    def _maybe_hint(self) -> None:
        if self._hint_shown or self.stats.get("upstream_fail", 0) < 3:
            return
        self._hint_shown = True
        log("3 соединения не установились. Запустите `neurofree doctor`: если слой "
            "geo / throttle_16k / freeze — локальный desync не поможет, нужен "
            "зарубежный выход: --chain socks5://host:port")

    def close(self) -> None:
        if self._server is not None:
            self._server.close()

    # -- dispatch --------------------------------------------------------
    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            first = await asyncio.wait_for(reader.read(1), 15)
            if not first:
                return
            if first == b"\x05":
                await self.handle_socks5(reader, writer, first)
            else:
                await self.handle_http(reader, writer, first)
        except (ConnectionResetError, BrokenPipeError, asyncio.IncompleteReadError):
            self.stats["client_reset"] += 1
        except asyncio.TimeoutError:
            self.stats["idle_timeout"] += 1
        except Exception as exc:  # прокси не должен падать из-за одного соединения
            self.stats["error"] += 1
            if self.s.verbose:
                log(f"ошибка соединения: {type(exc).__name__}: {exc}")
        finally:
            try:
                writer.close()
            except Exception:
                pass

    # -- upstream --------------------------------------------------------
    async def _open_upstream(self, host: str, port: int):
        dial_host, dial_port = self.override or (host, port)
        return await open_connection(dial_host, dial_port, chain=self.chain, timeout=12)

    async def _forward_first(self, uwriter, host: str, payload: bytes) -> None:
        """Отправить первый пакет клиента, при необходимости — «рвано»."""
        desync = self.matcher.match(host)
        if not payload:
            return
        if not desync or not self.strategy.active:
            uwriter.write(payload)
            await uwriter.drain()
            self.stats["passthrough"] += 1
            return
        plan = self.strategy.plan(payload)
        sni = find_sni(payload)
        segments = await send_planned(uwriter, plan)
        self.stats["desync"] += 1
        self.stats["segments"] += segments
        if self.s.verbose:
            sni_note = f"SNI={sni[0]}" if sni else ("TLS без SNI/ECH" if payload[:1] == b"\x16" else "не TLS")
            log(f"desync {host} [{self.strategy.name}] -> {segments} сегм., {sni_note}")

    async def _pipe(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
            pass
        finally:
            try:
                if writer.can_write_eof():
                    writer.write_eof()
            except (OSError, RuntimeError):
                pass

    async def _pipe_both(self, client_r, client_w, upstream_r, upstream_w) -> None:
        t1 = asyncio.ensure_future(self._pipe(client_r, upstream_w))
        t2 = asyncio.ensure_future(self._pipe(upstream_r, client_w))
        done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
        for t in pending:
            t.cancel()
        for t in pending:
            try:
                await t
            except (asyncio.CancelledError, Exception):
                pass
        self.stats["done"] += 1

    # -- HTTP (CONNECT и обычный прокси-режим) ---------------------------
    async def handle_http(self, reader, writer, first: bytes) -> None:
        buf = first
        while b"\r\n\r\n" not in buf and len(buf) < 65536:
            chunk = await asyncio.wait_for(reader.read(4096), 15)
            if not chunk:
                return
            buf += chunk
        head, sep, rest = buf.partition(b"\r\n\r\n")
        if not sep:
            return
        try:
            method, target, _ = head.split(b"\r\n", 1)[0].split(b" ", 2)
        except ValueError:
            self._reply(writer, b"HTTP/1.1 400 Bad Request\r\n\r\n")
            return

        if method.upper() == b"CONNECT":
            host, port = _parse_authority(target.decode("latin-1"), 443)
            try:
                ureader, uwriter = await self._open_upstream(host, port)
            except Exception as exc:
                self.stats["upstream_fail"] += 1
                if self.s.verbose:
                    log(f"не смог подключиться к {host}:{port}: {exc}")
                self._maybe_hint()
                self._reply(writer, b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                return
            self._reply(writer, b"HTTP/1.1 200 Connection established\r\n\r\n")
            payload = rest or await self._read_first_payload(reader)
            try:
                await self._forward_first(uwriter, host, payload)
                await self._pipe_both(reader, writer, ureader, uwriter)
            finally:
                _safe_close(uwriter)
            return

        # обычный HTTP через прокси (http://host/path)
        host, port = _parse_absolute_uri(target.decode("latin-1"))
        try:
            ureader, uwriter = await self._open_upstream(host, port)
        except Exception:
            self.stats["upstream_fail"] += 1
            self._maybe_hint()
            self._reply(writer, b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            return
        payload = head + b"\r\n\r\n" + rest
        try:
            await self._forward_first(uwriter, host, payload)
            await self._pipe_both(reader, writer, ureader, uwriter)
        finally:
            _safe_close(uwriter)

    # -- SOCKS5 ----------------------------------------------------------
    async def handle_socks5(self, reader, writer, first: bytes) -> None:
        nmethods = (await reader.readexactly(1))[0]
        await reader.readexactly(nmethods)
        writer.write(b"\x05\x00")
        await writer.drain()
        ver, cmd, _rsv, atyp = await reader.readexactly(4)
        if atyp == 0x01:
            host = socket.inet_ntoa(await reader.readexactly(4))
        elif atyp == 0x03:
            n = (await reader.readexactly(1))[0]
            host = (await reader.readexactly(n)).decode("idna")
        elif atyp == 0x04:
            host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
        else:
            writer.write(b"\x05\x08\x00\x01" + b"\x00" * 6)
            await writer.drain()
            return
        port = int.from_bytes(await reader.readexactly(2), "big")
        if cmd != 0x01:
            writer.write(b"\x05\x07\x00\x01" + b"\x00" * 6)
            await writer.drain()
            self.stats["socks_unsupported_cmd"] += 1
            return
        try:
            ureader, uwriter = await self._open_upstream(host, port)
        except Exception:
            self.stats["upstream_fail"] += 1
            self._maybe_hint()
            writer.write(b"\x05\x05\x00\x01" + b"\x00" * 6)
            await writer.drain()
            return
        writer.write(b"\x05\x00\x00\x01" + b"\x00" * 6)
        await writer.drain()
        payload = await self._read_first_payload(reader)
        try:
            await self._forward_first(uwriter, host, payload)
            await self._pipe_both(reader, writer, ureader, uwriter)
        finally:
            _safe_close(uwriter)

    # -- helpers ---------------------------------------------------------
    async def _read_first_payload(self, reader: asyncio.StreamReader,
                                 max_bytes: int = 16384, timeout: float = 0.35) -> bytes:
        """Собрать первый TLS-ClientHello (или просто первый кусок данных)."""
        data = b""
        deadline = time.monotonic() + timeout
        while len(data) < max_bytes:
            remain = deadline - time.monotonic()
            if remain <= 0:
                break
            try:
                chunk = await asyncio.wait_for(reader.read(max_bytes - len(data)), remain)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            data += chunk
            need = tls_record_length(data)
            if need is None or len(data) >= need:
                break
        return data

    @staticmethod
    def _reply(writer, data: bytes) -> None:
        try:
            writer.write(data)
        except Exception:
            pass


def _safe_close(w) -> None:
    try:
        w.close()
    except Exception:
        pass


def _parse_authority(authority: str, default_port: int) -> Tuple[str, int]:
    authority = authority.strip()
    if authority.startswith("["):                      # [::1]:443
        host, _, rest = authority.partition("]")
        host = host[1:]
        return host, int(rest.lstrip(":") or default_port)
    parts = authority.rsplit(":", 1)
    if len(parts) == 2 and parts[1].isdigit():
        return parts[0], int(parts[1])
    return authority, default_port


def _parse_absolute_uri(uri: str) -> Tuple[str, int]:
    scheme, _, rest = uri.partition("://")
    default = 443 if scheme.lower() == "https" else 80
    auth = rest.split("/", 1)[0]
    return _parse_authority(auth, default)
