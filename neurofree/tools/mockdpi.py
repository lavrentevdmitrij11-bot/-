"""Макет ТСПУ для проверки инструмента без реального провайдера.

Режимы (моделируют разные слои фильтрации из docs/neyroseti-rf-2026-kak-blokiruyut.md):

  sni       — как пассивный DPI: ищет полный SNI внутри ОДНОГО пакета и рвёт
              соединение RST. Именно это лечится фрагментацией ClientHello.
  stateful  — пересобирает поток и рвёт при появлении запрещённого имени.
              Desync не помогает (честное ограничение).
  drop      — молча перестаёт пропускать handshake (белый список / drop-all).
  throttle  — пропускает handshake и первые N сырых байт, потом «замерзает»
              (Cloudflare 16 КБ / троттлинг хостинга после рукопожатия).
              N=24000 даёт ровно 16384 байт расшифрованных данных, как в реальности.
"""

from __future__ import annotations

import argparse
import asyncio
import socket
import struct
import sys
from typing import Iterable, Optional, Tuple

from neurofree.strategies import find_sni

RST_ERR = "соединение сброшено макетом DPI"


def _rst(writer: asyncio.StreamWriter) -> None:
    sock = writer.get_extra_info("socket")
    try:
        if sock is not None:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    try:
        writer.close()
    except Exception:
        pass


class MockDPI:
    def __init__(self, mode: str = "sni", blocked: Optional[Iterable[str]] = None,
                 threshold: int = 24000, verbose: bool = False):
        self.mode = mode
        self.blocked = tuple(h.lower() for h in (blocked or ["chatgpt.com", "claude.ai",
                                                             "gemini.google.com"]))
        self.threshold = threshold
        self.verbose = verbose
        self.port = 0
        self.upstream: Tuple[str, int] = ("127.0.0.1", 443)
        self._server: Optional[asyncio.AbstractServer] = None
        self.stats = {"blocked": 0, "passed": 0, "throttled": 0}

    def _log(self, msg: str) -> None:
        if self.verbose:
            print(f"[mockdpi/{self.mode}] {msg}", file=sys.stderr, flush=True)

    def _match(self, data: bytes) -> Optional[str]:
        sni = find_sni(data)
        if not sni:
            return None
        host = sni[0].lower()
        for b in self.blocked:
            if host == b or host.endswith("." + b):
                return host
        return None

    async def start(self, upstream: Tuple[str, int], host: str = "127.0.0.1",
                    port: int = 0) -> int:
        self.upstream = upstream
        self._server = await asyncio.start_server(self._handle, host, port)
        self.port = self._server.sockets[0].getsockname()[1]
        return self.port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            ur, uw = await asyncio.open_connection(*self.upstream)
        except OSError:
            writer.close()
            return
        if self.mode == "drop":
            # соединение установлено, но ничего не пропускаем и не отвечаем
            try:
                while await reader.read(4096):
                    pass
            except (ConnectionError, OSError):
                pass
            finally:
                self.stats["blocked"] += 1
                _rst(writer)
                uw.close()
            return

        state = {"buf": b"", "outbuf": b"", "sent": 0, "blocked": False}
        await asyncio.gather(
            self._pump_in(reader, uw, state, writer),
            self._pump_out(ur, writer, state),
            return_exceptions=True,
        )
        for w in (writer, uw):
            try:
                w.close()
            except Exception:
                pass

    async def _pump_in(self, reader, uw, state, writer) -> None:
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                if state["blocked"]:
                    continue
                if self.mode == "sni":
                    host = self._match(data)
                    if host:
                        state["blocked"] = True
                        self.stats["blocked"] += 1
                        self._log(f"BLOCK {host} — полный SNI в одном пакете")
                        _rst(writer)
                        _rst(uw)
                        return
                elif self.mode == "stateful":
                    state["buf"] += data
                    if len(state["buf"]) > 600:
                        host = self._match(state["buf"])
                        if host:
                            state["blocked"] = True
                            self.stats["blocked"] += 1
                            self._log(f"BLOCK {host} — состояние пересобрано")
                            _rst(writer)
                            _rst(uw)
                            return
                uw.write(data)
                await uw.drain()
        except (ConnectionError, OSError):
            return

    async def _pump_out(self, ur, writer, state) -> None:
        try:
            while True:
                data = await ur.read(65536)
                if not data:
                    break
                if self.mode == "throttle":
                    # «дошло N байт — и тишина»: режем сырой поток без RST
                    room = self.threshold - state["sent"]
                    if room <= 0:
                        self.stats["throttled"] += 1
                        self._log(f"FROZEN на {state['sent']} байтах (сырых)")
                        await asyncio.sleep(30)
                        return
                    if len(data) > room:
                        writer.write(data[:room])
                        state["sent"] += room
                        await writer.drain()
                        self.stats["throttled"] += 1
                        self._log(f"FROZEN на {state['sent']} байтах (сырых)")
                        await asyncio.sleep(30)
                        return
                state["sent"] += len(data)
                writer.write(data)
                await writer.drain()
        except (ConnectionError, OSError):
            return


async def _main(args) -> None:
    dpi = MockDPI(mode=args.mode, blocked=args.block, threshold=args.threshold,
                  verbose=not args.quiet)
    port = await dpi.start((args.upstream_host, args.upstream_port), port=args.listen_port)
    print(f"макет DPI [{args.mode}] слушает 127.0.0.1:{port} -> "
          f"{args.upstream_host}:{args.upstream_port}", flush=True)
    try:
        await asyncio.sleep(3600)
    finally:
        await dpi.stop()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="макет ТСПУ для тестов neurofree")
    ap.add_argument("--mode", choices=["sni", "stateful", "drop", "throttle"], default="sni")
    ap.add_argument("--upstream-host", default="127.0.0.1")
    ap.add_argument("--upstream-port", type=int, required=True)
    ap.add_argument("--block", action="append", help="заблокированное имя (можно несколько)")
    ap.add_argument("--listen-port", type=int, default=0)
    ap.add_argument("--threshold", type=int, default=24000,
                    help="сколько сырых байт пропустить до замирания (24000 ≈ 16 КБ данных)")
    ap.add_argument("--quiet", action="store_true")
    asyncio.run(_main(ap.parse_args()))
