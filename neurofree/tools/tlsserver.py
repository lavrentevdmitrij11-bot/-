"""Локальный TLS-сервер для тестов: отдаёт большой ответ и «гео-отказ».

Используется в e2e-тестах вместо настоящего chatgpt.com — так проверяется
вся цепочка (handshake → HTTP → подсчёт байт) без интернета.
"""

from __future__ import annotations

import argparse
import asyncio
import ssl
import subprocess
from pathlib import Path
from typing import Optional, Tuple

DEFAULT_BODY = 40000


def ensure_cert(host: str, out_dir: Path) -> Tuple[Path, Path]:
    """Сгенерировать self-signed сертификат с SAN для host (если ещё нет)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    cert = out_dir / f"{host}.crt"
    key = out_dir / f"{host}.key"
    if cert.exists() and key.exists():
        return cert, key
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
         "-keyout", str(key), "-out", str(cert),
         "-subj", f"/CN={host}",
         "-addext", f"subjectAltName=DNS:{host}"],
        check=True, capture_output=True,
    )
    return cert, key


class TestServer:
    def __init__(self, host: str = "127.0.0.1", body_size: int = DEFAULT_BODY,
                 cert_dir: Optional[Path] = None):
        self.host = host
        self.body_size = body_size
        self.cert_dir = cert_dir or Path(__file__).resolve().parent.parent / "tests" / "certs"
        self.port = 0
        self._server: Optional[asyncio.AbstractServer] = None

    async def start(self, sni: str = "chatgpt.com", port: int = 0) -> int:
        cert, key = ensure_cert(sni, self.cert_dir)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert), str(key))
        try:
            ctx.set_alpn_protocols(["http/1.1"])
        except NotImplementedError:
            pass
        self._server = await asyncio.start_server(self._handle, self.host, port, ssl=ctx)
        self.port = self._server.sockets[0].getsockname()[1]
        return self.port

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
            writer.close()
            return
        path = b"/"
        try:
            path = head.split(b" ")[1]
        except IndexError:
            pass
        if path.startswith(b"/geo"):
            body = b'{"error":"unsupported_country","message":"ChatGPT is not available in your country"}'
            status = b"HTTP/1.1 403 Forbidden"
        else:
            body = b"x" * self.body_size
            status = b"HTTP/1.1 200 OK"
        try:
            writer.write(status + b"\r\nContent-Type: text/plain\r\nContent-Length: "
                         + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass


async def _main(host: str, sni: str, body_size: int, port: int = 0) -> None:
    srv = TestServer(host=host, body_size=body_size)
    port = await srv.start(sni=sni, port=port)
    print(f"TLS-тест-сервер: https://{host}:{port}/  (SNI {sni}, тело {body_size} байт)", flush=True)
    print("  /      -> 200 и большой ответ", flush=True)
    print("  /geo   -> 403 unsupported_country", flush=True)
    try:
        await asyncio.sleep(3600)
    except asyncio.CancelledError:
        pass
    finally:
        await srv.stop()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="локальный TLS-сервер для тестов neurofree")
    ap.add_argument("--listen", default="127.0.0.1")
    ap.add_argument("--sni", default="chatgpt.com")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--body", type=int, default=DEFAULT_BODY)
    a = ap.parse_args()
    try:
        asyncio.run(_main(a.listen, a.sni, a.body, a.port))
    except KeyboardInterrupt:
        pass
