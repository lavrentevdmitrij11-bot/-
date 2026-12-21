"""E2E: локальный TLS-сервер + макет ТСПУ + настоящий детектор/прокси.

Никакого интернета: проверяем, что инструмент правильно определяет слой
блокировки и что макет DPI, режущий по SNI, действительно обходится.
"""

from __future__ import annotations

import asyncio
import ssl
import unittest

from neurofree.config import Settings
from neurofree.netio import build_client_hello, payload_probe, send_planned
from neurofree.proxy import Proxy
from neurofree.strategies import PRESETS
from neurofree.tools.mockdpi import MockDPI
from neurofree.tools.tlsserver import TestServer

HOST = "chatgpt.com"
INSECURE = True


class Harness:
    """Поднимает TLS-сервер и (опционально) макет DPI перед ним."""

    def __init__(self):
        self.server = TestServer(body_size=40000)
        self.dpi = None
        self.target_port = 0

    async def start(self, mode: str = None, threshold: int = 16384):
        port = await self.server.start(sni=HOST)
        if mode:
            self.dpi = MockDPI(mode=mode, threshold=threshold)
            self.target_port = await self.dpi.start(("127.0.0.1", port))
        else:
            self.target_port = port
        return self

    async def stop(self):
        if self.dpi:
            await self.dpi.stop()
        await self.server.stop()


def run(coro):
    return asyncio.run(coro)


class TestLayerDetection(unittest.TestCase):
    def test_clean_server_is_ok(self):
        async def go():
            h = await Harness().start()
            try:
                return await payload_probe(HOST, port=h.target_port, strategy=PRESETS["direct"],
                                           insecure=INSECURE, timeout=8,
                                           connect_override=("127.0.0.1", h.target_port))
            finally:
                await h.stop()
        res = run(go())
        self.assertEqual(res.layer, "ok", res)
        self.assertTrue(res.ok)
        self.assertEqual(res.status, 200)
        self.assertGreater(res.bytes_decoded, 39000)

    def test_sni_block_detected_direct(self):
        async def go():
            h = await Harness().start(mode="sni")
            try:
                return await payload_probe(HOST, port=h.target_port, strategy=PRESETS["direct"],
                                           insecure=INSECURE, timeout=8,
                                           connect_override=("127.0.0.1", h.target_port))
            finally:
                await h.stop()
        res = run(go())
        self.assertEqual(res.layer, "sni_reset", res)

    def test_sni_block_bypassed_by_split(self):
        async def go():
            h = await Harness().start(mode="sni")
            try:
                return await payload_probe(HOST, port=h.target_port, strategy=PRESETS["sni1"],
                                           insecure=INSECURE, timeout=8,
                                           connect_override=("127.0.0.1", h.target_port))
            finally:
                await h.stop()
        res = run(go())
        self.assertEqual(res.layer, "ok", res)
        self.assertGreater(res.bytes_decoded, 39000)
        self.assertGreater(res.segments, 1)

    def test_stateful_block_not_bypassed(self):
        """Честное ограничение: если DPI пересобирает поток, desync не спасает."""
        async def go():
            h = await Harness().start(mode="stateful")
            try:
                return await payload_probe(HOST, port=h.target_port, strategy=PRESETS["sni1"],
                                           insecure=INSECURE, timeout=8,
                                           connect_override=("127.0.0.1", h.target_port))
            finally:
                await h.stop()
        res = run(go())
        self.assertIn(res.layer, ("sni_reset", "sni_timeout"), res)

    def test_drop_mode_is_timeout(self):
        async def go():
            h = await Harness().start(mode="drop")
            try:
                return await payload_probe(HOST, port=h.target_port, strategy=PRESETS["sni1"],
                                           insecure=INSECURE, timeout=2,
                                           connect_override=("127.0.0.1", h.target_port))
            finally:
                await h.stop()
        res = run(go())
        self.assertEqual(res.layer, "sni_timeout", res)

    def test_throttle_after_handshake_detected(self):
        async def go():
            h = await Harness().start(mode="throttle", threshold=24000)
            try:
                return await payload_probe(HOST, port=h.target_port, strategy=PRESETS["sni1"],
                                           insecure=INSECURE, timeout=4,
                                           connect_override=("127.0.0.1", h.target_port))
            finally:
                await h.stop()
        res = run(go())
        self.assertEqual(res.layer, "throttle_16k", res)
        self.assertFalse(res.ok)
        self.assertLess(res.bytes_decoded, 20000)

    def test_geo_block_detected(self):
        async def go():
            h = await Harness().start()
            try:
                return await payload_probe(HOST, port=h.target_port, strategy=PRESETS["direct"],
                                           insecure=INSECURE, timeout=8, path="/geo",
                                           connect_override=("127.0.0.1", h.target_port))
            finally:
                await h.stop()
        res = run(go())
        self.assertEqual(res.layer, "geo", res)
        self.assertEqual(res.status, 403)


class TestProxyEndToEnd(unittest.TestCase):
    """Полный путь: клиент → наш прокси → макет DPI → TLS-сервер."""

    async def _through_proxy(self, strategy: str, mode: str = "sni"):
        harness = await Harness().start(mode=mode)
        settings = Settings(
            listen="127.0.0.1:0",
            strategy=strategy,
            hosts=[HOST],
            connect_override=f"127.0.0.1:{harness.target_port}",
        )
        proxy = Proxy(settings)
        await proxy.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
            writer.write(f"CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\n\r\n".encode())
            await writer.drain()
            head = await reader.readuntil(b"\r\n\r\n")
            assert b"200" in head, head

            obj, inb, outb, hello = build_client_hello(HOST, insecure=INSECURE)
            writer.write(hello)
            await writer.drain()

            deadline = asyncio.get_running_loop().time() + 8
            while True:
                try:
                    obj.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    pass
                remain = max(0.1, deadline - asyncio.get_running_loop().time())
                data = await asyncio.wait_for(reader.read(65536), remain)
                if not data:
                    raise ConnectionError("закрыто до handshake")
                inb.write(data)
                out = outb.read()
                if out:
                    writer.write(out)
                    await writer.drain()

            obj.write(f"GET / HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode())
            out = outb.read()
            if out:
                writer.write(out)
                await writer.drain()

            body = b""
            while len(body) < 40000:
                try:
                    chunk = obj.read(65536)
                    if not chunk:
                        break
                    body += chunk
                    out = outb.read()
                    if out:
                        writer.write(out)
                        await writer.drain()
                    continue
                except ssl.SSLWantReadError:
                    pass
                try:
                    data = await asyncio.wait_for(reader.read(65536), 3)
                except asyncio.TimeoutError:
                    break
                if not data:
                    break
                inb.write(data)
            writer.close()
            return body, proxy.stats
        finally:
            proxy.close()
            await harness.stop()

    def test_proxy_bypasses_sni_block(self):
        body, stats = run(self._through_proxy("sni1"))
        self.assertGreater(len(body), 39000)
        self.assertGreaterEqual(stats.get("desync", 0), 1)

    def test_proxy_direct_fails(self):
        with self.assertRaises((ConnectionError, asyncio.TimeoutError, ssl.SSLError)):
            run(self._through_proxy("direct"))


if __name__ == "__main__":
    unittest.main()
