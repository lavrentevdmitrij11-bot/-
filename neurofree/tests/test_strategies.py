"""Юнит-тесты разбора ClientHello и планирования сегментов."""

from __future__ import annotations

import ssl
import unittest

from neurofree.strategies import (
    PRESETS, Strategy, find_sni, is_tls_client_hello, parse_strategy, tls_record_length,
)


def client_hello(host: str = "chatgpt.com") -> bytes:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(inb, outb, server_hostname=host)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outb.read()


class TestSNI(unittest.TestCase):
    def test_is_client_hello(self):
        hello = client_hello()
        self.assertTrue(is_tls_client_hello(hello))
        self.assertFalse(is_tls_client_hello(b"GET / HTTP/1.1\r\n"))

    def test_record_length(self):
        hello = client_hello()
        self.assertEqual(tls_record_length(hello), len(hello))
        self.assertIsNone(tls_record_length(hello[:3]))

    def test_find_sni(self):
        hello = client_hello("chatgpt.com")
        host, start, end = find_sni(hello)
        self.assertEqual(host, "chatgpt.com")
        self.assertEqual(hello[start:end], b"chatgpt.com")

    def test_find_sni_incomplete(self):
        hello = client_hello()
        self.assertIsNone(find_sni(hello[:100]))   # ClientHello не поместился

    def test_not_tls(self):
        self.assertIsNone(find_sni(b"GET / HTTP/1.1\r\nHost: chatgpt.com\r\n\r\n"))


class TestStrategies(unittest.TestCase):
    def test_no_leak_for_sni_strategies(self):
        hello = client_hello("chatgpt.com")
        for name in ("sni1", "sni2", "sni3", "sni-mid", "sni1+mid", "sni1+2", "cap64+sni2"):
            plan = PRESETS[name].plan(hello)
            self.assertGreater(len(plan), 1, name)
            joined = [chunk for chunk, _ in plan]
            self.assertFalse(any(b"chatgpt.com" in c for c in joined),
                             f"{name} оставляет полный SNI в одном сегменте")
            self.assertEqual(b"".join(joined), hello, f"{name} теряет байты")

    def test_sni0_splits_before_hostname(self):
        """sni0 режет ПЕРЕД именем: второй сегмент содержит хост целиком.

        Это работает против DPI, который смотрит только первый пакет,
        но не против пересобирающего фильтра — поэтому sni1 и глубже надёжнее.
        """
        hello = client_hello("chatgpt.com")
        plan = PRESETS["sni0"].plan(hello)
        self.assertEqual(len(plan), 2)
        self.assertNotIn(b"chatgpt.com", plan[0][0])
        self.assertIn(b"chatgpt.com", plan[1][0])

    def test_direct_is_single_write(self):
        hello = client_hello()
        plan = PRESETS["direct"].plan(hello)
        self.assertEqual(len(plan), 1)
        self.assertEqual(plan[0][0], hello)

    def test_fixed_split(self):
        hello = client_hello()
        plan = parse_strategy("split=1+100").plan(hello)
        self.assertEqual([len(c) for c, _ in plan], [1, 99, len(hello) - 100])

    def test_cap(self):
        hello = client_hello()
        plan = parse_strategy("cap=64").plan(hello)
        self.assertEqual(len(plan[0][0]), 64)
        self.assertEqual(b"".join(c for c, _ in plan), hello)

    def test_delay_between_segments(self):
        plan = parse_strategy("sni=1,delay=20").plan(client_hello())
        self.assertEqual(plan[0][1], 0.0)
        self.assertAlmostEqual(plan[1][1], 0.02)

    def test_parse_errors(self):
        with self.assertRaises(ValueError):
            parse_strategy("")
        with self.assertRaises(ValueError):
            parse_strategy("мусор")
        with self.assertRaises(ValueError):
            parse_strategy("cap=")

    def test_plan_on_http_payload(self):
        data = b"GET / HTTP/1.1\r\nHost: chatgpt.com\r\n\r\n"
        plan = PRESETS["sni1"].plan(data)          # SNI нет → просто один сегмент
        self.assertEqual(b"".join(c for c, _ in plan), data)

    def test_inactive_strategy(self):
        self.assertFalse(Strategy("x").active)
        self.assertTrue(Strategy("x", splits=(1,)).active)


if __name__ == "__main__":
    unittest.main()
