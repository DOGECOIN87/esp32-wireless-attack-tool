#!/usr/bin/env python3
"""Unit tests for 06_lnl.py (stdlib unittest; run: python3 test_lnl.py -v)."""
import struct
import unittest

import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("lnl", Path(__file__).with_name("06_lnl.py"))
lnl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lnl)


class TestLNL(unittest.TestCase):
    def test_unconnected_golden(self):
        p = lnl.build_unconnected(b"HELLO")
        self.assertEqual(p, b"\x09HELLO")

    def test_broadcast_conn_bits(self):
        p = lnl.build_broadcast(b"X", conn=2)
        self.assertEqual(p[0], lnl.BROADCAST | (2 << 5))
        self.assertEqual(lnl.parse(p)["conn"], 2)

    def test_connect_request_layout(self):
        p = lnl.build_connect_request("10.1.2.3", 9050, "KEY", when_ticks=1234, peer_id=7)
        self.assertEqual(p[0], lnl.CONNECT_REQUEST)
        self.assertEqual(struct.unpack_from("<I", p, 1)[0], lnl.PROTO_ID)
        self.assertEqual(struct.unpack_from("<q", p, 5)[0], 1234)
        self.assertEqual(struct.unpack_from("<i", p, 13)[0], 7)
        self.assertEqual(p[17], 16)
        self.assertEqual(p[18:20], b"\x02\x00")
        self.assertEqual(struct.unpack("!H", p[20:22])[0], 9050)
        self.assertEqual(p[34:36], b"\x04\x00", "u16 key length incl. NUL")
        self.assertEqual(p[36:40], b"KEY\x00", "UTF-8 key plus NUL")

    def test_connect_request_roundtrip(self):
        p = lnl.build_connect_request("192.168.0.9", 51820, "vk3y", when_ticks=9, peer_id=3, conn=1)
        d = lnl.parse(p)
        self.assertEqual(d["key"], b"vk3y")
        self.assertEqual(d["time_ticks"], 9)
        self.assertEqual(d["peer_id"], 3)
        self.assertEqual(d["conn"], 1)
        self.assertFalse(d["frag"])

    def test_channeled_roundtrip(self):
        p = lnl.build_channeled(0xBEEF, 3, b"DATA", conn=1, prop=lnl.RELIABLE_MERGED)
        self.assertEqual(p[0], lnl.RELIABLE_MERGED | (1 << 5))
        d = lnl.parse(p)
        self.assertEqual((d["seq"], d["channel"], d["payload"]), (0xBEEF, 3, b"DATA"))

    def test_fragment_bit(self):
        p = b"\x81" + struct.pack("<HBHHH", 1, 0, 9, 0, 1)
        self.assertTrue(lnl.parse(p)["frag"])

    def test_fragment_header(self):
        p = lnl.build_fragment(0x2222, 1, 4, 7, 2, b"SEG")
        d = lnl.parse(p)
        self.assertTrue(d["frag"])
        self.assertEqual((d["frag_id"], d["frag_part"], d["frag_total"]), (0x2222, 1, 4))
        self.assertEqual((d["seq"], d["channel"], d["payload"]), (7, 2, b"SEG"))

    def test_short_fragment_rejected(self):
        with self.assertRaises(ValueError):
            lnl.parse(b"\x81" + struct.pack("<HB", 1, 0) + b"\x00\x00")

    def test_addr_tuple(self):
        self.assertEqual(lnl.addr_tuple("10.0.0.1:9050"), ("10.0.0.1", 9050))
        with self.assertRaises(ValueError):
            lnl.addr_tuple("10.0.0.1")

    def test_disconnect(self):
        p = lnl.build_disconnect(when_ticks=55)
        self.assertEqual(struct.unpack_from("<q", p, 1)[0], 55)

    def test_short_connect_rejected(self):
        with self.assertRaises(ValueError):
            lnl.parse(b"\x06\x00")

    def test_selftest_passes(self):
        self.assertEqual(lnl.selftest(), 0)


if __name__ == "__main__":
    unittest.main()
