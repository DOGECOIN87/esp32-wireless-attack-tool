#!/usr/bin/env python3
"""06_lnl.py — LiteNetLib (FateSystem jackpot) packet builder, listener, replayer.

Offsets derive from LiteNetLib source: property = byte0 & 0x1F, connection number =
bits 5-6, fragment = bit 7. Base header 1; Channeled 4 (seq u16 LE, channel), plus a
6-byte fragment header (id/part/total, u16 LE each) when bit 7 is set; ConnectRequest
18 (ProtocolId i32 LE @1 = 13, DateTime.UtcNow.Ticks i64 @5, peer id i32 @13,
addr len @17, SocketAddress, app data); Disconnect header+8 (ticks); Unconnected = 1.
NetDataWriter.Put(string) prefixes UTF-8 with a u16 byte count that includes a
trailing NUL (NetDataWriter.Put: Put((ushort)(size + 1))); GetString reads size-1.
See APPENDIX A of the design doc.

CLI:
  python3 06_lnl.py selftest
  python3 06_lnl.py listen --port 9999 [--proto 13] [--hex]
  python3 06_lnl.py unconnected --target 10.0.0.50:9050 --text hello
  python3 06_lnl.py replay cap.bin --target 10.0.0.50:9050 [--count 1] [--hex]
  python3 06_lnl.py connect --target 10.0.0.50:9050 --key SECRET [--time-ticks N]
  python3 06_lnl.py disconnect --target 10.0.0.50:9050
"""
import argparse, os, socket, struct, sys, time

PROTO_ID = 13
TICKS_EPOCH = 621_355_968_000_000_000  # .NET ticks at 1970-01-01 (100 ns units)
UNRELIABLE, CHANNELED, RELIABLE_MERGED, ACK, PING, PONG = 0, 1, 2, 3, 4, 5
CONNECT_REQUEST, CONNECT_ACCEPT, DISCONNECT, UNCONNECTED = 6, 7, 8, 9
MTU_CHECK, MTU_OK, BROADCAST, MERGED = 10, 11, 12, 13
NAMES = {0: "Unreliable", 1: "Channeled", 2: "ReliableMerged", 3: "Ack", 4: "Ping",
         5: "Pong", 6: "ConnectRequest", 7: "ConnectAccept", 8: "Disconnect",
         9: "UnconnectedMessage", 10: "MtuCheck", 11: "MtuOk", 12: "Broadcast",
         13: "Merged", 14: "ShutdownOk", 15: "PeerNotFound", 16: "InvalidProtocol",
         17: "NatMessage", 18: "Empty"}


def _hdr(prop: int, conn: int = 0, frag: bool = False) -> bytes:
    if prop > 31:
        raise ValueError("property range 0..31")
    b = prop | ((conn & 0x03) << 5) | (0x80 if frag else 0)
    return bytes([b])


def build_unconnected(payload: bytes, conn: int = 0) -> bytes:
    return _hdr(UNCONNECTED, conn) + payload


def build_broadcast(payload: bytes, conn: int = 0) -> bytes:
    return _hdr(BROADCAST, conn) + payload


def build_channeled(seq: int, channel: int, payload: bytes, conn: int = 0,
                    prop: int = CHANNELED) -> bytes:
    return _hdr(prop, conn) + struct.pack("<HB", seq & 0xFFFF, channel & 0xFF) + payload


def _sockaddr(ip: str, port: int) -> bytes:
    fam = 2
    packed = socket.inet_aton(ip)
    return struct.pack("<H", fam) + struct.pack("!H", port) + packed + b"\x00" * 8


def _now_ticks() -> int:
    return TICKS_EPOCH + time.time_ns() // 100


def _put_string(s: str) -> bytes:
    """NetDataWriter.Put(string): u16 byte count incl. trailing NUL, UTF-8, NUL."""
    kb = s.encode("utf-8")
    if len(kb) > 0xFFFE:
        raise ValueError("string too long")
    return struct.pack("<H", len(kb) + 1) + kb + b"\x00"


def build_connect_request(ip: str, port: int, key: str, when_ticks: int | None = None,
                          peer_id: int = 1, conn: int = 0) -> bytes:
    t = int(when_ticks if when_ticks is not None else _now_ticks())
    addr = _sockaddr(ip, port)
    return (_hdr(CONNECT_REQUEST, conn) + struct.pack("<I", PROTO_ID)
            + struct.pack("<q", t) + struct.pack("<i", peer_id)
            + bytes([len(addr)]) + addr + _put_string(key))


def build_disconnect(when_ticks: int | None = None, conn: int = 0) -> bytes:
    t = int(when_ticks if when_ticks is not None else _now_ticks())
    return _hdr(DISCONNECT, conn) + struct.pack("<q", t)


def build_fragment(frag_id: int, part: int, total: int, seq: int, channel: int,
                   payload: bytes, conn: int = 0, prop: int = CHANNELED) -> bytes:
    """Channeled packet with the 0x80 fragment bit and 6-byte id/part/total header."""
    return (_hdr(prop, conn, frag=True)
            + struct.pack("<HB", seq & 0xFFFF, channel & 0xFF)
            + struct.pack("<HHH", frag_id & 0xFFFF, part & 0xFFFF, total & 0xFFFF)
            + payload)


def parse(data: bytes) -> dict:
    if not data:
        raise ValueError("empty")
    p = data[0]
    out = {"property": p & 0x1F, "name": NAMES.get(p & 0x1F, "?"),
           "conn": (p >> 5) & 0x03, "frag": bool(p & 0x80), "raw_len": len(data)}
    prop = out["property"]
    if prop in (0, 1, 2, 3):
        if len(data) < 4:
            raise ValueError("short channeled header")
        out["seq"] = struct.unpack_from("<H", data, 1)[0]
        out["channel"] = data[3]
        off = 4
        if out["frag"]:
            if len(data) < off + 6:
                raise ValueError("short fragment header")
            out["frag_id"], out["frag_part"], out["frag_total"] = struct.unpack_from(
                "<HHH", data, off)
            off += 6
        out["payload"] = data[off:]
    elif prop == UNCONNECTED or prop == BROADCAST:
        out["payload"] = data[1:]
    elif prop == CONNECT_REQUEST:
        if len(data) < 18:
            raise ValueError("short connect request")
        out["protocol"] = struct.unpack_from("<I", data, 1)[0]
        out["time_ticks"] = struct.unpack_from("<q", data, 5)[0]
        out["peer_id"] = struct.unpack_from("<i", data, 13)[0]
        alen = data[17]
        out["addr_len"] = alen
        if alen in (16, 28):
            out["addr"] = data[18:18 + alen]
            rest = data[18 + alen:]
        else:
            out["addr"] = b""
            rest = data[18:]
        if len(rest) >= 2:
            out["key_len"] = struct.unpack_from("<H", rest, 0)[0]
            kb = rest[2:2 + out["key_len"]]
            out["key"] = kb[:-1] if kb.endswith(b"\x00") else kb
        else:
            out["key_len"] = 0
            out["key"] = b""
    elif prop == DISCONNECT:
        out["time_ticks"] = struct.unpack_from("<q", data, 1)[0] if len(data) >= 9 else 0
    else:
        out["payload"] = data[1:]
    return out


def hexdump(b: bytes, limit: int = 96) -> str:
    h = b[:limit].hex(" ")
    return h + (" …" if len(b) > limit else "")


def addr_tuple(s: str):
    host, _, port = s.partition(":")
    if not host or not port:
        raise ValueError(f"target must be HOST:PORT, got {s!r}")
    return host, int(port)


def selftest() -> int:
    fails = 0

    def ok(cond, msg):
        nonlocal fails
        print(("PASS " if cond else "FAIL ") + msg)
        fails += 0 if cond else 1

    u = build_unconnected(b"HELLO")
    ok(u[0] == 0x09, "unconnected property byte")
    ok(parse(u)["payload"] == b"HELLO", "unconnected roundtrip")

    b = build_broadcast(b"X", conn=2)
    ok(b[0] == (BROADCAST | (2 << 5)), "broadcast property/conn bits")

    cr = build_connect_request("10.1.2.3", 9050, "KEY", when_ticks=1234, peer_id=7)
    ok(cr[0] == CONNECT_REQUEST, "connect request property byte")
    ok(struct.unpack_from("<I", cr, 1)[0] == PROTO_ID, "protocol id LE @1")
    ok(struct.unpack_from("<q", cr, 5)[0] == 1234, "ticks i64 LE @5")
    ok(struct.unpack_from("<i", cr, 13)[0] == 7, "peer id i32 LE @13")
    ok(cr[17] == 16, "address length @17")
    ok(cr[34:36] == b"\x04\x00", "key u16 length incl. NUL @34")
    ok(cr[36:40] == b"KEY\x00", "key bytes + NUL @36")
    p = parse(cr)
    ok(p["addr"][:2] == b"\x02\x00", "sockaddr family LE")
    ok(struct.unpack("!H", p["addr"][2:4])[0] == 9050, "sockaddr port BE")
    ok(p["key"] == b"KEY" and p["time_ticks"] == 1234, "key/ticks roundtrip")
    ok(p["conn"] == 0 and p["frag"] is False, "connect conn/frag clear")

    ch = build_channeled(0xBEEF, 3, b"DATA", conn=1, prop=RELIABLE_MERGED)
    ok(ch[0] == (RELIABLE_MERGED | (1 << 5)), "channeled property/conn")
    q = parse(ch)
    ok(q["seq"] == 0xBEEF and q["channel"] == 3 and q["payload"] == b"DATA",
       "channeled roundtrip")

    fr = _hdr(CHANNELED, 0, frag=True)
    ok(parse(fr + struct.pack("<HBHHH", 1, 0, 9, 0, 1))["frag"] is True, "fragment bit")

    f = build_fragment(0x1234, 1, 3, 0xBEEF, 2, b"FRAGDATA")
    pf = parse(f)
    ok((pf["frag"], pf["frag_id"], pf["frag_part"], pf["frag_total"], pf["payload"])
       == (True, 0x1234, 1, 3, b"FRAGDATA"), "fragment header roundtrip")

    d = build_disconnect(when_ticks=55)
    ok(d[0] == DISCONNECT and struct.unpack_from("<q", d, 1)[0] == 55, "disconnect layout")

    print(f"\n{'ALL PASS' if fails == 0 else f'{fails} FAILURES'}")
    return 0 if fails == 0 else 1


def cmd_listen(a) -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((a.bind, a.port))
    print(f"[*] listening udp {a.bind}:{a.port} (Ctrl-C to stop)")
    try:
        while True:
            data, peer = s.recvfrom(4096)
            try:
                p = parse(data)
            except ValueError as e:
                print(f"[{peer[0]}:{peer[1]}] {len(data)}b parse={e}")
                continue
            if a.proto and p.get("protocol") != a.proto and p["property"] == CONNECT_REQUEST:
                continue
            extra = ""
            if p["property"] == CONNECT_REQUEST:
                extra = f" pid={p.get('protocol')} peer={p.get('peer_id')} key={p.get('key')!r}"
            if "frag_id" in p:
                extra += f" frag={p['frag_id']}/{p['frag_part']}/{p['frag_total']}"
            print(f"[{peer[0]}:{peer[1]}] {len(data)}b prop={p['name']} conn={p['conn']}"
                  f" frag={p['frag']}{extra} {hexdump(data) if a.hex else ''}")
    except KeyboardInterrupt:
        return 0


def _send(target, data: bytes, count: int, delay: float, hexout: bool):
    host, port = addr_tuple(target)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for i in range(count):
        s.sendto(data, (host, port))
        print(f"[>] {host}:{port} {len(data)}b #{i + 1}" + (f" {hexdump(data)}" if hexout else ""))
        if i + 1 < count:
            time.sleep(delay)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("selftest")

    lp = sub.add_parser("listen")
    lp.add_argument("--bind", default="0.0.0.0")
    lp.add_argument("--port", type=int, required=True)
    lp.add_argument("--proto", type=int, default=0)
    lp.add_argument("--hex", action="store_true")
    lp.set_defaults(fn=cmd_listen)

    up = sub.add_parser("unconnected")
    up.add_argument("--target", required=True)
    up.add_argument("--text", default="")
    up.add_argument("--bytes-hex", default="")
    up.add_argument("--count", type=int, default=1)
    up.add_argument("--delay", type=float, default=0.1)
    up.add_argument("--hex", action="store_true")
    up.set_defaults(fn=lambda a: _send(a.target, build_unconnected(
        bytes.fromhex(a.bytes_hex) if a.bytes_hex else a.text.encode()),
        a.count, a.delay, a.hex))

    rp = sub.add_parser("replay")
    rp.add_argument("file")
    rp.add_argument("--target", required=True)
    rp.add_argument("--count", type=int, default=1)
    rp.add_argument("--delay", type=float, default=0.2)
    rp.add_argument("--hex", action="store_true")
    rp.set_defaults(fn=lambda a: _send(a.target, open(a.file, "rb").read(),
                                       a.count, a.delay, a.hex))

    cp = sub.add_parser("connect")
    cp.add_argument("--target", required=True)
    cp.add_argument("--key", required=True)
    cp.add_argument("--time-ticks", type=int, default=None)
    cp.add_argument("--peer-id", type=int, default=1)
    cp.add_argument("--conn", type=int, default=0)
    cp.add_argument("--count", type=int, default=1)
    cp.add_argument("--delay", type=float, default=0.5)
    cp.add_argument("--hex", action="store_true")
    cp.set_defaults(fn=lambda a: _send(a.target, build_connect_request(
        *addr_tuple(a.target), a.key, a.time_ticks, a.peer_id, a.conn),
        a.count, a.delay, a.hex))

    dp = sub.add_parser("disconnect")
    dp.add_argument("--target", required=True)
    dp.add_argument("--conn", type=int, default=0)
    dp.add_argument("--count", type=int, default=1)
    dp.add_argument("--delay", type=float, default=0.5)
    dp.add_argument("--hex", action="store_true")
    dp.set_defaults(fn=lambda a: _send(a.target, build_disconnect(None, a.conn),
                                       a.count, a.delay, a.hex))

    a = ap.parse_args()
    return selftest() if a.cmd == "selftest" else a.fn(a)


if __name__ == "__main__":
    sys.exit(main())

