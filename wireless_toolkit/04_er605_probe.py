#!/usr/bin/env python3
"""04_er605_probe.py — read-only TP-Link ER605 / Omada fingerprint.

Usage:
  python3 04_er605_probe.py --probe https://192.168.0.1
  python3 04_er605_probe.py --probe http://192.168.0.1 --login admin admin
  python3 04_er605_probe.py --udp 192.168.0.1

Probes are GETs plus optional login POSTs; the only state is the session cookie.
Works against the LAN portal or a WAN-exposed portal. Never changes config.
"""
import argparse, http.cookiejar, re, socket, ssl, sys
import urllib.error, urllib.parse, urllib.request

UA = "Mozilla/5.0 (X11; Linux x86_64) er605-probe/1.0"
PATHS = ["/", "/cgi-bin/luci/", "/web/", "/login.html", "/cgi-bin/luci/admin/status"]
TITLE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)
BUILD = re.compile(rb"(\d+\.\d+\.\d+\s+Build\s+\d{8}\s*(?:Rel\.\d+)?)", re.I)
OMADA = re.compile(rb"(omada|tp-?link|er605|luci|wireless router|safe ?stream)", re.I)


def opener():
    cj = http.cookiejar.CookieJar()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(cj),
        urllib.request.HTTPSHandler(context=ctx)), cj


def snoop(op, url, timeout=6):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with op.open(req, timeout=timeout) as r:
        body = r.read(262144)
        return r.status, dict(r.headers), body, r.geturl()


def banner(url):
    print(f"[*] target {url}")
    op, cj = opener()
    fp = {}
    for p in PATHS:
        try:
            st, hd, body, final = snoop(op, urllib.parse.urljoin(url, p))
        except Exception as e:
            print(f"  {p:<28} ERR {e}")
            continue
        t = TITLE.search(body)
        title = t.group(1).decode("utf-8", "replace").strip()[:80] if t else ""
        b = BUILD.search(body)
        print(f"  {p:<28} {st} len={len(body)} title={title!r}"
              + (f" build={b.group(1).decode()}" if b else ""))
        for pat, name in ((BUILD, "build"), (OMADA, "product")):
            m = pat.search(body)
            if m:
                fp.setdefault(name, m.group(1).decode("utf-8", "replace") if pat is BUILD else "match")
    cookie_names = sorted({c.name for c in cj})
    print(f"[*] cookies: {cookie_names or 'none'}")
    if cookie_names:
        print("[*] sysAuth-style cookies are password-derived on legacy builds; capture and crack offline")
    if fp.get("build"):
        print(f"[+] firmware candidate: {fp['build']}")
        fixed = (2, 3, 1)
        m = re.match(r"(\d+)\.(\d+)\.(\d+)", fp["build"])
        if m:
            v = tuple(map(int, m.groups()))
            print(f"[*] CVE-2025-7850 eligibility: {'YES (below 2.3.1)' if v < fixed else 'no (>= 2.3.1)'}")
            print(f"[*] CVE-2024-25139 eligibility: {'YES (below 2.2.4)' if v < (2, 2, 4) else 'no (>= 2.2.4)'}")
            print(f"[*] CVE-2024-5227 eligibility: {'YES (2.2.2 band)' if v == (2, 2, 2) else 'unlikely by version'}")
    return fp


def login(url, user, pw):
    print(f"[*] login attempt {user!r} at {url}")
    op, cj = opener()
    for path in ("/cgi-bin/luci/", "/"):
        data = urllib.parse.urlencode({"username": user, "password": pw}).encode()
        req = urllib.request.Request(urllib.parse.urljoin(url, path), data=data,
                                     headers={"User-Agent": UA,
                                              "Content-Type": "application/x-www-form-urlencoded"})
        try:
            with op.open(req, timeout=6) as r:
                body = r.read(8192)
                st, hd, final = r.status, dict(r.headers), r.geturl()
        except urllib.error.HTTPError as e:
            st, hd, final = e.code, dict(e.headers), url
            body = e.read(8192)
        except Exception as e:
            print(f"  {path:<16} ERR {e}")
            continue
        loc = hd.get("Location", "")
        stok = ""
        for src in (loc, final, body.decode("utf-8", "replace")):
            m = re.search(r"stok[=/]([A-Za-z0-9]+)", src)
            if m:
                stok = m.group(1)
                break
        cookies = sorted({c.name for c in cj})
        print(f"  {path:<16} {st} loc={loc[:60]!r} cookies={cookies}")
        if stok or "sysauth" in {c.lower() for c in cookies}:
            print(f"[+] AUTH OK via {path} stok={stok or '-'} cookies={cookies}")
            return True
    print("[-] no authenticated session with these credentials")
    return False


def udp(host):
    print(f"[*] UDP discovery probe {host} (empty datagrams, 2 s)")
    for port in (29810, 29811, 29812, 29813, 29814):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        s.sendto(b"", (host, port))
        try:
            data, addr = s.recvfrom(2048)
            print(f"  udp/{port} reply {len(data)}b from {addr[0]} {data[:32].hex()}")
        except socket.timeout:
            print(f"  udp/{port} no reply")
        finally:
            s.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--probe", metavar="URL", default="https://192.168.0.1")
    ap.add_argument("--login", nargs=2, metavar=("USER", "PASS"))
    ap.add_argument("--udp", metavar="HOST")
    a = ap.parse_args()
    try:
        banner(a.probe)
        if a.login:
            login(a.probe, *a.login)
        if a.udp:
            udp(a.udp)
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
