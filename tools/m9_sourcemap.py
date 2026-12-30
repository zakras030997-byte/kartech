# -*- coding: utf-8 -*-
"""M9 sourcemap-dump — выкачивает .map бандлов и извлекает исходники (урок «ГТА»).

CLI:
  python3 m9_sourcemap.py --url http://target/ [ --socks 127.0.0.1:19050 ]
                          [ --pages /,/ua/,/ua/shop ] [ --out outdir ]

Выход: outdir/report.json {maps, sources, secrets, endpoints} + src/*.<flat>
Паттерны секрета/эндпоинта — из AAR: sitekey/api_*, 0x…, /api/…, password=, token=
"""
from __future__ import annotations
import argparse, json, os, re, socket, sys, time, urllib.request

SOCKS = None  # None | (host, port) — SOCKS5 через сокет-клиент
EXTRA_HEADERS = {}  # маркировка bb-профиля: {"Name": "value"}
PACE = 0.0          # минимальная пауза между запросами, сек (темп bb)
_LAST_REQ = [0.0]

PAGES_DEFAULT = ["/"]
SECRET_RE = re.compile(
    r"(api[_-]?key|secret|sitekey|password|token|bearer)[\"' :=]+([A-Za-z0-9_@.!x-]{8,60})",
    re.I)
ENDPOINT_RE = re.compile(r"/api/[a-z_/{}$-]{3,50}|https?://[a-z0-9.-]+\.[a-z]{2,6}[a-z0-9/_-]*", re.I)


def _socks_connect(host: str, port: int, timeout: float = 12):
    s = socket.create_connection(SOCKS, timeout)
    s.sendall(b"\x05\x01\x00")            # greeting: no-auth
    if s.recv(2) != b"\x05\x00":
        raise OSError("socks: no-auth rejected")
    host_b = host.encode()
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b
              + port.to_bytes(2, "big"))
    r = s.recv(10)
    if r[1] != 0:
        raise OSError(f"socks: connect failed {r[1]}")
    return s


def _clean_header_pairs(pairs) -> dict:
    """['Name: value', ...] → {"Name": "value"}; CRLF-мусор отбрасывается."""
    out = {}
    for item in pairs or []:
        if ":" not in str(item):
            continue
        k, v = str(item).split(":", 1)
        k, v = k.strip(), v.strip()
        if k and v and "\r" not in k + v and "\n" not in k + v:
            out[k] = v
    return out


def _pace_wait():
    """Темп bb: пауза не меньше PACE между последовательными запросами."""
    if PACE and _LAST_REQ[0]:
        delay = PACE - (time.monotonic() - _LAST_REQ[0])
        if delay > 0:
            time.sleep(delay)
    _LAST_REQ[0] = time.monotonic()


def fetch(url: str, timeout: float = 15) -> bytes:
    _pace_wait()
    if SOCKS:
        parsed = urllib.parse.urlsplit(url)
        host, port = parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80)
        s = _socks_connect(host, port)
        mark = "".join(f"{k}: {v}\r\n" for k, v in EXTRA_HEADERS.items())
        req = (f"GET {parsed.path or '/'}{'?' + parsed.query if parsed.query else ''} "
               f"HTTP/1.0\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\n" + mark +
               f"Connection: close\r\n\r\n").encode()
        s.sendall(req)
        buf = b""
        try:
            while True:
                d = s.recv(65536)
                if not d:
                    break
                buf += d
        finally:
            s.close()
        head, _, body = buf.partition(b"\r\n\r\n")
        if b"200" not in head.split(b"\r\n")[0]:
            raise OSError(f"http {head.split(chr(13).encode())[0][:60]!r}")
        if b"Transfer-Encoding: chunked" in head:
            out, rest = b"", body
            while rest:
                line, _, rest = rest.partition(b"\r\n")
                n = int(line.split(b";")[0] or b"0", 16)
                if not n:
                    break
                out += rest[:n]
                rest = rest[n + 2:]
            body = out
        return body
    with urllib.request.urlopen(urllib.request.Request(
            url, headers={"User-Agent": "Mozilla/5.0", **EXTRA_HEADERS}),
            timeout=timeout) as r:
        return r.read()


def harvest(url: str, pages: list[str], out: str) -> dict:
    os.makedirs(out, exist_ok=True)
    os.makedirs(os.path.join(out, "src"), exist_ok=True)
    chunks: set[str] = set()
    for p in pages:
        html = fetch(url.rstrip("/") + p).decode(errors="ignore")
        chunks |= set(re.findall(r"[\w/.-]+/[\w.-]+\.js", html))
    maps, sources = {}, {}
    for c in sorted(chunks):
        try:
            raw = fetch(url.rstrip("/") + "/" + c + ".map")
            m = json.loads(raw)
        except Exception:
            continue
        maps[c + ".map"] = len(raw)
        for s, content in zip(m.get("sources", []), m.get("sourcesContent") or []):
            if not content:
                continue
            flat = s.replace("..", "_").replace("/", "_").lstrip("_")
            open(os.path.join(out, "src", flat), "w", encoding="utf-8",
                 errors="ignore").write(content)
            sources[s] = len(content)
    secrets, endpoints = set(), set()
    for f in os.listdir(os.path.join(out, "src")):
        txt = open(os.path.join(out, "src", f), encoding="utf-8",
                   errors="ignore").read()
        for m in SECRET_RE.finditer(txt):
            secrets.add(f"{m.group(1)}={m.group(2)}")
        for m in ENDPOINT_RE.finditer(txt):
            endpoints.add(m.group(0))
    report = {"target": url, "pages": pages, "maps": maps,
              "sources": {k: v for k, v in sorted(sources.items())},
              "secrets": sorted(secrets), "endpoints": sorted(endpoints)}
    json.dump(report, open(os.path.join(out, "report.json"), "w"),
              ensure_ascii=False, indent=1)
    return report


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--socks", default=None, help="host:port SOCKS5")
    ap.add_argument("--pages", default=",".join(PAGES_DEFAULT))
    ap.add_argument("--out", default="m9-out")
    ap.add_argument("--header", action="append", default=None,
                    help="доп. заголовок 'Name: value' (маркировка bb; "
                         "повторяемый)")
    ap.add_argument("--pace", type=float, default=0.0,
                    help="пауза между запросами, сек (темп bb)")
    a = ap.parse_args()
    if a.socks:
        h, p = a.socks.split(":")
        SOCKS = (h, int(p))
        import urllib.parse  # noqa
    EXTRA_HEADERS.update(_clean_header_pairs(a.header))
    PACE = max(0.0, a.pace)
    rep = harvest(a.url, a.pages.split(","), a.out)
    print(json.dumps({"maps": len(rep["maps"]), "sources": len(rep["sources"]),
                      "secrets": rep["secrets"][:10],
                      "endpoints": rep["endpoints"][:15]}, ensure_ascii=False, indent=1))
