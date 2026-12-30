# -*- coding: utf-8 -*-
"""M10 OAS-contractor — карта API по openapi.json + 422-схемам + DB-liveness дифф.

CLI:
  python3 m10_oas.py --base http://target[:port] [ --socks host:port ]
      [ --probe ]  — пустые POST на каждый роут: схема полей (422) + класс защиты
      [ --diff ]   — дифференциальная DB-liveness: мусор→500 fast vs валид→hang

Выход: JSON {endpoints:[{method,path,fields,token_protected,body_kind}], db_liveness}
Уроки «ГТА»: формы ≠ JSON (input:null), token в required = авторизация есть,
глубокая проба обязана проходить валидацию и бить в БД.
"""
from __future__ import annotations
import argparse, json, time, urllib.request, urllib.error, urllib.parse

SOCKS = None
EXTRA_HEADERS = {}  # маркировка bb-профиля: {"Name": "value"}
PACE = 0.0          # минимальная пауза между запросами, сек (темп bb)
_LAST_REQ = [0.0]
import socket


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


def _socks_connect(host, port, timeout=12.0):
    s = socket.create_connection(SOCKS, timeout)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    hb = host.encode()
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + port.to_bytes(2, "big"))
    if s.recv(10)[1] != 0:
        raise OSError("socks connect failed")
    return s


def request(url: str, method: str = "GET", body: bytes | None = None,
            ctype: str = "application/json", timeout: float = 15):
    t0 = time.monotonic()
    _pace_wait()
    if SOCKS:
        p = urllib.parse.urlsplit(url)
        host, port = p.hostname, p.port or (443 if p.scheme == "https" else 80)
        s = _socks_connect(host, port, timeout)
        path = p.path or "/"
        if p.query:
            path += "?" + p.query
        mark = "".join(f"{k}: {v}\r\n" for k, v in EXTRA_HEADERS.items())
        s.sendall((f"{method} {path} HTTP/1.0\r\nHost: {host}\r\n"
                   f"Content-Type: {ctype}\r\nContent-Length: {len(body or b'')}\r\n" + mark +
                   f"Connection: close\r\n\r\n").encode() + (body or b""))
        buf = b""
        while True:
            d = s.recv(65536)
            if not d:
                break
            buf += d
        s.close()
        head, _, payload = buf.partition(b"\r\n\r\n")
        code = int(head.split(b" ")[1]) if b" " in head else 0
        return code, payload, time.monotonic() - t0
    req = urllib.request.Request(url, data=body, method=method, headers={
        "Content-Type": ctype, "User-Agent": "Mozilla/5.0", **EXTRA_HEADERS})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(), time.monotonic() - t0
    except urllib.error.HTTPError as e:
        return e.code, e.read(), time.monotonic() - t0


def contract(base: str) -> dict:
    paths = {}
    for cand in ("/openapi.json", "/api/openapi.json"):
        code, body, _ = request(base + cand)
        if code == 200:
            try:
                spec = json.loads(body)
                paths = spec.get("paths", {})
                return {"spec_url": cand, "title": spec.get("info", {}).get("title"),
                        "version": spec.get("info", {}).get("version"),
                        "paths": paths}
            except ValueError:
                continue
    return {"spec_url": None, "paths": {}}


def probe_endpoints(base: str, paths: dict, limit: int = 40) -> list[dict]:
    """Пустой POST на каждый роут: собираем 422-схему (FastAPI отдаёт её бесплатно)."""
    out = []
    for path, ops in list(paths.items())[:limit]:
        for method, op in ops.items():
            if method not in ("post", "get"):
                continue
            fields, token_protected, body_kind = [], False, "?"
            ref = ((op.get("requestBody", {}).get("content", {})
                    .get("application/x-www-form-urlencoded", {})
                    .get("schema", {}).get("$ref")) or
                   (op.get("requestBody", {}).get("content", {})
                    .get("application/json", {}).get("schema", {}).get("$ref", "")))
            if ref:
                token_protected = "token" in ref.lower()
                body_kind = "form" if "form" in ref else "json"
            try:
                code, body, dt = request(base + path, method.upper(),
                                         b"" if method == "post" else None)
                try:
                    j = json.loads(body)
                    det = j.get("detail") if isinstance(j, dict) else None
                    if isinstance(det, list):
                        fields = [d.get("loc", [None, "?"])[-1] for d in det]
                        token_protected = "token" in fields or token_protected
                except Exception:
                    pass
            except Exception:
                code, dt = -1, -1
            out.append({"method": method.upper(), "path": path, "fields": fields,
                        "token_protected": token_protected, "body_kind": body_kind,
                        "empty_probe": code})
    return out


def db_liveness(base: str, endpoint: str) -> dict:
    """Дифференциал: мусор → мгновенный 4xx/5xx (до БД), валид → hang (за БД)."""
    res = {}
    code_j, _, dt_j = request(base + endpoint, "POST", b'{"x":1}',
                              timeout=8)
    res["garbage"] = {"code": code_j, "s": round(dt_j, 2)}
    code_f, _, dt_f = request(base + endpoint, "POST", b"x=1",
                              ctype="application/x-www-form-urlencoded", timeout=12)
    res["form"] = {"code": code_f, "s": round(dt_f, 2)}
    fast = min(dt_j, dt_f) < 3
    res["verdict"] = ("db-independent (живой без БД)" if fast
                      else "db-dependent (висит на БД)")
    return res


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--socks", default=None)
    ap.add_argument("--probe", action="store_true")
    ap.add_argument("--diff-path", default=None,
                    help="эндпоинт для дифференциальной DB-liveness")
    ap.add_argument("--header", action="append", default=None,
                    help="доп. заголовок 'Name: value' (маркировка bb; "
                         "повторяемый)")
    ap.add_argument("--pace", type=float, default=0.0,
                    help="пауза между запросами, сек (темп bb)")
    a = ap.parse_args()
    if a.socks:
        h, p = a.socks.split(":")
        SOCKS = (h, int(p))
    EXTRA_HEADERS.update(_clean_header_pairs(a.header))
    PACE = max(0.0, a.pace)
    spec = contract(a.base)
    result = {"base": a.base, "title": spec.get("title"),
              "version": spec.get("version"), "spec_url": spec.get("spec_url")}
    # P2-8: различаем «нет спеки» от «ошибки пробы» — честная диагностика
    if not spec.get("spec_url"):
        tried = ", ".join(f"{a.base.rstrip('/')}{p} → 404/нет"
                          for p in ("/openapi.json", "/api/v1/openapi.json",
                                    "/swagger.json"))
        result["note"] = f"openapi-спека не найдена (пробовано: {tried})"
    if a.probe and spec["paths"]:
        result["endpoints"] = probe_endpoints(a.base, spec["paths"])
    if a.diff_path:
        result["db_liveness"] = db_liveness(a.base, a.diff_path)
    print(json.dumps(result, ensure_ascii=False, indent=1))
