# -*- coding: utf-8 -*-
"""cve_intel.py — сверка с открытыми базами уязвимостей «Картечь» (rev 1.0).

Только чтение публичных API, ключей не требует:
  - NVD API 2.0     (детали CVE, CVSS, refs; без ключа ~5 req/30s,
                     ключ через env NVD_API_KEY поднимает лимит)
  - CISA KEV        (known-exploited фид, без ключа)
  - OSV.dev         (по пакету/версии или по CVE; без ключа)

Режимы:
  id        : --cve CVE-2026-123007            → карточка CVE + KEV-статус
  recent    : --days 7 [--source nvd|kev]      → свежие CVE / добавления KEV
  package   : --ecosystem PyPI --package flask [--version 2.2.0]
              (OSV; поддерживает npm/PyPI/Go/Maven/crates.io/... )

Все ответы кэшируются в findings/cve_intel_cache/ (TTL 6 часов), чтобы
не бить лимиты NVD. Секреты и персональные данные не собираются.
"""
from __future__ import annotations
import argparse
import datetime
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request

CACHE_DIR = os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "findings", "cve_intel_cache")
CACHE_TTL = 6 * 3600
UA = "kartech-cve-intel/1.0 (local lab; read-only)"
NVD_KEY = os.environ.get("NVD_API_KEY", "")

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
OSV_GET = "https://api.osv.dev/v1/vulns/{id}"
OSV_QUERY = "https://api.osv.dev/v1/query"


def _cache_get(key: str):
    os.makedirs(CACHE_DIR, exist_ok=True)
    path = os.path.join(CACHE_DIR, hashlib.sha256(
        key.encode()).hexdigest()[:32] + ".json")
    if os.path.isfile(path):
        try:
            rec = json.load(open(path, encoding="utf-8"))
            if rec.get("ts", 0) + CACHE_TTL > datetime.datetime.utcnow(
                    ).timestamp():
                return rec["data"]
        except (ValueError, OSError, KeyError):
            pass
    return None


def _cache_put(key: str, data):
    os.makedirs(CACHE_DIR, exist_ok=True)
    path = os.path.join(CACHE_DIR, hashlib.sha256(
        key.encode()).hexdigest()[:32] + ".json")
    json.dump({"ts": datetime.datetime.utcnow().timestamp(), "data": data},
              open(path, "w", encoding="utf-8"), ensure_ascii=False)


def _get(url: str, headers: dict | None = None) -> dict | None:
    h = {"User-Agent": UA}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except (urllib.error.URLError, ValueError, TimeoutError) as exc:
        return {"_error": f"{type(exc).__name__}: {str(exc)[:160]}"}


def _post(url: str, body: dict) -> dict | None:
    req = urllib.request.Request(
        url, data=json.dumps(body).encode(),
        headers={"User-Agent": UA, "Content-Type": "application/json"},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except (urllib.error.URLError, ValueError, TimeoutError) as exc:
        return {"_error": f"{type(exc).__name__}: {str(exc)[:160]}"}


# ------------------------------------------------------------------ KEV
def kev_set() -> set[str]:
    data = _cache_get("kev-full")
    if data is None:
        data = _get(KEV_URL)
        if data and "_error" not in data:
            _cache_put("kev-full", data)
        else:
            return set()
    return {v.get("cveID", "") for v in data.get("vulnerabilities", [])}


def kev_record(cve: str) -> dict | None:
    data = _cache_get("kev-full") or _get(KEV_URL)
    if not data or "_error" in data:
        return None
    for v in data.get("vulnerabilities", []):
        if v.get("cveID") == cve:
            return v
    return None


# ------------------------------------------------------------------ NVD
def _nvd(params: str) -> dict | None:
    key = "nvd:" + params + (f":k={bool(NVD_KEY)}" if NVD_KEY else ":nk")
    cached = _cache_get(key)
    if cached is not None:
        return cached
    headers = {"apiKey": NVD_KEY} if NVD_KEY else None
    data = _get(NVD_BASE + params, headers)
    if data and "_error" not in data:
        _cache_put(key, data)
    return data


def nvd_cve(cve: str) -> dict | None:
    data = _nvd("?cveId=" + urllib.request.quote(cve))
    if not data or data.get("totalResults", 0) < 1:
        return None
    c = data["vulnerabilities"][0]["cve"]
    metrics = c.get("metrics", {})
    scores = []
    for bucket in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30",
                   "cvssMetricV2"):
        for m in metrics.get(bucket, []):
            d = m.get("cvssData", {})
            scores.append({"version": d.get("version"),
                           "base": d.get("baseScore"),
                           "severity": d.get("baseSeverity"),
                           "vector": d.get("vectorString"),
                           "source": m.get("source")})
    descs = [d.get("value", "") for d in c.get("descriptions", [])
             if d.get("lang") == "en"]
    refs = [r.get("url") for r in c.get("references", [])][:12]
    return {"id": c.get("id"), "status": c.get("vulnStatus"),
            "published": c.get("published"),
            "modified": c.get("lastModified"),
            "description": (descs[0] if descs else "")[:400],
            "scores": scores, "references": refs}


def nvd_recent(days: int, limit: int = 25) -> list[dict]:
    end = datetime.datetime.utcnow()
    start = end - datetime.timedelta(days=max(1, min(days, 120)))
    p = ("?pubStartDate=" + start.strftime("%Y-%m-%dT%H:%M:%S.000") +
         "&pubEndDate=" + end.strftime("%Y-%m-%dT%H:%M:%S.000") +
         f"&resultsPerPage={min(limit, 50)}")
    data = _nvd(p)
    if not data:
        return []
    out = []
    for v in data.get("vulnerabilities", []):
        c = v.get("cve", {})
        sevs = []
        for b in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
            for m in c.get("metrics", {}).get(b, []):
                s = m.get("cvssData", {}).get("baseSeverity")
                if s:
                    sevs.append(s)
        out.append({"id": c.get("id"), "published": c.get("published"),
                    "severity": sevs[0] if sevs else "-",
                    "desc": next((d.get("value", "")[:160]
                                  for d in c.get("descriptions", [])
                                  if d.get("lang") == "en"), "")})
    return out


# ------------------------------------------------------------------ OSV
def osv_by_id(cve: str) -> dict | None:
    cached = _cache_get("osv-id:" + cve)
    if cached is not None:
        return cached
    data = _get(OSV_GET.format(id=urllib.request.quote(cve)))
    if data and "_error" not in data:
        out = {"id": data.get("id"), "aliases": data.get("aliases"),
               "summary": (data.get("summary") or "")[:200],
               "affected": sorted({(a.get("package") or {}).get("ecosystem",
                                   "") + "/" +
                                   (a.get("package") or {}).get("name", "")
                                   for a in data.get("affected", [])})}
        _cache_put("osv-id:" + cve, out)
        return out
    return None


def osv_by_package(ecosystem: str, package: str, version: str = "") -> dict:
    body = {"package": {"ecosystem": ecosystem, "name": package}}
    if version:
        body["version"] = version
    key = "osv-q:" + json.dumps(body, sort_keys=True)
    cached = _cache_get(key)
    if cached is not None:
        return cached
    data = _post(OSV_QUERY, body)
    out = {"query": body, "count": len(data.get("vulns", []))
           if data and "_error" not in data else 0}
    if out["count"]:
        out["vulns"] = [{"id": v.get("id"),
                         "summary": (v.get("summary") or "")[:140]}
                        for v in data.get("vulns", [])[:25]]
    if "_error" in (data or {}):
        out["error"] = data["_error"]
    else:
        _cache_put(key, out)
    return out


# ------------------------------------------------------------------ main
def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cve", help="проверить конкретный CVE id")
    ap.add_argument("--days", type=int, default=7,
                    help="окно свежести для recent")
    ap.add_argument("--source", choices=["nvd", "kev"], default="kev",
                    help="источник для recent")
    ap.add_argument("--ecosystem", help="OSV: PyPI/npm/Go/...")
    ap.add_argument("--package", help="OSV: имя пакета")
    ap.add_argument("--version", default="", help="OSV: версия (опц.)")
    ap.add_argument("--limit", type=int, default=25)
    a = ap.parse_args()

    if a.cve:
        cve = a.cve.strip().upper()
        if not cve.startswith("CVE-"):
            print(json.dumps({"ok": False,
                              "note": "ожидаюсь CVE-YYYY-NNNNN"},
                             ensure_ascii=False))
            return
        out = {"ok": True, "cve": cve, "nvd": nvd_cve(cve),
               "osv": osv_by_id(cve)}
        kev = kev_record(cve)
        out["kev"] = ({"known_exploited": True,
                       "dateAdded": kev.get("dateAdded"),
                       "dueDate": kev.get("dueDate"),
                       "notes": kev.get("notes", "")[:160]}
                      if kev else {"known_exploited": False})
        # P1-5: EPSS из локальной базы (fetch_epss) либо честный unavailable
        try:
            import sqlite3 as _sq
            _dbp = os.path.join(os.path.dirname(os.path.dirname(
                os.path.abspath(__file__))), "findings", "cve_db.sqlite")
            if os.path.exists(_dbp):
                _row = _sq.connect(_dbp).execute(
                    "SELECT epss FROM cve_cards WHERE id=?",
                    (cve,)).fetchone()
                out["epss"] = (round(float(_row[0]), 5)
                               if _row and _row[0] is not None
                               else "unavailable")
            else:
                out["epss"] = "unavailable (cve_db отсутствует)"
        except Exception:
            out["epss"] = "unavailable"
        print(json.dumps(out, ensure_ascii=False))
        return

    if a.ecosystem and a.package:
        print(json.dumps(osv_by_package(a.ecosystem, a.package, a.version),
                         ensure_ascii=False))
        return

    if a.source == "kev":
        data = _get(KEV_URL) or {}
        vs = sorted(data.get("vulnerabilities", []),
                    key=lambda v: v.get("dateAdded", ""))[-a.limit:]
        print(json.dumps({"ok": "_error" not in data,
                          "known_exploited_recent": [
                              {"cve": v.get("cveID"),
                               "vendor": v.get("vendorProject"),
                               "product": v.get("product"),
                               "dateAdded": v.get("dateAdded"),
                               "desc": v.get("shortDescription", "")[:140]}
                              for v in vs]}, ensure_ascii=False))
        return

    print(json.dumps({"ok": True, "recent_nvd": nvd_recent(a.days, a.limit)},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
