# -*- coding: utf-8 -*-
"""cve_db.py — локальная база уязвимостей «Картечь» (rev 1.0, P0).

SQLite: findings/cve_db.sqlite
Фиды (без ключей):
  - CISA KEV (known exploited)  — флаг kev
  - EPSS (api.first.org)        — вероятность эксплуатации 30дн
  - Exploit-DB files_exploits   — флаг poc (публичный PoC)
  - NVD API 2.0 (по CPE цели)   — карточки/CVSS/CPE (кэш 6ч)
Команды:
  update  [--days 30]  [--cpes cpe1,cpe2]  — обновить фиды/карточки
  lookup  --cve CVE-X | --tech nginx | --cpe <uri> | --list
"""
from __future__ import annotations
import argparse
import csv
import datetime
import io
import json
import os
import sqlite3
import subprocess
import sys
import time
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB = os.path.join(ROOT, "findings", "cve_db.sqlite")
CACHE = os.path.join(ROOT, "findings", "cve_intel_cache")
UA = "kartech-cve-db/1.0 (local lab; read-only)"
NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
EPSS_URL = "https://api.first.org/data/v1/epss"
EDB_URL = ("https://gitlab.com/exploit-database/exploitdb/-/raw/main/"
           "files_exploits.csv")

TECH_MAP = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "tech_map.json")


def http(url: str, timeout: int = 180) -> str:
    last = None
    for attempt in (1, 2, 3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read().decode("utf-8", errors="replace")
        except Exception as exc:
            last = exc
            time.sleep(10 * attempt)
    raise last


def db(path: str = None) -> sqlite3.Connection:
    path = path or DB
    os.makedirs(os.path.dirname(path), exist_ok=True)
    c = sqlite3.connect(path)
    c.execute("""CREATE TABLE IF NOT EXISTS cve_cards(
        id TEXT PRIMARY KEY, cvss REAL, epss REAL, kev INTEGER DEFAULT 0,
        poc INTEGER DEFAULT 0, published TEXT, description TEXT,
        cpes_json TEXT, updated REAL)""")
    c.execute("""CREATE TABLE IF NOT EXISTS nuclei_index(
        cve TEXT, template TEXT, PRIMARY KEY(cve, template))""")
    return c


def _iso(days_ago: int) -> str:
    d = datetime.datetime.utcnow() - datetime.timedelta(days=days_ago)
    return d.strftime("%Y-%m-%dT%H:%M:%S.000")


def fetch_nvd_recent(days: int = 30, shard: int = 0, shards: int = 1,
                     dbpath: str = None) -> int:
    """Карточки CVE за N дней. shards>1 → нода берёт страницы
    (page_index % shards == shard) — параллельный фид с разных IP."""
    c = db(dbpath)
    added, start_index = 0, 0
    total_pages = None
    while True:
        if shards > 1 and total_pages is not None:
            if start_index // 200 >= total_pages:
                break
            if (start_index // 200) % shards != shard:
                start_index += 200
                continue
        url = (f"{NVD_BASE}?pubStartDate={_iso(days)}&pubEndDate={_iso(0)}"
               f"&resultsPerPage=200&startIndex={start_index}")
        for attempt in (1, 2):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": UA})
                with urllib.request.urlopen(req, timeout=90) as r:
                    d = json.loads(r.read())
                break
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt == 1:
                    time.sleep(30)
                    continue
                raise
            except urllib.error.URLError:
                if attempt == 1:
                    time.sleep(15)
                    continue
                raise
        for item in d.get("vulnerabilities", []):
            v = item.get("cve", {})
            cid = v.get("id")
            cvss = 0.0
            for src in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30",
                        "cvssMetricV2"):
                for mm in v.get("metrics", {}).get(src, []) or []:
                    cvss = max(cvss, mm.get("cvssData", {}).get(
                        "baseScore", 0.0))
            desc = next((x.get("value", "") for x in v.get(
                "descriptions", []) if x.get("lang") == "en"), "")
            cpes = []
            for conf in v.get("configurations", []) or []:
                for node in conf.get("nodes", []):
                    for m in node.get("cpeMatch", []):
                        if m.get("criteria"):
                            cpes.append(m["criteria"])
            c.execute("""INSERT INTO cve_cards(id, cvss, epss, kev, poc,
                published, description, cpes_json, updated)
                VALUES(?,?,NULL,0,0,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET cvss=excluded.cvss,
                published=excluded.published,
                description=excluded.description,
                cpes_json=excluded.cpes_json, updated=excluded.updated""",
                      (cid, cvss, v.get("published", "")[:10], desc,
                       json.dumps(cpes), time.time()))
            added += 1
        total = d.get("totalResults", 0)
        if total_pages is None:
            total_pages = -(-total // 200) or 1
        start_index += d.get("resultsPerPage", 0)
        if start_index >= total or not d.get("vulnerabilities"):
            break
        time.sleep(6)
    c.commit()
    return added


def merge_shards(target_db: str, shard_paths: list[str]) -> int:
    """Слить шард-базы в целевую без дублей (id — PRIMARY KEY)."""
    c = sqlite3.connect(target_db)
    c.execute("""CREATE TABLE IF NOT EXISTS cve_cards(
        id TEXT PRIMARY KEY, cvss REAL, epss REAL, kev INTEGER DEFAULT 0,
        poc INTEGER DEFAULT 0, published TEXT, description TEXT,
        cpes_json TEXT, updated REAL)""")
    n = 0
    for sp in shard_paths:
        if not os.path.exists(sp):
            continue
        s = sqlite3.connect(sp)
        rows = s.execute("""SELECT id, cvss, epss, kev, poc, published,
            description, cpes_json, updated FROM cve_cards""").fetchall()
        for row in rows:
            cur = c.execute("SELECT id FROM cve_cards WHERE id=?",
                            (row[0],)).fetchone()
            if cur:
                continue
            c.execute("""INSERT INTO cve_cards(id, cvss, epss, kev, poc,
                published, description, cpes_json, updated)
                VALUES(?,?,?,?,?,?,?,?,?)""", row)
            n += 1
        s.close()
    c.commit()
    c.close()
    return n


def fetch_kev() -> int:
    d = json.loads(http(KEV_URL))
    cves = {e["cveID"]: e for e in d.get("vulnerabilities", [])}
    c = db()
    n = 0
    for cid in cves:
        c.execute("""INSERT INTO cve_cards(id, kev, updated) VALUES(?,1,?)
            ON CONFLICT(id) DO UPDATE SET kev=1, updated=excluded.updated""",
                  (cid, time.time()))
        n += 1
    c.commit()
    return n


def fetch_epss(cves: list[str] | None = None) -> int:
    c = db()
    rows = c.execute("SELECT id FROM cve_cards").fetchall()
    ids = [r[0] for r in rows]
    if cves:
        ids = cves
    n = 0
    for i in range(0, len(ids), 100):
        batch = ",".join(ids[i:i + 100])
        try:
            d = json.loads(http(f"{EPSS_URL}?cve={batch}", timeout=60))
            for item in d.get("data", []):
                c.execute("""UPDATE cve_cards SET epss=? WHERE id=?""",
                          (float(item.get("epss", 0)), item.get("cve")))
                n += 1
        except Exception:
            continue
        time.sleep(1)
    c.commit()
    return n


def fetch_edb_poc() -> int:
    raw = http(EDB_URL, timeout=90)
    rdr = csv.DictReader(io.StringIO(raw))
    pocmap: dict[str, int] = {}
    for row in rdr:
        # CVE указываются в любом из полей: description / codes / tags
        blob = " ".join((row.get(k) or "") for k in
                        ("description", "codes", "tags"))
        for cid in __import__("re").findall(r"CVE-\d{4}-\d{4,7}", blob):
            pocmap[cid] = 1
    c = db()
    for cid in pocmap:
        c.execute("""INSERT INTO cve_cards(id, poc, updated) VALUES(?,1,?)
            ON CONFLICT(id) DO UPDATE SET poc=1, updated=excluded.updated""",
                  (cid, time.time()))
    c.commit()
    return len(pocmap)


def build_nuclei_index() -> int:
    tdir = os.path.expanduser("~/nuclei-templates")
    if not os.path.isdir(tdir):
        return 0
    c = db()
    n = 0
    for dirpath, _, files in os.walk(tdir):
        for f in files:
            if not f.endswith((".yaml", ".yml")):
                continue
            p = os.path.join(dirpath, f)
            try:
                txt = open(p, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            import re
            for cid in set(re.findall(r"CVE-\d{4}-\d{4,7}", txt)):
                c.execute("""INSERT OR IGNORE INTO nuclei_index(cve, template)
                    VALUES(?,?)""", (cid, p))
                n += 1
    c.commit()
    return n


def cpe22_to_cpe23(uri: str) -> str:
    parts = uri[8:].split(":")
    while len(parts) < 11:
        parts.append("*")
    return ":".join(["cpe", "2.3"] + parts[:11])


def lookup_by_cpe(uri: str) -> list[dict]:
    """NVD cpeName-запрос: серверная подгонка по диапазонам версий."""
    uri23 = cpe22_to_cpe23(uri)
    key = "cpeName:" + uri23
    os.makedirs(CACHE, exist_ok=True)
    cache = os.path.join(CACHE, __import__("hashlib").sha256(
        key.encode()).hexdigest()[:32] + ".json")
    if os.path.isfile(cache) and time.time() - os.path.getmtime(cache) < 6 * 3600:
        return json.load(open(cache))
    url = f"{NVD_BASE}?cpeName={__import__('urllib.parse', fromlist=['quote']).quote(uri23, safe='')}"
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as r:
        d = json.loads(r.read())
    out = []
    for item in d.get("vulnerabilities", []):
        v = item.get("cve", {})
        cvss = 0.0
        for src in ("cvssMetricV31", "cvssMetricV2", "cvssMetricV40"):
            for mm in v.get("metrics", {}).get(src, []) or []:
                cvss = max(cvss, mm.get("cvssData", {}).get("baseScore", 0.0))
        out.append({"id": v.get("id"), "cvss": cvss,
                    "desc": next((x.get("value", "") for x in v.get(
                        "descriptions", []) if x.get("lang") == "en"),
                        "")[:200]})
    json.dump(out, open(cache, "w"))
    time.sleep(6)  # лимит NVD без ключа
    return out


def match(tech_cpes: list[str], tech_words: list[str]) -> dict:
    """Сопоставление цели с базой: CPE (NVD) + tech-ключевые слова."""
    c = db()
    out = {"cpe_matches": [], "tech_matches": []}
    for uri in tech_cpes:
        for m in lookup_by_cpe(uri):
            row = c.execute("""SELECT epss, kev, poc FROM cve_cards
                WHERE id=?""", (m["id"],)).fetchone()
            epss, kev, poc = (row if row else (None, 0, 0))
            score = m.get("cvss", 0)
            pri = []
            if kev:
                pri.append("KEV")
            if epss and epss >= 0.5:
                pri.append(f"EPSS:{epss}")
            if poc:
                pri.append("PoC-public")
            out["cpe_matches"].append({
                "cpe": uri, "cve": m["id"], "cvss": m.get("cvss", 0),
                "epss": epss, "kev": kev, "poc": poc,
                "priority": " > ".join(pri) or "cvss",
                "desc": m.get("desc", "")})
    # tech-ключевые слова (FastAPI/Express/Directus — без CPE у цели)
    try:
        tm = json.load(open(TECH_MAP))
    except OSError:
        tm = {}
    for word in tech_words:
        for pat, weapon in tm.items():
            if word.lower() in pat.lower() or pat.lower() in word.lower():
                out["tech_matches"].append({"tech": word, "weapon": weapon})
    return out


def _nvd_card_live(cve: str) -> dict | None:
    """P0-5: живой NVD 2.0 по одному CVE (через Tor на WS, прямой на Mac)."""
    url = f"{NVD_BASE}?cveId={urllib.parse.quote(cve.upper())}"
    last = None
    for transport in ("tor", "direct"):
        try:
            if transport == "tor":
                cmd = ["curl", "-s", "--socks5-hostname", "127.0.0.1:9050",
                       "-m", "40", "-A", UA, url]
                r = subprocess.run(cmd, capture_output=True, text=True,
                                   timeout=50)
                d = json.loads(r.stdout or "")
            else:
                d = json.loads(http(url, timeout=60))
            vulns = d.get("vulnerabilities") or []
            if vulns:
                return vulns[0].get("cve", {})
        except Exception as exc:
            last = exc
            continue
    return None


def _backfill_card(conn: sqlite3.Connection, cve: str) -> dict | None:
    """Дозаполнить карточку живым NVD: cvss/description + poc-эвристика
    (ссылки на exploit в NVD references). Пишет в базу, возвращает карточку."""
    c = _nvd_card_live(cve)
    if not c:
        return None
    cvss, vector, severity = None, "", ""
    for bucket in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30",
                   "cvssMetricV2"):
        for m in (c.get("metrics", {}).get(bucket) or []):
            d = m.get("cvssData", {})
            b = d.get("baseScore")
            if isinstance(b, (int, float)) and (cvss is None or b > cvss):
                cvss = b
                vector = d.get("vectorString", "")
                severity = d.get("baseSeverity", "")
    desc = next((x.get("value", "") for x in c.get("descriptions", [])
                 if x.get("lang") == "en"), "")[:400]
    refs = [r.get("url", "") for r in (c.get("references") or [])[:20]]
    poc = 1 if any("exploit" in (u or "").lower() for u in refs) else 0
    conn.execute("""UPDATE cve_cards SET cvss=COALESCE(?,cvss),
        description=CASE WHEN ?<>'' THEN ? ELSE description END,
        poc=MAX(poc,?), updated=? WHERE id=?""",
        (cvss, desc, desc, poc, time.time(), cve.upper()))
    conn.commit()
    row = conn.execute("""SELECT id, cvss, epss, kev, poc, description
        FROM cve_cards WHERE id=?""", (cve.upper(),)).fetchone()
    card = dict(zip(("id", "cvss", "epss", "kev", "poc", "desc"), row))
    card["backfill"] = True
    if severity:
        card["severity"] = severity
    if vector:
        card["vector"] = vector
    card["published"] = c.get("published", "")[:10]
    return card


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["update", "lookup", "match", "nuclei",
                                    "merge", "epss"])
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--cpes", default="")
    ap.add_argument("--tech", default="")
    ap.add_argument("--cve", default="")
    ap.add_argument("--db", default=None, help="свой путь базы (шард)")
    ap.add_argument("--shard", type=int, default=0)
    ap.add_argument("--shards", type=int, default=1)
    ap.add_argument("--merge-from", default="", help="список шард-баз через ,")
    ap.add_argument("--into", default=None, help="целевая база merge")
    a = ap.parse_args()
    if a.cmd == "update":
        print("KEV:", fetch_kev())
        print("NVD recent:", fetch_nvd_recent(a.days, a.shard, a.shards,
                                              a.db))
        print("EDB PoC:", fetch_edb_poc())
        print("EPSS:", fetch_epss())
    elif a.cmd == "merge":
        shards = [x for x in a.merge_from.split(",") if x]
        import shutil
        if a.into and os.path.exists(a.into):
            shutil.copy(a.into, a.into + ".bak-main")
        shards.append(a.into)
        c = sqlite3.connect(a.into)
        c.execute("""CREATE TABLE IF NOT EXISTS cve_cards(
            id TEXT PRIMARY KEY, cvss REAL, epss REAL, kev INTEGER DEFAULT 0,
            poc INTEGER DEFAULT 0, published TEXT, description TEXT,
            cpes_json TEXT, updated REAL)""")
        c.commit(); c.close()
        n = merge_shards(a.into, shards)
        print("merge: добавлено новых записей:", n)
    elif a.cmd == "epss":
        print("EPSS обновлено:", fetch_epss())
    elif a.cmd == "nuclei":
        print("nuclei index:", build_nuclei_index())
    elif a.cmd == "lookup" and a.cve:
        c = db(a.db)
        row = c.execute("""SELECT id, cvss, epss, kev, poc, description
            FROM cve_cards WHERE id=?""", (a.cve,)).fetchone()
        if row:
            card = dict(zip(("id", "cvss", "epss", "kev", "poc",
                             "desc"), row))
            # P0-5: карточка с дырками (KEV-only или до окна NVD recent) —
            # дозаполняем живым NVD (cvss/description/poc-эвристика).
            if card.get("cvss") is None or not card.get("desc"):
                filled = _backfill_card(c, a.cve)
                if filled:
                    card = filled
            card["source"] = ("cve_db+backfill(nvd)" if card.get("backfill")
                              else "cve_db")
            card.pop("backfill", None)
            print(json.dumps(card, ensure_ascii=False))
        else:
            print(json.dumps({"note": "нет в базе"}, ensure_ascii=False))
    elif a.cmd == "match":
        cpes = [x for x in a.cpes.split(",") if x]
        techs = [x for x in a.tech.split(",") if x]
        print(json.dumps(match(cpes, techs), ensure_ascii=False, indent=1))
    else:
        print("укажите --cve/--cpes/--tech")
