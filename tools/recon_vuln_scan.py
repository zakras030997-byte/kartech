#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""recon_vuln_scan.py — единый сканер уязвимостей «Картечь» (rev 2.22).

Этапы: (1) пассивный InternetDB → (2) активный header-probe веб-портов →
(3) специфичный: PHP<8.3.36 → кандидат php2shell (БЕЗ PoC до approve);
открытые sourcemaps → source disclosure.

  python3 recon_vuln_scan.py --target 1.2.3.4 [--mode passive|aggressive]
      [--ssh-hop <маршрут>] [--budget 120]   # активные пробы через именованный
                                            # ssh_hop из egress.json (этап 2)

Выход: ~/kartech/findings/report_<target>.json — полные данные.
stdout: компактная проекция того же отчёта (длинные списки обрезаны и
перечислены в счётчиках), JSON всегда целый — раньше отчет резался по длине
строки и агент получал обрывок без findings. --budget ограничивает сеть
по времени: шлюз держит один лок на все вызовы подписчиков.
Правило: RCE-кандидат подтверждается ТОЛЬКО маркером (id/echo) и только
в aggressive; дроппер/имплант — вне сканера, через approve=true (MCP).
Egress (этап 2): неявного SSH-hop по умолчанию НЕТ — хоп используется только
если он явно выбран (--ssh-hop <имя>) и настроен в <store>/egress.json;
невалидный/ненастроенный маршрут — ошибка, без тихого переключения.
"""
from __future__ import annotations
import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
import egress_config  # noqa: E402

FIND_DIR = os.path.join(ROOT, "findings")
WEB_PORTS = (80, 443, 3000, 3001, 3000, 8000, 8080, 8081, 8443, 8880,
             13000, 14000, 18055, 18056, 20624, 22004)
PHP_VULN_BELOW = (8, 3, 36)
PHP_CVES = ["CVE-2026-109618", "CVE-2026-109619"]
DEFAULT_BUDGET = 120


def _left(deadline) -> float:
    """Остаток бюджета сети, с; без дедлайна — не ограничивает."""
    return (deadline - time.monotonic()) if deadline else 1e9

def _ssh_prefix(hop: str):
    """argv ssh для именованного маршрута ssh_hop из egress.json (этап 2).

    Захардкоженного хопа больше нет: host/ключ/known_hosts берутся только из
    конфига владельца; не настроен — EgressConfigError (fail-closed).
    """
    route = egress_config.select(hop)
    if route.kind != "ssh_hop":
        raise egress_config.EgressConfigError(
            f"маршрут {hop!r} не является ssh_hop ({route.kind})",
            code="egress_invalid")
    return egress_config.ssh_argv(route, connect_timeout=25)


def _curl(url: str, hop: str | None, head: bool = False, timeout: int = 12):
    cmd = ["curl", "-sk", "--max-time", str(timeout), "-A", "Mozilla/5.0"]
    if head:
        cmd.append("-I")
    if hop:
        r = subprocess.run(_ssh_prefix(hop) + [
            "curl -sk --max-time %d -A Mozilla/5.0 %s '%s'" % (
                timeout, "-I" if head else "", url.replace("'", "")[:300])],
            capture_output=True, text=True, timeout=timeout + 25)
        return r.returncode, (r.stdout or "")[:4000]
    cmd.append(url)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5)
    return r.returncode, (r.stdout or "")[:4000]


def _internetdb_fetch(target: str, hop: str | None, timeout: int = 15):
    """Запрос к InternetDB с кодом ответа: (code, body|None, note|None)."""
    try:
        if hop:
            rc, out = _curl(f"https://internetdb.shodan.io/{target}", hop,
                            timeout=timeout)
            code = 0 if rc != 0 else 200  # хоп не отдаёт http-code наружу
        else:
            import subprocess as _sp
            r = _sp.run(["curl", "-sk", "--max-time", str(timeout),
                         "-A", "Mozilla/5.0", "-w", "\n%{http_code}",
                         f"https://internetdb.shodan.io/{target}"],
                        capture_output=True, text=True, timeout=timeout + 5)
            parts = (r.stdout or "").rsplit("\n", 1)
            out = parts[0] if len(parts) == 2 else (r.stdout or "")
            try:
                code = int(parts[-1].strip() or 0)
            except ValueError:
                code = 0
        body = out.strip()[:4000]
    except Exception as exc:
        return 0, None, f"internetdb: сеть недоступна ({exc.__class__.__name__})"
    if code in (401, 403, 429):
        return code, None, f"internetdb: upstream отказ HTTP {code} (блок IP/лимит)"
    if code >= 500:
        return code, None, f"internetdb: upstream ошибка HTTP {code}"
    if not body:
        return code, None, "internetdb: пустой ответ"
    if body.lstrip().startswith("<"):
        return code, None, f"internetdb: HTML вместо JSON (HTTP {code}, антибот)"
    try:
        return code, json.loads(body), None
    except ValueError:
        return code, None, "internetdb: некорректный JSON от upstream"


def _relay_fetch(target: str):
    """P0-4 фолбэк: приватный релей InternetDB (vps176), конфиг idb_relay.json."""
    cfg_p = os.path.join(ROOT, "idb_relay.json")
    if not os.path.exists(cfg_p):
        return None, "relay: конфиг отсутствует"
    try:
        cfg = json.load(open(cfg_p))
        r = subprocess.run(
            ["curl", "-sk", "--max-time", "15",
             "-H", "X-KT-Relay: " + cfg.get("token", ""),
             f"{cfg.get('url', '').rstrip('/')}/internetdb/{target}"],
            capture_output=True, text=True, timeout=20)
        body = (r.stdout or "").strip()
        if body.startswith("{"):
            d = json.loads(body)
            if "error" in d:
                return None, f"relay: {d['error']}"
            return d, None
        return None, f"relay: HTTP {r.returncode}"
    except Exception as exc:
        return None, f"relay: {exc.__class__.__name__}"


def _looks_like_sourcemap(body: str) -> bool:
    """Ответ — действительно карта исходников, а не HTML-заглушка. Тело обрезано
    до 4000 знаков (_curl), поэтому большую карту распознать целиком нельзя —
    тогда достаточно явных ключей в начале."""
    text = (body or "").lstrip()
    if not text.startswith("{"):
        return False
    try:
        d = json.loads(text)
    except ValueError:
        return len(text) >= 4000 and '"sources"' in text and '"version"' in text
    return isinstance(d, dict) and ("sources" in d or "mappings" in d) \
        and "version" in d


def _is_ip(target: str) -> bool:
    import ipaddress as _ip
    try:
        _ip.ip_address(target)
        return True
    except ValueError:
        return False


def resolve_ipv4(host: str, limit: int = 8) -> list:
    """IPv4-адреса имени цели. InternetDB принимает только адреса: раньше
    запрос по имени цели (testphp.vulnweb.com) проходил всю цепочку впустую,
    и пассивный этап оставался пустым."""
    import socket
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    except (socket.gaierror, OSError):
        return []
    out = []
    for info in infos:
        ip = info[4][0]
        if ip not in out:
            out.append(ip)
    return out[:limit]


def stage_passive(target: str, hop: str | None = None) -> dict:
    # P0-4: честный диагноз upstream вместо «битый JSON». Имя цели сначала
    # превращается в адрес — InternetDB понимает только IP. Этап 2: запрос
    # через хоп — только если хоп явно выбран (--ssh-hop); неявного фолбэка
    # на WAW больше нет, затем приватный релей.
    resolved = [] if _is_ip(target) else resolve_ipv4(target)
    lookup = resolved[0] if resolved else target

    def found(source, data):
        out = {"ok": True, "source": source, **data}
        if resolved:
            out["resolved_ip"] = resolved[0]
            out["resolved_ips"] = resolved
        return out

    code, data, note = _internetdb_fetch(lookup, hop)
    if data is not None:
        return found(f"internetdb-hop-{hop}" if hop else "internetdb-direct",
                     data)
    rdata, rnote = _relay_fetch(lookup)
    if rdata is not None:
        return found("internetdb-relay", rdata)
    extra = "" if resolved or _is_ip(target) else " (имя не резолвится)"
    via = f" (через хоп {hop})" if hop else ""
    return {"ok": False,
            "note": f"passive разведка недоступна: {note}{via}; "
                    f"релей: {rnote}{extra}"}


def stage_active(target: str, ports: list[int], hop,
                 deadline=None, state: dict | None = None) -> list[dict]:
    found = []
    for p in ports:
        if _left(deadline) <= 0:
            if state is not None:
                state["partial"] = True
            break
        for scheme in ("http", "https"):
            url = f"{scheme}://{target}:{p}/"
            rc, head = _curl(url, hop, head=True)
            if rc != 0 or not head.strip():
                continue
            headers = {}
            for line in head.splitlines():
                m = re.match(r"([\w-]+):\s*(.+)", line.strip())
                if m:
                    headers[m.group(1).lower()] = m.group(2).strip()
            if headers.get("content-type") and "text/html" not in \
                    headers.get("content-type", "text/html"):
                pass  # всё равно фиксируем — сервис живой
            found.append({"port": p, "scheme": scheme,
                          "server": headers.get("server", ""),
                          "powered_by": headers.get("x-powered-by", "")})
            break  # https>http достаточно одного
    return found


def stage_specific(target: str, active: list[dict], mode: str, hop,
                   deadline=None, state: dict | None = None) -> list[dict]:
    findings = []
    for svc in active:
        pb = (svc.get("powered_by", "") + " " + svc.get("server", "")).lower()
        m = re.search(r"php[/ ](\d+)\.(\d+)\.(\d+)", pb)
        if m:
            ver = tuple(map(int, m.groups()))
            item = {"port": svc["port"], "tech": "php", "version": ".".join(map(str, ver)),
                    "class": "candidate", "cves": PHP_CVES}
            item["severity"] = "Critical" if ver < PHP_VULN_BELOW else "Info"
            if ver < PHP_VULN_BELOW:
                item["poc_rule"] = ("подтверждение ТОЛЬКО маркером (id/echo) в "
                                    "aggressive; дроппер — отдельно через approve")
                if mode != "aggressive":
                    item["note"] = "PoC не выполнялся: mode=passive"
            findings.append(item)
    # sourcemaps: проверяем все живые html-порты (не только первый)
    for svc in active:
        if _left(deadline) <= 0:
            if state is not None:
                state["partial"] = True
            break
        rc, body = _curl(f"http://{target}:{svc['port']}/", hop)
        if rc != 0 or not body.strip():
            continue
        js = re.findall(r"src=\"([^\"]+\.js)\"", body)[:3]
        if not js:
            continue
        leaked = 0
        for j in js:
            url = j if j.startswith("http") else f"http://{target}:{svc['port']}/{j.lstrip('/')}"
            rc2, body2 = _curl(url + ".map", hop)
            # 200 мало: стенды и SPA отдают страницу с кодом 200 на любой путь.
            # Картой считается только ответ с телом карты (JSON с sources/mappings).
            if rc2 == 0 and _looks_like_sourcemap(body2):
                leaked += 1
        if leaked:
            findings.append({"port": svc["port"], "tech": "sourcemaps",
                             "severity": "Medium", "class": "confirmed",
                             "note": f"открыты .map у {leaked}/{len(js)} чанков "
                                     "(source disclosure)"})
    return findings


def _stdout_view(report: dict) -> dict:
    """Компактная проекция отчёта для stdout: сначала главное (findings,
    обогащение CVE), длинные списки обрезаны с явными счётчиками. Полные
    данные остаются в файле отчёта (report_file)."""
    passive = dict((report.get("stages") or {}).get("passive") or {})
    cut = {}
    for key, cap in (("cpes", 8), ("vulns", 15), ("hostnames", 5),
                     ("tags", 10), ("ports", 30)):
        val = passive.get(key)
        if isinstance(val, list) and len(val) > cap:
            cut[key] = {"shown": cap, "total": len(val)}
            passive[key] = val[:cap]
    if cut:
        passive["truncated_lists"] = cut
    findings = list(report.get("findings") or [])
    view = {
        "report_file": report.get("report_file"),
        "target": report.get("target"),
        "mode": report.get("mode"),
        "path": report.get("path"),
        "ts": report.get("ts"),
        "findings_total": len(findings),
        "findings": findings[:12],
        "cve_intel_kev": report.get("cve_intel_kev"),
        "cve_intel": report.get("cve_intel"),
        "cve_intel_pending": report.get("cve_intel_pending"),
        "stages": {"passive": passive,
                   "active": (report.get("stages") or {}).get("active")},
        "partial": report.get("partial", False),
    }
    return {k: v for k, v in view.items() if v is not None}


def scan(target: str, mode: str = "passive", hop=None,
         budget: float | int | None = DEFAULT_BUDGET) -> dict:
    # Этап 2: выбранный хоп проверяется ДО сети — не настроен/не ssh_hop
    # → ошибка, а не тихой переход на прямой выход.
    if hop:
        _ssh_prefix(hop)
    os.makedirs(FIND_DIR, exist_ok=True)
    deadline = time.monotonic() + float(budget) if budget else None
    state = {"partial": False}
    report = {"target": target, "mode": mode,
              "egress": (f"ssh-hop:{hop}" if hop else "direct"),
              "ts": datetime.datetime.utcnow().isoformat() + "Z", "stages": {}}
    passive = stage_passive(target, hop)
    report["stages"]["passive"] = passive
    ports = sorted(set(WEB_PORTS) & set(passive.get("ports", [])) or
                   set((80, 443)))[:8]
    active = stage_active(target, ports, hop, deadline, state)
    report["stages"]["active"] = active
    findings = stage_specific(target, active, mode, hop, deadline, state)
    # пассивные CVE → High
    for cve in passive.get("vulns", []):
        findings.append({"tech": "internetdb", "severity": "High",
                         "class": "known-cve", "cves": [cve],
                         "note": "подтвердить reachable-поверхность перед выводом"})
    sev_rank = {"Critical": 0, "High": 1, "Medium": 2, "Info": 3}
    findings.sort(key=lambda f: sev_rank.get(f.get("severity", "Info"), 9))
    report["findings"] = findings
    if state["partial"]:
        report["partial"] = True
        report["partial_note"] = (f"бюджет сети {budget} с исчерпан — часть "
                                  "портов/проверок не выполнена; полный прогон "
                                  "повторите позже или уточните порты")
    path = os.path.join(FIND_DIR, f"report_{target.replace(':', '_')}.json")
    json.dump(report, open(path, "w"), ensure_ascii=False, indent=1)
    # P1-17: серверный путь наружу не отдаём — только имя файла отчёта
    report["report_file"] = os.path.basename(path)
    return report


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--mode", default="passive", choices=["passive", "aggressive"])
    ap.add_argument("--ssh-hop", default=None)
    ap.add_argument("--budget", type=float, default=DEFAULT_BUDGET,
                    help="бюджет сети на активные стадии, с")
    a = ap.parse_args()
    try:
        result = scan(a.target, a.mode, a.ssh_hop, a.budget)
    except egress_config.EgressConfigError as exc:
        print(json.dumps({"ok": False, "reason": exc.code, "note": str(exc),
                          "partial": False}, ensure_ascii=False))
        sys.exit(2)
    print(json.dumps(_stdout_view(result),
                     ensure_ascii=False, separators=(",", ":")))
