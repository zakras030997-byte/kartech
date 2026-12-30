# -*- coding: utf-8 -*-
"""core.py — headless-ядро «Картечи» (rev 2.21): единый CLI над всеми инструментами.

GUI — обёртка над этим ядром. LLM/MCP — потребитель этого ядра.

  python3 core.py --tool recon_sourcemaps --args '{"url":"http://t/"}'
  python3 core.py --tool recon_subdomains
  python3 core.py --tool shotgun_check --args '{"finding":"finding.json"}'

Каждый вызов пишет аудит .artefacts/core_audit.jsonl (уровень LLM-управления).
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
import urllib.request
import uuid

# C2-слой (tenant-реестр) — закрытый контур: в открытой сборке его нет,
# инструменты c2_*/scope_* тогда недоступны (TOOLS_REG собирается из имеющегося).
try:
    from c2_tenant import (t_c2_health, t_c2_network_create, t_c2_onboarding_guide, t_c2_artifact_manifest, t_c2_artifact_fetch, t_c2_node_join, t_c2_rotate, t_c2_task_create, t_c2_task_status, t_c2_report_fetch, t_c2_deliver)
except ImportError:
    t_c2_health = t_c2_network_create = t_c2_onboarding_guide = t_c2_artifact_manifest = t_c2_artifact_fetch = t_c2_node_join = t_c2_rotate = t_c2_task_create = t_c2_task_status = t_c2_report_fetch = t_c2_deliver = None

ROOT = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.join(ROOT, "tools")
import report_formats  # noqa: E402
AUDIT = os.path.join(ROOT, ".artefacts", "core_audit.jsonl")

# Бюджеты времени одного вызова: шлюз держит глобальный лок не дольше
# KARTECH_RPC_TIMEOUT (240 с), поэтому медленный скан не должен занимать его целиком.
SCAN_BUDGET = 120      # сеть внутри recon_vuln_scan (пассив + актив + спецэтап)
ENRICH_BUDGET = 50     # суммарно на обогащение CVE через cve_intel
_RUN_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,80}")
_FINDING_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,120}")
# Контракт TOOLS_SPEC: словарь находки содержит только цель (и снятые сервером
# заголовки). Прочие ключи, включая params (в ядре перекрывают параметры
# модулей), от клиента не принимаются.
_FINDING_KEYS = ("host", "port", "service", "powered", "banner")




def _tenant_targets(tenant: str) -> list:
    """Цели подписчика (allowlist): tenant-реестр закрытого контура (c2_tenant);
    в открытой сборке — реестр целей с согласием (targets_store)."""
    try:
        import c2_tenant
        return list(c2_tenant.tenant_targets(tenant))
    except ImportError:
        pass
    except Exception:
        return []
    try:
        import targets_store
        return [e.get("value") for e in targets_store.list_entries(zone=tenant or None)
                if e.get("value")]
    except Exception:
        return []

def _audit(tool: str, args: dict, result: dict, duration_ms=None):
    clean_args = args if isinstance(args, dict) else {}
    note = str(result.get("note", "")) if isinstance(result, dict) else ""
    try:
        import audit_sink
        clean_args = audit_sink.redact(clean_args)
        note = audit_sink.redact(note)
    except Exception:
        pass
    os.makedirs(os.path.dirname(AUDIT), exist_ok=True)
    rec = {"ts": datetime.datetime.utcnow().isoformat() + "Z",
           "tool": tool, "args": clean_args,
           "ok": bool(result.get("ok")) if isinstance(result, dict) else False,
           "note": note[:120]}
    with open(AUDIT, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    try:
        import audit_sink
        target = audit_sink.target_of(args)
        audit_sink.record_event({
            "event": "core_call", "source": "cli", "tool": tool,
            "target": target,
            "ok": bool(result.get("ok")) if isinstance(result, dict) else False,
            "code": ("ok" if isinstance(result, dict)
                     and result.get("ok") else "error"),
            "reason": note, "arg_keys": audit_sink.arg_keys(args),
            "duration_ms": duration_ms,
        })
    except Exception:
        pass


def _py(script: str, argv: list[str], timeout: int = 240) -> dict:
    r = subprocess.run([sys.executable, os.path.join(TOOLS, script)] + argv,
                       capture_output=True, text=True, timeout=timeout, cwd=ROOT)
    if r.returncode != 0:
        return {"ok": False, "note": f"{script} rc={r.returncode}",
                "stderr": (r.stderr or r.stdout or "")[-400:]}
    try:
        return {"ok": True, "data": json.loads(r.stdout)}
    except ValueError:
        return {"ok": True, "data": {"raw": (r.stdout or "")[-2000:]}}


# ------------------------------------------------------------------ tools
_REPORT_IMPACT_EN = {
    "delivered": "The vulnerable condition was confirmed and the controlled module "
                 "completed (marker delivered): the vector is exploitable on the "
                 "target.",
    "not_vulnerable": "The check did not confirm the vulnerable condition. This is "
                      "not a confirmed finding; it is not proof of absence either.",
    "not_tested": "The vector was not exercised (guard, allowlist or missing "
                  "confirmation). Not a confirmed finding.",
}
_REPORT_FIX_EN = {
    "delivered": "Update or reconfigure the affected component (see module and CVE "
                 "above), then re-run the check to confirm.",
    "not_vulnerable": "No action required for this vector; keep the component "
                      "patched.",
    "not_tested": "Confirm the target is in scope and the check prerequisites are "
                  "met, then re-run.",
}


def _report_markdown(res: dict, run_id: str) -> str:
    """Черновик отчёта в Markdown под формат площадки: Summary → Steps to
    Reproduce → Impact → Remediation → Evidence. Только факты прогона;
    автор проверяет область действия и влияние перед подачей."""
    w = res.get("winner") if isinstance(res.get("winner"), dict) else {}
    tgt = res.get("target") or {}
    host, port = str(tgt.get("host") or ""), tgt.get("port")
    service = str(tgt.get("service") or "")
    module, cve = str(w.get("module") or ""), str(w.get("cve") or "")
    result = str(res.get("result") or "")
    out = [
        "# %s:%s — %s%s — %s" % (host, port, module or "check",
                                 " (%s)" % cve if cve else "", result),
        "",
        "## Summary",
        "",
        "- Target: `%s:%s` (service: %s)" % (host, port, service or "—"),
        "- Module: `%s`%s" % (module, ", CVE: %s" % cve if cve else ""),
        "- Result: **%s**" % result,
        "- Run: `%s`, signature `%s`, evidence sha `%s`" % (
            run_id, res.get("sig"), res.get("evidence_sha")),
        "",
        "## Steps to Reproduce",
        "",
        "1. `vuln_scan(target=\"%s\", mode=\"passive\")` — port and service headers." % host,
        "2. `exploit_match(report=<report_file>)` — candidate queue.",
        "3. `shotgun_check(finding={\"host\": \"%s\", \"port\": %s, \"service\": \"%s\"}, "
        "tenant=<license_id>)`." % (host, port, service),
        "",
        "## Impact",
        "",
        _REPORT_IMPACT_EN.get(result, "See stages below."),
        "",
    ]
    if cve:
        out += ["Reference: https://nvd.nist.gov/vuln/detail/%s" % cve, ""]
    out += [
        "## Remediation",
        "",
        _REPORT_FIX_EN.get(result, "Analyse the stages below."),
        "",
        "## Evidence",
        "",
        "### Stages",
        "",
        "| Stage | Module | Note |",
        "|---|---|---|",
    ]
    for s in (res.get("stages") or [])[-12:]:
        note = str(s.get("note", ""))[:160].replace("|", "/").replace("\n", " ")
        out.append("| %s | %s | %s |" % (s.get("stage"), s.get("module"), note))
    out += [
        "",
        "### Metrics",
        "",
        "```",
        json.dumps(res.get("metrics") or {}, ensure_ascii=False, indent=1)[:1500],
        "```",
        "",
        "## Limitations",
        "",
        "- Draft generated from a single run; the reporter must verify scope and impact.",
        "- The target belongs to the reporter or is covered by written permission.",
    ]
    return "\n".join(out)


def t_build_report(a: dict) -> dict:
    """P3-11: черновик отчёта по run_id удара — результат, winner, evidence,
    рекомендации. Сжимает послепроектную фазу в один вызов.
    format: json (по умолчанию) | md — Markdown под формат площадки | csv |
    html — самодостаточный документ без скриптов."""
    run_id = str(a.get("run_id") or "").strip()
    if not run_id:
        return {"ok": False, "note": "нужен run_id (из ответа shotgun_check)"}
    if not _RUN_ID_RE.fullmatch(run_id):
        return {"ok": False, "note": "run_id: только буквы, цифры, «-» и «_»"}
    try:
        fmt = report_formats.normalize_format(a.get("format"))
    except ValueError as exc:
        return {"ok": False, "note": str(exc)}
    path = os.path.join(ROOT, "findings", "runs", run_id + ".json")
    if not os.path.exists(path):
        return {"ok": False, "note": f"прогон {run_id} не найден в runs/"}
    res = json.load(open(path, encoding="utf-8"))
    if fmt == "md":
        return {"ok": True, "data": {"run_id": run_id, "format": "md",
                                     "markdown": _report_markdown(res, run_id)}}
    if fmt in ("csv", "html"):
        result = str(res.get("result") or "")
        text = report_formats.render_run(
            res, run_id, fmt,
            impact=_REPORT_IMPACT_EN.get(result, "See stages below."),
            fix=_REPORT_FIX_EN.get(result, "Analyse the stages below."))
        return {"ok": True, "data": {"run_id": run_id, "format": fmt, fmt: text}}
    w = res.get("winner")
    winner = w if isinstance(w, dict) else {"module": w}
    metrics = res.get("metrics") or {}
    rec = {
        "not_vulnerable": "закрыть уязвимость/обновить компонент — удар не пробил",
        "delivered": "устранить подтверждённый вектор (см. winner-модуль и CVE)",
        "not_tested": "вектор не применялся (гвардия/approve) — проверить конфигурацию цели",
    }.get(res.get("result"), "разобрать причины в stages")
    return {"ok": True, "data": {
        "run_id": run_id, "target": res.get("target"),
        "result": res.get("result"),
        "winner_module": winner.get("module"),
        "winner_cve": winner.get("cve"),
        "metrics": metrics,
        "evidence_sha": res.get("evidence_sha"),
        "sig": res.get("sig"),
        "recommendation": rec,
        "stages_summary": [{"stage": s.get("stage"), "module": s.get("module"),
                            "note": str(s.get("note", ""))[:120]}
                           for s in (res.get("stages") or [])[-6:]]}}


def t_recon_subdomains(a: dict) -> dict:
    """BB-разведка: субдомены цели через crt.sh (certificate transparency)
    + резолв найденных имён. Пассивно: запросы только к публичному
    crt.sh и DNS-резолверу, самой цели — ноль пакетов."""
    import subprocess as _sp, time as _t
    domain = str(a.get("domain") or "").strip().lower()
    if not domain or "/" in domain or "." not in domain:
        return {"ok": False,
                "note": "нужен параметр domain (например example.com)"}
    started = _t.time()
    names = set()
    src = "crt.sh (certificate transparency)"
    # crt.sh нестабилен: 3 ретрая, затем fallback RapidDNS
    for attempt in range(3):
        r = _sp.run(["curl", "-sk", "-m", "30",
                     f"https://crt.sh/?q=%25.{domain}&output=json"],
                    capture_output=True, text=True, timeout=35)
        try:
            for rec in json.loads(r.stdout or "[]"):
                for cn in str(rec.get("name_value", "")).split("\n"):
                    cn = cn.strip().lstrip("*.").lower()
                    if cn.endswith(domain) and "*" not in cn:
                        names.add(cn)
            if names:
                break
        except ValueError:
            time.sleep(3)
    if not names:
        src = "rapiddns.io (fallback)"
        r = _sp.run(["curl", "-sk", "-m", "25",
                     f"https://rapiddns.io/subdomain/{domain}?full=1"],
                    capture_output=True, text=True, timeout=30)
        import re as _re
        for cn in _re.findall(r">([a-z0-9.-]+\." + domain.replace(".", r"\.") + r")<",
                              r.stdout or "", _re.I):
            names.add(cn.lower().lstrip("*."))
    names = {n for n in names if n.endswith(domain)}
    # резолв: живые имена
    alive = []
    import socket as _sk
    _sk.setdefaulttimeout(3.0)
    for cn in sorted(names)[:80]:
        try:
            ip = _sk.gethostbyname(cn)
            if ip:
                alive.append({"name": cn, "ip": ip})
        except Exception:
            continue
    return {"ok": True,
            "data": {"domain": domain,
                     "subdomains_total": len(names),
                     "alive": alive[:40],
                     "alive_count": len(alive),
                     "elapsed": round(_t.time() - started, 1),
                     "source": src + " + DNS"}}


def t_recon_wayback(a: dict) -> dict:
    """BB-разведка: исторические URL цели из Wayback Machine (CDX API).
    Пассивно: запрос только к web.archive.org."""
    import subprocess as _sp, time as _t
    domain = str(a.get("domain") or "").strip().lower()
    limit = min(int(a.get("limit", 60)), 200)
    if not domain or "/" in domain or "." not in domain:
        return {"ok": False,
                "note": "нужен параметр domain (например example.com)"}
    started = _t.time()
    urls = []
    err = None
    # exact-запросы (домен + www): matchType=domain у CDX часто 504
    for host in (domain, "www." + domain):
        r = _sp.run(["curl", "-sk", "-m", "40",
                     f"https://web.archive.org/cdx/search/cdx?url={host}"
                     f"&output=json&collapse=urlkey&limit={limit // 2 or 1}"],
                    capture_output=True, text=True, timeout=45)
        try:
            rows = json.loads(r.stdout or "[]")
            keys = rows[0] if rows else []
            for row in rows[1:]:
                rec = dict(zip(keys, row))
                if (rec.get("statuscode") or "") == "200":
                    urls.append({"url": rec.get("original"),
                                 "status": rec.get("statuscode"),
                                 "mime": rec.get("mimetype")})
        except ValueError:
            err = "Wayback CDX вернул не-JSON"
        if len(urls) >= limit:
            break
    urls = urls[:limit]
    if not urls and err:
        return {"ok": False,
                "note": err + " (CDX таймаут — повтори позже или уменьши домен)"}
    # интересные: админки, бэкапы, конфиги, API
    hot = [u for u in urls if any(w in (u.get("url") or "").lower()
          for w in ("admin", "backup", "config", "api/", "login",
                    "old", "test", "dev", "secret", "private"))]
    return {"ok": True,
            "data": {"domain": domain,
                     "urls_total": len(urls),
                     "urls": urls[:limit],
                     "interesting": hot[:20],
                     "interesting_count": len(hot),
                     "elapsed": round(_t.time() - started, 1),
                     "source": "web.archive.org CDX"}}


# bb-режим для HTTP-инструментов ядра: маркировка профиля обязательна,
# цель — внутри scope_domains, темп — не быстрее pace профиля.
# combat/unknown — поведение инструментов не меняется.
_PROBE_PACE_TS = {"ts": 0.0}


def _bb_profile():
    """(mode_bb, profile|None, note|None): profile — загруженный профиль
    режима bb. combat/unknown/нет модуля — (False, None, None)."""
    try:
        import engagement
    except ImportError:
        return False, None, None
    try:
        cur = engagement.current()
    except Exception:
        return False, None, None
    if cur.get("mode") != "bb":
        return False, None, None
    try:
        prof = engagement.load_profile(cur.get("profile_path") or "")
    except Exception as exc:
        return True, None, ("bb: профиль программы не читается "
                            f"({str(exc)[:60]})")
    return True, prof, None


def _bb_http_gate(url: str):
    """Гейт bb для HTTP-инструментов (probe_http/m9/m10).
    Возврат: (refusal|None, headers|None, pace_min).
    combat/unknown — (None, None, 0.0), вызов идёт как раньше."""
    import urllib.parse as _up
    bb, prof, note = _bb_profile()
    if not bb:
        return None, None, 0.0
    if prof is None:
        return {"ok": False, "note": note}, None, 0.0
    headers = prof.get("headers") or {}
    if not headers:
        return {"ok": False, "note": "bb: в профиле программы нет headers "
                "(маркировка обязательна)"}, None, 0.0
    import engagement
    host = _up.urlsplit(url).hostname or ""
    if not engagement.scope_match(host, prof.get("scope_domains") or []):
        return {"ok": False, "note": "bb: цель вне scope_domains профиля"}, \
               None, 0.0
    pace = prof.get("pace") or (0.0, 0.0)
    return None, headers, float(pace[0])


def t_probe_http(a: dict) -> dict:
    """P3-9: безопасная маркерная проба к цели через платформу (GET).
    Каждая проба — в аудите с sig; гвардия проверяет цель как для скана.
    В bb-режиме добавляет заголовки-маркировку профиля, требует цель
    в scope_domains и держит темп pace профиля."""
    import hashlib as _h, subprocess as _sp, time as _t
    url = str(a.get("url") or "").strip()
    if not url:
        return {"ok": False, "note": "нужен параметр url (http://host:port/путь)"}
    if not url.startswith(("http://", "https://")):
        return {"ok": False, "note": "url должен начинаться с http:// или https://"}
    refusal, bb_headers, pace_min = _bb_http_gate(url)
    if refusal:
        return refusal
    if pace_min > 0:
        # темп bb: пауза не меньше минимума профиля между вызовами
        wait = pace_min - (_t.time() - _PROBE_PACE_TS["ts"])
        if _PROBE_PACE_TS["ts"] and wait > 0:
            _t.sleep(wait)
        _PROBE_PACE_TS["ts"] = _t.time()
    started = _t.time()
    cmd = ["curl", "-sk", "-m", "12", "-D", "-", "-o", "-",
           "--max-filesize", "200000"]
    for k, v in (bb_headers or {}).items():
        cmd += ["-H", f"{k}: {v}"]
    cmd.append(url)
    r = _sp.run(cmd, capture_output=True, text=True, timeout=15)
    head = (r.stdout or "")
    lines = head.splitlines()
    status = lines[0].split() if lines else []
    hdrs = {}
    body_start = 0
    for i, ln in enumerate(lines):
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
        elif not ln.strip():
            body_start = i + 1
            break
    body = "\n".join(lines[body_start:])
    status_code = parts0 = None
    if lines:
        pl = lines[0].split()
        if len(pl) >= 2:
            status_code = pl[1]
    sig = _h.sha256(f"{url}|{r.returncode}|{len(head)}".encode()).hexdigest()[:16]
    marker = "lab-note-" in body
    return {"ok": r.returncode == 0,
            "data": {"url": url, "status": status_code,
                     "server": hdrs.get("server"),
                     "powered_by": hdrs.get("x-powered-by"),
                     "size": len(body),
                     "elapsed": round(_t.time() - started, 2),
                     "probe_sig": sig,
                     "marker_found": marker}}


def t_recon_sourcemaps(a: dict) -> dict:
    # out генерируется сервером: клиент НЕ может указать путь удаления
    import tempfile as _tf, uuid as _uu
    url = str(a.get("url") or "").strip()
    if not url.startswith(("http://", "https://")):
        return {"ok": False, "note": "нужен аргумент url (http://... или https://...)"}
    refusal, bb_headers, pace_min = _bb_http_gate(url)
    if refusal:
        return refusal
    out = os.path.join(_tf.gettempdir(), "m9-" + _uu.uuid4().hex[:12])
    # таймаут ограничен сверху (клиент не может уронить ядро)
    to = max(30, min(int(a.get("timeout", 240)), 280))
    argv = ["--url", url, "--out", out, "--pages", a.get("pages", "/")]
    for k, v in (bb_headers or {}).items():
        argv += ["--header", f"{k}: {v}"]
    if pace_min > 0:
        argv += ["--pace", str(pace_min)]
    res = _py("m9_sourcemap.py", argv, timeout=to)
    if res.get("ok") and not res["data"].get("maps"):
        res["note"] = "карты не найдены (цель их не отдаёт)"
    return res


def t_recon_oas(a: dict) -> dict:
    base = str(a.get("base") or "").strip()
    if not base:
        return {"ok": False, "note": "нужен аргумент base (базовый URL цели)"}
    refusal, bb_headers, pace_min = _bb_http_gate(base)
    if refusal:
        return refusal
    argv = ["--base", base]
    if a.get("probe", True):
        argv.append("--probe")
    if a.get("diff_path"):
        argv += ["--diff-path", a["diff_path"]]
    for k, v in (bb_headers or {}).items():
        argv += ["--header", f"{k}: {v}"]
    if pace_min > 0:
        argv += ["--pace", str(pace_min)]
    return _py("m10_oas.py", argv, timeout=a.get("timeout", 120))


def t_recon_internetdb(a: dict) -> dict:
    """Пассивная разведка по IP.

    InternetDB (Shodan) блокирует Tor-выхода (403). Поэтому цепочка:
      1) InternetDB — если доступен, отдаёт порты/CPE/CVE;
      2) ip-api — geo/ASN/организация (работает через Tor);
      3) HackerTarget hostsearch — известные хосты (работает через Tor).
    Результат честно помечает, какие данные получены, а какие недоступны.
    Ничего не отправляется на саму цель — только публичные базы.
    """
    import subprocess as _sp
    ip = str(a.get("ip") or a.get("target") or "").strip()
    if not ip:
        return {"ok": False, "note": "нужен параметр ip"}
    out = {"ip": ip, "sources": [], "unavailable": []}

    # InternetDB принимает только адрес: имя цели сначала резолвим (первый
    # A-ресурс); иначе запрос по имени проходил цепочку источников впустую
    lookup = ip
    try:
        import ipaddress as _ipa
        _ipa.ip_address(ip)
    except ValueError:
        try:
            import socket as _sock
            addrs = []
            for info in _sock.getaddrinfo(ip, None, _sock.AF_INET, _sock.SOCK_STREAM):
                if info[4][0] not in addrs:
                    addrs.append(info[4][0])
            if addrs:
                lookup = addrs[0]
                out["resolved_ips"] = addrs[:8]
        except Exception:
            pass
    out["lookup"] = lookup

    def _get(url, timeout=20):
        r = _sp.run(["curl", "-s", "--max-time", str(timeout - 5),
                     "-A", "Mozilla/5.0", url],
                    capture_output=True, text=True, timeout=timeout)
        return r.stdout or ""

    # 1) InternetDB
    try:
        raw = _get(f"https://internetdb.shodan.io/{lookup}")
        d = json.loads(raw)
        if isinstance(d, dict) and ("ports" in d or "cpes" in d):
            out.update({"ports": d.get("ports", []),
                        "cpes": d.get("cpes", []),
                        "vulns": d.get("vulns", []),
                        "hostnames": d.get("hostnames", [])})
            out["sources"].append("internetdb")
    except Exception:
        pass

    # 1b) фолбэк: приватный релей InternetDB (тот же, что в vuln_scan) —
    # с ядра Shodan InternetDB закрывает прямой доступ (403)
    if "internetdb" not in out["sources"]:
        try:
            cfg = json.load(open(os.path.join(ROOT, "idb_relay.json")))
            r = _sp.run(["curl", "-sk", "--max-time", "17", "-A", "Mozilla/5.0",
                         "-H", "X-KT-Relay: " + cfg.get("token", ""),
                         cfg["url"].rstrip("/") + "/internetdb/" + lookup],
                        capture_output=True, text=True, timeout=22)
            d = json.loads(r.stdout or "")
            if isinstance(d, dict) and ("ports" in d or "cpes" in d):
                out.update({"ports": d.get("ports", []),
                            "cpes": d.get("cpes", []),
                            "vulns": d.get("vulns", []),
                            "hostnames": d.get("hostnames", [])})
                out["sources"].append("internetdb-relay")
        except Exception:
            pass
    if not any(s.startswith("internetdb") for s in out["sources"]):
        out["unavailable"].append("порты/CPE/CVE: InternetDB недоступен (прямой доступ и релей)")

    # 2) ip-api: geo/ASN — работает через Tor
    if "ports" not in out:
        try:
            raw = _get(f"http://ip-api.com/json/{ip}?fields=status,country,city,isp,org,as,asname,reverse,mobile,proxy,hosting")
            d = json.loads(raw)
            if d.get("status") == "success":
                out.update({"geo": {"country": d.get("country"),
                                    "city": d.get("city")},
                            "network": {"isp": d.get("isp"),
                                        "org": d.get("org"),
                                        "as": d.get("as"),
                                        "asname": d.get("asname")},
                            "hosting": d.get("hosting"),
                            "proxy": d.get("proxy")})
                if d.get("reverse"):
                    out.setdefault("hostnames", []).append(d["reverse"])
                out["sources"].append("ip-api")
        except Exception:
            pass

    # 3) HackerTarget hostsearch — известные хосты по домену/IP
    try:
        raw = _get(f"https://api.hackertarget.com/hostsearch/?q={ip}")
        if raw and "error" not in raw.lower() and "API count" not in raw:
            hosts = []
            for line in raw.strip().splitlines()[:40]:
                parts = line.split(",")
                if parts and parts[0]:
                    hosts.append(parts[0].strip())
            if hosts:
                out["hostnames"] = sorted(set(out.get("hostnames", []) + hosts))
                out["sources"].append("hackertarget")
    except Exception:
        pass

    if not out["sources"]:
        return {"ok": False, "ip": ip,
                "note": "все пассивные источники недоступны из этой сети"}
    out["ok"] = True
    if out["unavailable"]:
        out["note"] = "частичные данные: " + "; ".join(out["unavailable"])
    return out


# Известные CDN/облака для класса владельца cdn_cloud (короткий список,
# без экзотики): адрес на таком провайдере — почти наверняка не актив цели.
_CDN_CLOUD_TOKENS = ("cloudflare", "amazon", "google", "microsoft", "akamai",
                     "gcore", "selectel", "hetzner", "digitalocean", "ovh",
                     "leaseweb", "fastly", "cdnvideo", "edgecenter")


def t_recon_assets(a: dict) -> dict:
    """BB-разведка: активы зон — субдомены из публичных источников
    (crt.sh / certspotter / hackertarget / rapiddns), резолв и владелец
    каждого уникального IPv4 (ASN/holder, RIPEstat). Отделяет адреса
    владельца программы (owner) от CDN/облаков и чужих сетей, чтобы
    координатор не выходил за пределы адресов владельца. Пассивно:
    запросы только к публичным базам и DNS, самой цели — ноль пакетов.
    Полный отчёт — в findings/recon_assets/, из инструмента — компактная
    сводка."""
    import concurrent.futures as _cf
    import random as _rnd
    import socket as _sk
    import time as _t
    import urllib.parse as _up
    import urllib.request as _ur
    started = _t.time()
    # аргументы: zones (1-10) или domain-синоним
    zones = a.get("zones") or []
    if isinstance(zones, str):
        zones = [zones]
    if not zones and a.get("domain"):
        zones = [a["domain"]]
    zones = [str(z).strip().lower() for z in zones if str(z).strip()]
    if not zones:
        return {"ok": False,
                "note": "нужен параметр zones (список 1-10) или domain"}
    if len(zones) > 10:
        return {"ok": False, "note": "zones: не больше 10 зон за вызов"}
    for z in zones:
        if "/" in z or "." not in z:
            return {"ok": False,
                    "note": f"недопустимая зона {z!r} (пример example.com)"}
    try:
        resolve = bool(a.get("resolve", True))
        ownership = bool(a.get("ownership", True))
        max_names = max(1, min(int(a.get("max_names", 2000)), 20000))
        max_ips = max(0, min(int(a.get("max_ips", 400)), 5000))
        owner_asns = {str(x).strip() for x in (a.get("owner_asns")
                                               or ["13238"]) if str(x).strip()}
    except (TypeError, ValueError):
        return {"ok": False, "note": "неверный тип числового аргумента"}
    errors = []

    def _fetch(url: str, timeout: float = 25) -> bytes:
        req = _ur.Request(url, headers={"User-Agent": "kartech-recon/1.0"})
        with _ur.urlopen(req, timeout=timeout) as r:
            return r.read()

    def _src_crtsh(zone: str) -> set:
        # crt.sh нестабилен: 3 попытки, может вернуть не-JSON или 502
        names = set()
        for attempt in range(3):
            try:
                rows = json.loads(_fetch(
                    f"https://crt.sh/?q=%25.{zone}&output=json",
                    timeout=30).decode("utf-8", "ignore"))
            except Exception as exc:
                errors.append(f"crt.sh: {_http_err(exc)}")
                _t.sleep(2)
                continue
            for rec in rows if isinstance(rows, list) else []:
                for cn in str(rec.get("name_value", "")).split("\n"):
                    cn = cn.strip().lstrip("*.").lower()
                    if cn == zone or cn.endswith("." + zone):
                        names.add(cn)
            if names:
                break
        return names

    def _src_certspotter(zone: str) -> set:
        try:
            rows = json.loads(_fetch(
                "https://api.certspotter.com/v1/issuances?domain="
                + zone + "&expand=dns_names&include_subdomains=true",
                timeout=20).decode("utf-8", "ignore"))
        except Exception as exc:
            # 429 без ключа — штатная ситуация, фиксируем и идём дальше
            errors.append(f"certspotter: {_http_err(exc)}")
            return set()
        names = set()
        for rec in rows if isinstance(rows, list) else []:
            for cn in rec.get("dns_names", []) or []:
                cn = str(cn).strip().lstrip("*.").lower()
                if cn == zone or cn.endswith("." + zone):
                    names.add(cn)
        return names

    def _src_hackertarget(zone: str) -> set:
        try:
            text = _fetch(
                f"https://api.hackertarget.com/hostsearch/?q={zone}",
                timeout=20).decode("utf-8", "ignore")
        except Exception as exc:
            errors.append(f"hackertarget: {_http_err(exc)}")
            return set()
        names = set()
        for line in text.splitlines():
            name = line.split(",")[0].strip().lower().lstrip("*.")
            if name and (name == zone or name.endswith("." + zone)):
                names.add(name)
        return names

    def _src_rapiddns(zone: str) -> set:
        try:
            text = _fetch(
                f"https://rapiddns.io/subdomain/{zone}?full=1",
                timeout=25).decode("utf-8", "ignore")
        except Exception as exc:
            errors.append(f"rapiddns: {_http_err(exc)}")
            return set()
        names = set()
        for cn in re.findall(
                r">([a-z0-9.-]+\." + zone.replace(".", r"\.") + r")<",
                text, re.I):
            cn = cn.strip().lstrip("*.").lower()
            if cn == zone or cn.endswith("." + zone):
                names.add(cn)
        return names

    # 1) имена по зонам: источники по очереди до первого непустого
    zone_names, zone_sources = {}, {}
    for z in zones:
        names, sources = set(), {}
        for sname, fn in (("crt.sh", _src_crtsh),
                          ("certspotter", _src_certspotter),
                          ("hackertarget", _src_hackertarget),
                          ("rapiddns", _src_rapiddns)):
            err_before = len(errors)
            got = fn(z)
            if got:
                sources[sname] = f"ok:{len(got)}"
                names |= got
                break  # первый непустой источник достаточен
            sources[sname] = "error" if len(errors) > err_before else "empty"
        names |= {z, "www." + z}          # apex и www — всегда
        zone_sources[z] = sources
        zone_names[z] = sorted(names)[:max_names]

    # 2) резолв: пул ≤16 потоков, wildcard-фильтр по двум случайным именам
    def _resolve(name: str) -> tuple[list, list]:
        v4, v6 = [], []
        try:
            for info in _sk.getaddrinfo(name, None):
                addr = info[4][0]
                if info[0] == _sk.AF_INET and addr not in v4:
                    v4.append(addr)
                elif info[0] == _sk.AF_INET6 and addr not in v6:
                    v6.append(addr)
        except Exception:
            pass
        return v4, v6

    def _resolve_many(namelist: list) -> dict:
        out = {}
        if not namelist:
            return out
        with _cf.ThreadPoolExecutor(max_workers=16) as ex:
            futs = {ex.submit(_resolve, n): n for n in namelist}
            for fut, name in futs.items():
                try:
                    out[name] = fut.result(timeout=3.0)
                except Exception:
                    out[name] = ([], [])
        return out

    wild4, wild6 = set(), set()
    if resolve:
        for z in zones:
            labels = ["kt-wildcard-%06d" % _rnd.randint(0, 999999)
                      for _ in range(2)]
            for v4, v6 in _resolve_many(
                    [f"{lbl}.{z}" for lbl in labels]).values():
                wild4 |= set(v4)
                wild6 |= set(v6)

    zone_reports, all_ips = [], {}
    for z in zones:
        namelist = zone_names[z]
        res = _resolve_many(namelist) if resolve else {}
        resolved = sum(1 for n in namelist if res.get(n, ([], [])) != ([], []))
        hosts, dropped = [], 0
        for n in namelist:
            v4, v6 = res.get(n, ([], []))
            if not v4 and not v6:
                continue
            # wildcard: весь набор адресов имени лежит в wildcard-адресах
            if (v4 and set(v4) <= wild4) or (not v4 and v6 and set(v6) <= wild6):
                dropped += 1
                continue
            hosts.append({"name": n, "ipv4": v4, "ipv6": v6})
            for ip in v4:
                all_ips.setdefault(ip, 0)
                all_ips[ip] += 1
        zone_reports.append({"zone": z, "sources": zone_sources[z],
                             "names_total": len(namelist),
                             "resolved": resolved,
                             "wildcard_dropped": dropped,
                             "hosts": hosts})

    # 3) владельцы IPv4: RIPEstat prefix-overview (+ as-overview на пустой
    #    holder), кэш по префиксу, пауза 0.25 с между сетевыми запросами
    ip_info, prefix_cache, holder_cache = {}, {}, {}
    if ownership and all_ips:
        uniq = sorted(all_ips, key=lambda ip: tuple(int(p) for p in
                                                    ip.split(".")))
        for ip in uniq[:max_ips]:
            try:
                d = json.loads(_fetch(
                    "https://stat.ripe.net/data/prefix-overview/data.json"
                    f"?resource={ip}", timeout=20))
                d = d.get("data") or {}
            except Exception as exc:
                errors.append(f"ripestat: {_http_err(exc)}")
                d = {}
            prefix = d.get("prefix") or ip
            if prefix in prefix_cache:
                asns, holder = prefix_cache[prefix]
            else:
                # RIPEstat отдаёт asns то списком объектов {asn, holder},
                # то числами; holder бывает только внутри объекта
                asns, holder = [], str(d.get("holder") or "")
                for item in (d.get("asns") or []):
                    if isinstance(item, dict):
                        asns.append(str(item.get("asn")))
                        if not holder and item.get("holder"):
                            holder = str(item["holder"])
                    else:
                        asns.append(str(item))
                if asns and not holder:
                    key = "as:" + asns[0]
                    if key in holder_cache:
                        holder = holder_cache[key]
                    else:
                        try:
                            d2 = json.loads(_fetch(
                                "https://stat.ripe.net/data/as-overview/"
                                f"data.json?resource=AS{asns[0]}",
                                timeout=20))
                            holder = str((d2.get("data") or {}).get("holder")
                                         or "")
                        except Exception as exc:
                            errors.append(f"ripestat-as: {_http_err(exc)}")
                        holder_cache[key] = holder
                prefix_cache[prefix] = (asns, holder)
                _t.sleep(0.25)
            ip_info[ip] = {"asn": asns[0] if asns else None,
                           "holder": holder or None,
                           "owner_class": _owner_class(asns, holder,
                                                       owner_asns)}
        for ip in uniq[max_ips:]:
            ip_info[ip] = {"asn": None, "holder": None, "owner_class": None}

    ips_block = [{"ip": ip, **ip_info.get(ip, {"asn": None, "holder": None,
                                               "owner_class": None}),
                  "names_count": all_ips[ip]} for ip in all_ips]
    for zr in zone_reports:
        for h in zr["hosts"]:
            info = ip_info.get(h["ipv4"][0]) if h["ipv4"] else None
            h["asn"] = info["asn"] if info else None
            h["holder"] = info["holder"] if info else None
            h["owner_class"] = info["owner_class"] if info else None

    # 4) полный отчёт в файл
    stamp = datetime.datetime.now().strftime("%Y-%m-%dT%H%M%S")
    base = zones[0] if len(zones) == 1 else f"{zones[0]}+{len(zones) - 1}"
    out = str(a.get("out") or "").strip() or os.path.join(
        ROOT, "findings", "recon_assets", f"{stamp}-{base}.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        json.dump({"tool": "recon_assets", "generated": stamp,
                   "zones": zone_reports, "ips": ips_block}, fh,
                  ensure_ascii=False, indent=1)

    # 5) компактный возврат: именно он попадает в контекст агента
    zones_compact = []
    for zr in zone_reports:
        hosts = zr["hosts"]
        counts = {}
        for h in hosts:
            counts[h["owner_class"] or "unknown"] = \
                counts.get(h["owner_class"] or "unknown", 0) + 1
        owners = [{"name": h["name"], "ip": h["ipv4"][0], "asn": h["asn"],
                   "holder": (h["holder"] or "")[:40]}
                  for h in hosts if h["owner_class"] == "owner"][:40]
        others = [{"name": h["name"],
                   "ip": h["ipv4"][0] if h["ipv4"] else (h["ipv6"] or [""])[0],
                   "owner_class": h["owner_class"]}
                  for h in hosts if h["owner_class"] != "owner"][:15]
        zones_compact.append({
            "zone": zr["zone"], "names_total": zr["names_total"],
            "resolved": zr["resolved"],
            "wildcard_dropped": zr["wildcard_dropped"],
            "ipv4_unique": len({ip for h in hosts for ip in h["ipv4"]}),
            "owner_class_counts": counts,
            "hosts_owner": owners, "hosts_other_sample": others})
    holders = {}
    for rec in ips_block:
        if rec["holder"]:
            holders[rec["holder"]] = holders.get(rec["holder"], 0) + 1
    top_holders = [{"holder": h, "ips": n} for h, n in
                   sorted(holders.items(), key=lambda kv: -kv[1])[:8]]
    return {"ok": True, "data": {
        "zones": zones_compact,
        "ips_total": len(ips_block),
        "queried_ips": min(len(all_ips), max_ips) if ownership else 0,
        "top_holders": top_holders,
        "out_file": out,
        "elapsed": round(_t.time() - started, 1),
        "errors": sorted(set(errors))[:6]}}


def _http_err(exc: Exception) -> str:
    """Короткая фраза об ошибке сети: код HTTP или тип исключения."""
    code = getattr(exc, "code", None)
    return f"http {code}" if code else type(exc).__name__


def _owner_class(asns: list, holder: str, owner_asns: set) -> str:
    """owner — ASN владельца программы или holder с его именем;
    cdn_cloud — известные CDN/облака; остальное — other."""
    h = (holder or "").lower()
    if any(a in owner_asns for a in (asns or [])) or "yandex" in h:
        return "owner"
    if any(t in h for t in _CDN_CLOUD_TOKENS):
        return "cdn_cloud"
    return "other"


def t_window_detect(a: dict) -> dict:
    f = a.get("file")
    if not f:
        return {"ok": False, "note": "нужен аргумент file (jsonl событий окна)"}
    argv = [f, "--window", str(a.get("window", 30))]
    if a.get("event"):
        argv += ["--event", a["event"]]
    return _py("window_detect.py", argv, timeout=60)


def _allow_hit(host: str, targets: list) -> bool:
    """Цель входит в подтверждённый allowlist тенанта (строго по IP/CIDR)."""
    if not host or not targets:
        return False
    import ipaddress as _ip
    try:
        h_ip = _ip.ip_address(host)
    except ValueError:
        return False
    for t in targets:
        try:
            if h_ip in _ip.ip_network(t, strict=False):
                return True
        except ValueError:
            continue
    return False


def t_shotgun_check(a: dict) -> dict:
    """Прогон ядра shotgun по находке.

    Модель владельца: цель в allowlist подписки = ПОЛНАЯ авторизация удара.
    Allowlist тенанта (node_join; с 30.11.2026 выполняется сразу, без
    подтверждения владельца платформы) — единственный ключ к боевой фазе. Цель тенанта вне allowlist отклоняется до каких-либо
    запросов к ней (раньше фингерпринт и check-пробы уходили по
    неподтверждённой цели)."""
    src = a.get("finding")
    fd = None
    if isinstance(src, dict):
        fd = {k: src[k] for k in _FINDING_KEYS if k in src}
    else:
        name = str(src or "")
        if _FINDING_NAME_RE.fullmatch(name) and name.endswith(".json"):
            path = os.path.join(ROOT, "findings", name)
            if os.path.isfile(path):
                try:
                    with open(path, encoding="utf-8") as fh:
                        loaded = json.load(fh)
                except (OSError, ValueError):
                    loaded = None
                if isinstance(loaded, dict):
                    fd = dict(loaded)
    if fd is None:
        return {"ok": False, "note": "finding.json не найден (передай имя файла из findings/ или словарь {host, port, service})"}
    host = str(fd.get("host") or "").strip()
    if host.endswith(("/32", "/128")):
        host = host.rsplit("/", 1)[0]
    try:
        import ipaddress as _ip
        _ip.ip_address(host)                 # движок принимает только числовой IP
        port = int(fd.get("port"))
        if not 1 <= port <= 65535:
            raise ValueError
    except (TypeError, ValueError):
        return {"ok": False, "note": "finding: host — числовый IP, port — целое 1..65535"}
    fd["host"], fd["port"] = host, port
    tenant = str(a.get("tenant") or "").strip().lower()
    targets = []
    if tenant:
        targets = _tenant_targets(tenant)
    in_allow = _allow_hit(host, targets)
    if tenant and not in_allow:
        return {"ok": False, "reason": "target_not_in_allowlist",
                "note": ("у тенанта ещё нет подтверждённых целей" if not targets
                         else "цель вне подтверждённого allowlist подписки")
                        + " — добавьте её через scope_add_target(target=...); "
                          "запросов к цели не было",
                "data": {"allowlist_hit": False}}
    # Единый PDP (этап 1): metadata/свои активы и приватные адреса без
    # подтверждённого allowlist запрещены до любых сетевых запросов.
    try:
        import policy_engine
        import self_guard
        _decision = policy_engine.decide(
            "shotgun_check", {"target": host},
            policy_engine.compat_context("core_cli"), audit=False)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "reason": "pdp_unavailable",
                "note": f"PDP недоступен (fail-closed): {str(exc)[:120]}"}
    if not _decision.allow:
        _cls = self_guard.classify(host)
        if not (_cls in ("private", "loopback") and in_allow):
            return {"ok": False, "reason": "target_forbidden",
                    "note": "цель запрещена: " + _decision.reason}
    os.makedirs(os.path.join(ROOT, "findings"), exist_ok=True)
    # авто-фингерпринт: если powered/banner не заданы — снять заголовки
    # (http, затем https: для 443/8443 открытый текст заголовков не даёт)
    svc = str(fd.get("service") or "").strip().lower()
    if svc not in ("ssh", "ftp") and not fd.get("powered") \
            and not fd.get("banner"):
        try:
            import subprocess as _sp
            for scheme in ("http", "https"):
                try:
                    rr = _sp.run(["curl", "-sk", "-m", "8", "-I",
                                  f"{scheme}://{host}:{port}/"],
                                 capture_output=True, text=True, timeout=10)
                except Exception:
                    break
                got = False
                for line in (rr.stdout or "").splitlines():
                    low = line.lower()
                    if low.startswith("server:"):
                        fd["banner"] = line.split(":", 1)[1].strip()
                        got = True
                    elif low.startswith("x-powered-by:"):
                        fd["powered"] = line.split(":", 1)[1].strip()
                        got = True
                if got:
                    break
        except Exception:
            pass
    allow_argv = []
    if targets:
        fd["allowed_targets"] = targets
        for t in targets:
            allow_argv += ["--allow", t]
    # свой файл находки на вызов: общий finding_adhoc.json путал цели
    # параллельных тенантов; файлы находок клиентов не перезаписываются
    if tenant:
        fd_path = os.path.join(ROOT, "findings",
                               "finding_adhoc-" + uuid.uuid4().hex[:10] + ".json")
    else:
        fd_path = os.path.join(ROOT, "findings", "finding_adhoc.json")
    with open(fd_path, "w", encoding="utf-8") as fh:
        json.dump(fd, fh, ensure_ascii=False)
    exploit_allowed = in_allow and not a.get("_check_only")
    argv = [sys.executable, os.path.join(ROOT, "shotgun_frame.py"),
            "--findings", fd_path] + allow_argv
    if not exploit_allowed:
        argv.append("--no-exploit")
    try:
        r = subprocess.run(argv, capture_output=True, text=True,
                           timeout=180, cwd=ROOT)
    finally:
        if tenant:
            try:
                os.unlink(fd_path)
            except OSError:
                pass
    # P2-6/7: структурный summary + полный отчёт по run_id
    summary = {}
    runs_dir = os.path.join(ROOT, "findings", "runs")
    try:
        res = json.loads(r.stdout or "{}")
        run_id = res.get("run_id") or ("run-" + uuid.uuid4().hex[:12])
        w = res.get("winner")
        winner = (w.get("module") if isinstance(w, dict) else w) or None
        summary = {"result": res.get("result"),
                   "winner": winner,
                   "run_id": run_id,
                   "sig": res.get("sig"),
                   "metrics": res.get("metrics")}
        os.makedirs(runs_dir, exist_ok=True)
        json.dump(res, open(os.path.join(runs_dir, run_id + ".json"), "w"),
                  ensure_ascii=False)
    except Exception:
        run_id = None
    raw = (r.stdout or "")
    tail = raw[-3000:]
    if summary:
        return {"ok": r.returncode == 0,
                "data": {"summary": summary, "raw": tail,
                         "full_report": "runs/" + str(run_id) + ".json"
                         if run_id else None,
                         "allowlist_hit": in_allow}}
    return {"ok": r.returncode == 0,
            "data": {"raw": tail}}




def _cve_enrich(data: dict, max_cves: int = 10,
                budget_s: float = ENRICH_BUDGET) -> dict:
    """rev 2.14: после разведки все найденные CVE прогоняются через
    cve_intel (NVD CVSS + CISA KEV + OSV). Лимит CVE на скан и общий бюджет
    времени — чтобы один вызов не занял глобальный лок шлюза; результаты
    кэшируются в cve_intel. Не обогащённые по бюджету CVE перечислены
    отдельно: их можно дозапросить через cve_lookup."""
    if not isinstance(data, dict) or not data.get("ok"):
        return data
    payload = data.get("data") or {}
    if not isinstance(payload, dict):
        return data
    findings = payload.get("findings") or []
    seen: list[str] = []
    for f in findings:
        for c in (f.get("cves") or []):
            cu = str(c).upper()
            if cu.startswith("CVE-") and cu not in seen:
                seen.append(cu)
    todo = seen[:max(1, min(int(max_cves), 20))]
    enriched: dict[str, dict] = {}
    deadline = time.monotonic() + budget_s
    for cve in todo:
        rest = deadline - time.monotonic()
        if rest <= 0:
            break
        r = _py("cve_intel.py", ["--cve", cve], timeout=max(5, min(45, rest)))
        d = (r.get("data") or {}) if r.get("ok") else {}
        scores = (d.get("nvd") or {}).get("scores") or []
        top = max((s.get("base") or 0) for s in scores) if scores else None
        enriched[cve] = {
            "kev": bool((d.get("kev") or {}).get("known_exploited")),
            "cvss_max": top,
            "status": (d.get("nvd") or {}).get("status"),
            "osv": bool(d.get("osv")),
            "refs": (d.get("nvd") or {}).get("references", [])[:4],
        }
    if seen:
        payload["cve_intel"] = enriched
        payload["cve_intel_kev"] = [c for c, v in enriched.items() if v["kev"]]
        rest_cves = [c for c in seen if c not in enriched]
        if rest_cves:
            payload["cve_intel_pending"] = rest_cves[:40]
    return data


def _select_egress(hop):
    """Явный выбор egress для vuln_scan (этап 2 спецификации, п. 2.3).

    hop=None/True → default из <store>/egress.json (нет файла → direct);
    hop=False → принудительно direct; строка — именованный маршрут.
    Запрошен hop, а маршрут не настроен → понятная ошибка, без тихого
    переключения на direct. Возвращает Route либо словарь-ошибку.
    """
    import egress_config
    try:
        if hop is False:
            return egress_config.DIRECT_ROUTE
        route = egress_config.select(None if hop is True else hop)
        if hop is True and route.is_direct:
            return {"ok": False, "reason": "egress_not_configured",
                    "note": "маршрут не настроен: ssh_hop запрошен, а "
                            "egress.json не задаёт маршрут (default=direct)"}
        return route
    except egress_config.EgressConfigError as exc:
        return {"ok": False, "reason": exc.code, "note": str(exc)}


def t_vuln_scan(a: dict) -> dict:
    """Единый сканер: passive InternetDB + активные заголовки + спец-этап.

    Сетевой выход (egress) выбирается явно (этап 2): ssh_hop=None → default
    из egress.json (нет файла → direct), ssh_hop="<имя>" → именованный
    маршрут; неявного SSH-hop по умолчанию больше нет. Запрошен hop, а
    маршрут не настроен → ошибка «маршрут не настроен», подмена на direct
    не происходит. Выбранный маршрут фиксируется в аудите (effective.egress)
    и отмечается в ответе (data.path / data.egress).
    rev 2.14: после разведки автоматически прогоняются открытые базы
    (NVD/CISA KEV/OSV) по найденным CVE (cve_intel, лимит и бюджет времени)."""
    target = str(a.get("target") or "").strip()
    if not target:
        return {"ok": False, "note": "нужен аргумент target (IP цели)"}
    mode = a.get("mode", "passive")
    if mode not in ("passive", "aggressive"):
        return {"ok": False, "note": "mode: passive | aggressive"}
    route = _select_egress(a.get("ssh_hop"))
    if isinstance(route, dict):
        return route
    if route.kind not in ("direct", "ssh_hop"):
        return {"ok": False, "reason": "egress_unsupported",
                "note": f"вид маршрута {route.kind} для vuln_scan "
                        "подключается через net_executor на этапе 3"}
    try:
        import egress_config
        egress_config.audit_selection(route, tool="vuln_scan", target=target,
                                      source="cli")
    except Exception:
        pass
    argv = ["--target", target, "--mode", mode,
            "--budget", str(SCAN_BUDGET)]
    if route.kind == "ssh_hop":
        argv += ["--ssh-hop", route.name]
    out = _py("recon_vuln_scan.py", argv, timeout=SCAN_BUDGET + 30)
    if out.get("ok") and isinstance(out.get("data"), dict):
        out["data"]["path"] = f"ssh-hop:{route.name}" if route.kind == "ssh_hop" \
            else "direct"
        out["data"]["egress"] = route.name
    if a.get("enrich", True):
        out = _cve_enrich(out, max_cves=int(a.get("enrich_limit", 10)))
    return out


def t_cve_intel(a: dict) -> dict:
    """Сверка с открытыми базами (NVD/CISA KEV/OSV) — read-only, без ключей.

    cve="CVE-..."  → карточка CVE + KEV-статус;
    ecosystem+package (+version) → OSV-запрос по пакету;
    source=kev|nvd (+days/limit) → свежие добавления.
    Опц. env NVD_API_KEY поднимает лимит NVD (ключ бесплатный, в core не пишем).
    """
    argv = []
    if a.get("cve"):
        argv += ["--cve", str(a["cve"])]
    if a.get("ecosystem"):
        argv += ["--ecosystem", str(a["ecosystem"])]
    if a.get("package"):
        argv += ["--package", str(a["package"])]
    if a.get("version"):
        argv += ["--version", str(a["version"])]
    if a.get("source"):
        argv += ["--source", str(a["source"])]
    argv += ["--days", str(int(a.get("days", 7)))]
    argv += ["--limit", str(int(a.get("limit", 25)))]
    return _py("cve_intel.py", argv, timeout=60)


def t_cve_db_update(_a: dict) -> dict:
    """P0: фиды в cve_db.sqlite — KEV + NVD recent + EPSS + PoC (exploitdb)."""
    return _py("cve_db.py", ["update"], timeout=280)


def _nvd_live_lookup(cve: str) -> dict | None:
    """P0-3: промах локальной базы -> живой NVD по CVE ID (через Tor).
    OSV api блокирует Tor-exit (403); NVD rest/json/2.0 доступен."""
    import json as _j, subprocess as _sp
    try:
        url = ("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
               + cve.upper())
        out = _sp.run(["curl", "-s", "--socks5-hostname", "127.0.0.1:9050",
                       "-m", "30", url],
                      capture_output=True, timeout=45).stdout
        d = _j.loads(out)
    except Exception:
        return None
    vulns = d.get("vulnerabilities") or []
    if not vulns:
        return {"ok": True, "data": {"cve": cve.upper(),
                "source": "NVD (live)", "note": "NVD: уязвимость не найдена"}}
    c = vulns[0].get("cve", {})
    desc = ""
    for x in c.get("descriptions", []):
        if x.get("lang") == "en":
            desc = x.get("value", "")[:400]
            break
    cvss, vector = "", ""
    m3 = (c.get("metrics", {}).get("cvssMetricV31")
          or c.get("metrics", {}).get("cvssMetricV30") or [])
    if m3:
        cvss = m3[0].get("cvssData", {}).get("baseScore", "")
        vector = m3[0].get("cvssData", {}).get("vectorString", "")
    refs = [r.get("url") for r in (c.get("references") or [])[:5]]
    return {"ok": True, "data": {
        "cve": c.get("id", cve.upper()), "published": c.get("published"),
        "summary": desc, "cvss_v3": str(cvss), "vector": vector,
        "references": refs, "source": "NVD (live)",
        "note": "локальной карточки в базе нет — ответ из живого NVD"}}


def t_cve_lookup(a: dict) -> dict:
    cve = str(a.get("cve") or "").strip()
    res = _py("cve_db.py", ["lookup"] +
              (["--cve", cve] if cve else []) +
              (["--tech", a["tech"]] if a.get("tech") else []),
              timeout=60)
    # P0-3: промах локальной базы по конкретному CVE -> живой OSV
    try:
        blob = json.dumps(res.get("data") or {}, ensure_ascii=False)
        if cve and "нет в базе" in blob:
            live = _nvd_live_lookup(cve)
            if live:
                return live
    except Exception:
        pass
    return res


def t_exploit_match(a: dict) -> dict:
    """P0: отчёт сканера → очередь ударов (маппинг на арсенал)."""
    rep = a.get("report")
    if not rep:
        return {"ok": False, "note": "нужен аргумент report (json-отчёт скана)"}
    return _py("exploit_match.py", ["--report", rep], timeout=120)


# --- Отчёт по скану цели ------------------------------------------------------
_SCAN_TARGET_RE = __import__("re").compile(r"^[A-Za-z0-9._:-]{1,253}$")


def t_scan_report(a: dict) -> dict:
    """Отчёт по последнему скану цели (findings/report_<target>.json) в md |
    csv | html; json — нормализованные данные того же отчёта. Ничего не
    выполняет: только читает результат vuln_scan."""
    target = str(a.get("target") or "").strip()
    if not _SCAN_TARGET_RE.fullmatch(target):
        return {"ok": False, "note": "target: IP или имя host из ответа vuln_scan"}
    try:
        fmt = report_formats.normalize_format(a.get("format"), default="md")
    except ValueError as exc:
        return {"ok": False, "note": str(exc)}
    path = os.path.join(ROOT, "findings", "report_"
                        + target.replace(":", "_") + ".json")
    if not os.path.isfile(path):
        return {"ok": False, "note": "скан цели не найден — сначала "
                                     "vuln_scan(target=…)"}
    try:
        with open(path, encoding="utf-8") as fh:
            report = json.load(fh)
    except (OSError, ValueError):
        return {"ok": False, "note": "файл отчёта скана не читается — повторите vuln_scan"}
    if not isinstance(report, dict):
        return {"ok": False, "note": "файл отчёта скана повреждён — повторите vuln_scan"}
    if fmt == "json":
        v = report_formats.scan_view(report)
        v.pop("passive_note", None)
        return {"ok": True, "data": {"target": target, "format": "json", **v}}
    return {"ok": True, "data": {"target": target, "format": fmt,
                                 "ts": report.get("ts"),
                                 fmt: report_formats.render_scan(report, fmt)}}


# --- Регулярные перепроверки (combat) -----------------------------------------
def _sched_license(a: dict) -> dict | None:
    """Контекст лицензии подставляет шлюз (поле _license, клиент его не
    контролирует). Прямой вызов ядра без шлюза — отказ: расписание ведётся
    только от действующей подписки."""
    lic = a.get("_license")
    if not isinstance(lic, dict) or not lic.get("license_id") \
            or not lic.get("expires_at"):
        return None
    return lic


def _sched_ready(a: dict) -> dict | None:
    """None — можно работать; иначе словарь отказа."""
    lic = _sched_license(a)
    if lic is None:
        return {"ok": False, "note": "регулярные проверки доступны только через "
                                     "шлюз подписки"}
    if lic.get("plan") != "combat":
        return {"ok": False, "note": "регулярные проверки доступны на тарифе combat"}
    return None


def t_schedule_add(a: dict) -> dict:
    """Задание перепроверки: цель из подтверждённого allowlist + интервал.
    По расписанию выполняется только пассивный vuln_scan; результат и отличие
    от прошлого запуска — schedule_results."""
    import schedule_core as SC
    denied = _sched_ready(a)
    if denied:
        return denied
    lic = a["_license"]
    tenant = str(a.get("tenant") or "").strip().lower()
    targets = _tenant_targets(tenant)
    return SC.add(tenant, a.get("target"), a.get("every_hours"),
                  lic["license_id"], lic["expires_at"], allow_targets=targets)


def t_schedule_list(a: dict) -> dict:
    import schedule_core as SC
    denied = _sched_ready(a)
    if denied:
        return denied
    return SC.list_jobs(a.get("tenant"))


def t_schedule_remove(a: dict) -> dict:
    import schedule_core as SC
    denied = _sched_ready(a)
    if denied:
        return denied
    return SC.remove(a.get("tenant"), a.get("job_id"))


def t_schedule_results(a: dict) -> dict:
    """Результаты запусков задания (свежие первыми) с отличием от прошлого
    запуска: новые/ушедшие CVE, порты, находки. last — сколько запусков
    показать (по умолчанию 3)."""
    import schedule_core as SC
    denied = _sched_ready(a)
    if denied:
        return denied
    return SC.results(a.get("tenant"), a.get("job_id"), a.get("last"))


# --- Допуск целей: нейтральные имена для подписчиков -----------------------
# Внутри — тот же tenant-реестр (бывший C2-слой), наружу — только список
# целей и подтверждения, без сетевой атрибутики.
def t_scope_create(a: dict) -> dict:
    if t_c2_network_create is None:
        return {"ok": False, "note": "инструмент недоступен в этой сборке"}
    r = t_c2_network_create(a)
    d = r.get("data") if isinstance(r.get("data"), dict) else {}
    if r.get("ok") and d.get("status") == "pending":
        return {"ok": True, "data": {
            "status": "pending", "operation_id": d.get("operation_id"),
            "note": "Список целей ещё ждёт подтверждения (осталось со старой "
                    "версии). Следующий шаг: scope_add_target."}}
    return r


def t_scope_add_target(a: dict) -> dict:
    if t_c2_node_join is None:
        return {"ok": False, "note": "инструмент недоступен в этой сборке"}
    return t_c2_node_join(a)


def t_scope_status(a: dict) -> dict:
    if t_c2_task_status is None:
        return {"ok": False, "note": "инструмент недоступен в этой сборке"}
    r = t_c2_task_status(a)
    d = r.get("data") if isinstance(r.get("data"), dict) else {}
    if not r.get("ok"):
        return r
    return {"ok": True, "data": {
        "targets": [{"id": n.get("id"), "target": n.get("target"),
                     "joined": n.get("joined")}
                    for n in d.get("node_list", [])],
        "pending_operations": d.get("pending_operations", []),
        "note": "Цель доступна ударным инструментам сразу после "
                "scope_add_target."}}


TOOLS_REG = {f.__name__[2:]: f for f in
             (t_recon_subdomains, t_recon_wayback, t_build_report, t_probe_http, t_recon_sourcemaps, t_recon_oas, t_recon_internetdb,
              t_recon_assets,
              t_window_detect, t_shotgun_check,
              t_vuln_scan, t_cve_intel, t_cve_db_update, t_cve_lookup,
              t_exploit_match,
              t_scan_report, t_schedule_add, t_schedule_list,
              t_schedule_remove, t_schedule_results,
              t_scope_create, t_scope_add_target, t_scope_status)
             if f is not None}
if t_c2_network_create is not None:   # закрытый контур: C2-слой и допуск целей
    TOOLS_REG.update({f.__name__[2:]: f for f in
                      (t_c2_health, t_c2_network_create, t_c2_onboarding_guide,
                       t_c2_artifact_manifest, t_c2_artifact_fetch, t_c2_node_join,
                       t_c2_rotate, t_c2_task_create, t_c2_task_status,
                       t_c2_report_fetch, t_c2_deliver)})


def run_tool(name: str, args: dict | None = None) -> dict:
    started = time.time()
    args = dict(args or {})
    fn = TOOLS_REG.get(name)
    if fn is None:
        res = {"ok": False, "note": f"неизвестный инструмент: {name}"}
    else:
        try:
            res = fn(args)
        except Exception as exc:
            res = {"ok": False, "note": f"{type(exc).__name__}: {exc}"}
    duration_ms = int(round((time.time() - started) * 1000))
    _audit(name, args, res, duration_ms=duration_ms)
    try:
        import audit_sink
        import policy_engine
        _ctx = policy_engine.default_context("cli")
        _ok = bool(res.get("ok")) if isinstance(res, dict) else False
        _err = None
        if not _ok and isinstance(res, dict):
            _err = str(res.get("note") or res.get("reason") or "")[:160]
        audit_sink.record_action(
            name, _ctx, audit_sink.target_of(args), _ok,
            duration_ms=duration_ms, error=_err)
    except Exception:
        pass
    return res


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--tool", required=True)
    ap.add_argument("--args", default="{}")
    a = ap.parse_args()
    try:
        args = json.loads(a.args)
    except ValueError:
        args = {}
    print(json.dumps(run_tool(a.tool, args), ensure_ascii=False, indent=1))
