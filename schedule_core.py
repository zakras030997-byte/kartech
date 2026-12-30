# -*- coding: utf-8 -*-
"""schedule_core.py — регулярные перепроверки своих целей (тариф combat).

Задание = цель из подтверждённого allowlist + интервал. Серверный планировщик
(поток шлюза, такт раз в несколько минут) запускает по расписанию пассивный
vuln_scan и сохраняет снимок результата; schedule_results показывает, что
изменилось с прошлого запуска (новые/ушедшие CVE, порты, находки).

Гейты действуют на каждое выполнение, а не только при создании задания:
цель в allowlist тенанта, лицензия не отозвана и не истекла, self_guard
(проверяет шлюз). Активные и ударные инструменты по расписанию не запускаются.

Хранилище: <c2_tenant.STATE>/_schedule/<tenant>/<job_id>.json (0600).

CLI (владелец, на сервере): python3 schedule_core.py list
"""
from __future__ import annotations

import datetime
import json
import os
import re
import threading
import time
import uuid

try:
    import c2_tenant
except ImportError:            # открытая сборка: tenant-реестра (C2-слоя) нет
    c2_tenant = None
_TENANT_RE_FALLBACK = re.compile(r"^[a-z0-9][a-z0-9-]{2,31}$")

INTERVALS = (1, 6, 12, 24, 168)          # часов
DEFAULT_HOURS = 24
MAX_JOBS = 10                            # заданий на подписку
HISTORY = 30                             # запусков в истории задания
RESULTS_DEFAULT = 3
GLOBAL_RUNS_PER_HOUR = int(os.environ.get("KARTECH_SCHEDULE_HOUR_MAX", "60"))
TICK_SEC = int(os.environ.get("KARTECH_SCHEDULE_TICK_SEC", "300"))
SCHEDULED_TOOL = "vuln_scan"             # единственный инструмент расписания
MAX_CVES = 80
MAX_PORTS = 200
MAX_FINDINGS = 60

_JOB_RE = re.compile(r"^sj-[a-f0-9]{10}$")
_LOCK = threading.RLock()
_hour_runs: list = []                    # время запусков за последний час
_thread = None


# --- хранилище ---------------------------------------------------------------

def _state_root() -> str:
    """Каталог состояния tenant-реестра: C2-слой (закрытый контур) или общий store."""
    if c2_tenant is not None:
        return c2_tenant.STATE
    import store
    return os.path.join(store.store_dir(), "c2_tenants")


def _root() -> str:
    return os.path.join(_state_root(), "_schedule")


def _tenant_ok(tenant) -> bool:
    rx = c2_tenant.TENANT_RE if c2_tenant is not None else _TENANT_RE_FALLBACK
    return bool(rx.match(str(tenant or "").strip().lower()))


def _audit(tenant, action, ok, note="") -> None:
    if c2_tenant is not None:
        _audit(tenant, action, ok, note)
        return
    try:
        import audit_sink
        audit_sink.record_event({"event": "schedule", "source": "schedule_core",
                                 "target": tenant, "ok": bool(ok),
                                 "code": "ok" if ok else "error",
                                 "reason": str(note)[:160]})
    except Exception:
        pass


def _job_path(tenant: str, job_id: str) -> str:
    return os.path.join(_root(), tenant, job_id + ".json")


def _write(job: dict) -> None:
    d = os.path.join(_root(), job["tenant"])
    os.makedirs(d, mode=0o700, exist_ok=True)
    path = _job_path(job["tenant"], job["job_id"])
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(job, fh, ensure_ascii=False)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _load(tenant: str, job_id: str) -> dict | None:
    try:
        with open(_job_path(tenant, job_id), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _all(tenant: str) -> list:
    d = os.path.join(_root(), tenant)
    out = []
    try:
        names = sorted(os.listdir(d))
    except OSError:
        return out
    for fn in names:
        if fn.endswith(".json"):
            try:
                with open(os.path.join(d, fn), encoding="utf-8") as fh:
                    j = json.load(fh)
                if isinstance(j, dict) and j.get("job_id"):
                    out.append(j)
            except (OSError, ValueError):
                continue
    return out


def _all_tenants() -> list:
    root = _root()
    out = []
    try:
        for t in sorted(os.listdir(root)):
            if t.startswith("_") or not os.path.isdir(os.path.join(root, t)):
                continue
            out.append(t)
    except OSError:
        pass
    return out


def _iso(ts) -> str | None:
    if not ts:
        return None
    return datetime.datetime.fromtimestamp(float(ts), datetime.timezone.utc) \
        .isoformat(timespec="seconds").replace("+00:00", "Z")


def _exp_epoch(license_expires_at: str) -> float:
    """Срок лицензии задания (ISO) → epoch; нечитаемый срок = истёкший."""
    try:
        return datetime.datetime.fromisoformat(
            str(license_expires_at).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return 0.0


# --- цели --------------------------------------------------------------------

def normalize_target(raw) -> str:
    """Одиночный IP (не сеть): именно его принимает сканер."""
    import ipaddress as _ip
    text = str(raw or "").strip()
    try:
        return str(_ip.ip_address(text))
    except ValueError:
        raise ValueError("target: одиночный IP цели из вашего списка целей "
                         "(сеть не принимается)") from None


def target_in_allow(target: str, targets) -> bool:
    """IP входит в подтверждённый allowlist (строго по IP/CIDR)."""
    import ipaddress as _ip
    try:
        t = _ip.ip_address(str(target or "").strip())
    except ValueError:
        return False
    for net in targets or []:
        try:
            if t in _ip.ip_network(str(net), strict=False):
                return True
        except ValueError:
            continue
    return False


# --- снимки и отличия --------------------------------------------------------

def snapshot_from_report(report: dict) -> dict:
    """Сравнимая часть полного отчёта скана (findings/report_<target>.json):
    CVE и порты из InternetDB, CPE, находки. Остальное не храним."""
    passive = ((report or {}).get("stages") or {}).get("passive") or {}

    def _lst(v, cap=100000):
        if not isinstance(v, list):
            return []
        return sorted({str(x) for x in v if x})[:cap]

    ports = []
    for p in passive.get("ports") or []:
        try:
            ports.append(int(p))
        except (TypeError, ValueError):
            continue
    findings = []
    for f in (report or {}).get("findings") or []:
        if isinstance(f, dict):
            findings.append({"tech": f.get("tech"), "severity": f.get("severity"),
                             "class": f.get("class"), "cves": _lst(f.get("cves"))})
    return {"vulns": _lst(passive.get("vulns")), "ports": sorted(set(ports)),
            "cpes_total": len(_lst(passive.get("cpes"))),
            "hostnames_total": len(_lst(passive.get("hostnames"))),
            "findings": findings,
            "partial": bool((report or {}).get("partial")),
            "scan_ts": (report or {}).get("ts")}


def _compact(snap: dict) -> dict:
    return {"vulns": list(snap.get("vulns") or [])[:MAX_CVES],
            "ports": list(snap.get("ports") or [])[:MAX_PORTS],
            "cpes_total": int(snap.get("cpes_total") or 0),
            "hostnames_total": int(snap.get("hostnames_total") or 0),
            "findings": list(snap.get("findings") or [])[:MAX_FINDINGS],
            "partial": bool(snap.get("partial")),
            "scan_ts": snap.get("scan_ts")}


def _fkey(f: dict) -> tuple:
    return (str(f.get("tech") or ""), str(f.get("class") or ""),
            str(f.get("severity") or ""), tuple(f.get("cves") or []))


def diff_snapshots(prev: dict, cur: dict) -> dict:
    """Что изменилось между двумя успешными запусками."""
    def _delta(k):
        a = set(prev.get(k) or [])
        b = set(cur.get(k) or [])
        return sorted(b - a), sorted(a - b)
    pf = {_fkey(f): f for f in prev.get("findings") or []}
    cf = {_fkey(f): f for f in cur.get("findings") or []}
    new_c, gone_c = _delta("vulns")
    new_p, closed_p = _delta("ports")
    d = {"new_cves": new_c, "gone_cves": gone_c,
         "new_ports": new_p, "closed_ports": closed_p,
         "new_findings": [cf[k] for k in sorted(cf.keys() - pf.keys())],
         "gone_findings": [pf[k] for k in sorted(pf.keys() - cf.keys())]}
    d["changed"] = bool(new_c or gone_c or new_p or closed_p
                        or d["new_findings"] or d["gone_findings"])
    if prev.get("partial") or cur.get("partial"):
        # неполный прогон: «ушедшее» может быть просто непроверенным
        d["unreliable"] = ("один из запусков неполный (бюджет сети исчерпан) — "
                           "ушедшие CVE/порты могли не проверяться")
    return d


def headline(entry: dict) -> str:
    """Одна строка результата для человека."""
    if entry.get("status") != "ok":
        return "%s: %s" % (entry.get("status"), entry.get("note") or "без пояснения")
    d = entry.get("diff") or {}
    if d.get("first_run"):
        return ("первый запуск — зафиксировано исходное состояние: CVE %d, "
                "портов %d, находок %d" % (len(entry.get("vulns") or []),
                                           len(entry.get("ports") or []),
                                           len(entry.get("findings") or [])))
    if not d.get("changed"):
        return "изменений нет"
    parts = []
    if d.get("new_cves"):
        parts.append("новые CVE: " + ", ".join(d["new_cves"][:10]))
    if d.get("gone_cves"):
        parts.append("ушедшие CVE: " + ", ".join(d["gone_cves"][:10]))
    if d.get("new_ports"):
        parts.append("новые порты: " + ", ".join(str(p) for p in d["new_ports"][:10]))
    if d.get("closed_ports"):
        parts.append("закрытые порты: " + ", ".join(str(p) for p in d["closed_ports"][:10]))
    if d.get("new_findings"):
        parts.append("новые находки: %d" % len(d["new_findings"]))
    if d.get("gone_findings"):
        parts.append("ушедшие находки: %d" % len(d["gone_findings"]))
    return "; ".join(parts)


def _entry_view(entry: dict) -> dict:
    return {"ts": _iso(entry.get("ts")), "status": entry.get("status"),
            "vulns": entry.get("vulns") or [], "ports": entry.get("ports") or [],
            "cpes_total": entry.get("cpes_total", 0),
            "findings": entry.get("findings") or [],
            "partial": bool(entry.get("partial")),
            "diff": entry.get("diff"),
            "headline": headline(entry),
            "note": entry.get("note")}


def _view(job: dict, exists: bool = False) -> dict:
    hist = job.get("history") or []
    last = hist[-1] if hist else None
    v = {"job_id": job["job_id"], "target": job["target"],
         "every_hours": job["every_hours"], "enabled": bool(job.get("enabled", True)),
         "runs": job.get("runs", 0), "last_run": _iso(job.get("last_run")),
         "last_status": job.get("last_status"),
         "next_run": _iso(job.get("next_run")) if job.get("enabled", True) else None,
         "expires_at": job.get("expires_at")}
    if last:
        v["last_headline"] = headline(last)
    if exists:
        v["exists"] = True
    return v


# --- инструменты -------------------------------------------------------------

def add(tenant, target, every_hours, license_id, expires_at,
        allow_targets=None) -> dict:
    """Создать задание. allow_targets — подтверждённый allowlist подписки
    (передаёт ядро); цель вне его не принимается."""
    tenant = str(tenant or "").strip().lower()
    if not _tenant_ok(tenant):
        return {"ok": False, "note": "tenant: 3–32 символа, [a-z0-9-]"}
    try:
        target = normalize_target(target)
    except ValueError as exc:
        return {"ok": False, "note": str(exc)}
    try:
        hours = int(every_hours if every_hours not in (None, "") else DEFAULT_HOURS)
    except (TypeError, ValueError):
        return {"ok": False, "note": "every_hours: одно из %s" % (INTERVALS,)}
    if hours not in INTERVALS:
        return {"ok": False, "note": "every_hours: одно из %s" % (INTERVALS,)}
    if not license_id or _exp_epoch(expires_at) <= time.time():
        return {"ok": False, "note": "нужна действующая лицензия combat"}
    if not target_in_allow(target, allow_targets):
        return {"ok": False, "reason": "target_not_in_allowlist",
                "note": "цель вне подтверждённого allowlist подписки — сначала "
                        "scope_add_target"}
    now = time.time()
    with _LOCK:
        jobs = [j for j in _all(tenant) if j.get("enabled", True)]
        for j in jobs:
            if j.get("target") == target:
                return {"ok": True, "data": _view(j, exists=True)}
        if len(jobs) >= MAX_JOBS:
            return {"ok": False, "note": "лимит заданий: %d на подписку — "
                    "удалите лишнее (schedule_remove)" % MAX_JOBS}
        job = {"job_id": "sj-" + uuid.uuid4().hex[:10], "tenant": tenant,
               "target": target, "every_hours": hours,
               "license_id": str(license_id), "expires_at": str(expires_at),
               "created": now, "enabled": True, "runs": 0, "last_run": None,
               "next_run": now, "last_status": None, "history": []}
        _write(job)
    _audit(tenant, "schedule_add", True,
                     "%s every=%dh" % (target, hours))
    return {"ok": True, "data": _view(job)}


def remove(tenant, job_id) -> dict:
    tenant = str(tenant or "").strip().lower()
    job_id = str(job_id or "").strip()
    if not _tenant_ok(tenant) or not _JOB_RE.match(job_id):
        return {"ok": False, "note": "нужны tenant и job_id (sj-…)"}
    with _LOCK:
        path = _job_path(tenant, job_id)
        if not os.path.isfile(path):
            return {"ok": False, "note": "задание не найдено"}
        os.unlink(path)
    _audit(tenant, "schedule_remove", True, job_id)
    return {"ok": True, "data": {"job_id": job_id, "removed": True}}


def list_jobs(tenant) -> dict:
    tenant = str(tenant or "").strip().lower()
    if not _tenant_ok(tenant):
        return {"ok": False, "note": "tenant: 3–32 символа, [a-z0-9-]"}
    with _LOCK:
        jobs = sorted(_all(tenant), key=lambda j: (not j.get("enabled", True),
                                                   float(j.get("created") or 0)))
    return {"ok": True, "data": {
        "jobs": [_view(j) for j in jobs], "max_jobs": MAX_JOBS,
        "intervals_hours": list(INTERVALS)}}


def results(tenant, job_id, last=RESULTS_DEFAULT) -> dict:
    tenant = str(tenant or "").strip().lower()
    job_id = str(job_id or "").strip()
    if not _tenant_ok(tenant) or not _JOB_RE.match(job_id):
        return {"ok": False, "note": "нужны tenant и job_id (sj-…)"}
    try:
        n = max(1, min(HISTORY, int(last if last not in (None, "") else RESULTS_DEFAULT)))
    except (TypeError, ValueError):
        n = RESULTS_DEFAULT
    with _LOCK:
        job = _load(tenant, job_id)
    if not job:
        return {"ok": False, "note": "задание не найдено"}
    hist = list(reversed(job.get("history") or []))[:n]
    return {"ok": True, "data": {"job": _view(job),
                                 "results": [_entry_view(e) for e in hist]}}


# --- выполнение --------------------------------------------------------------

def _expired(job: dict, now: float) -> bool:
    return _exp_epoch(job.get("expires_at")) <= now


def purge_expired(now=None) -> int:
    """Задания с истёкшей лицензией удаляются: выполнять их уже нельзя,
    а подписчик с истёкшей лицензией их не увидит."""
    now = time.time() if now is None else now
    n = 0
    with _LOCK:
        for t in _all_tenants():
            for j in _all(t):
                if _expired(j, now):
                    try:
                        os.unlink(_job_path(t, j["job_id"]))
                        n += 1
                    except OSError:
                        pass
    return n


def due(now=None) -> list:
    """Задания, которые пора выполнить (давно ждущие — первыми)."""
    now = time.time() if now is None else now
    out = []
    with _LOCK:
        for t in _all_tenants():
            for j in _all(t):
                if (j.get("enabled", True) and not j.get("running")
                        and not _expired(j, now)
                        and float(j.get("next_run") or 0) <= now):
                    out.append(j)
    out.sort(key=lambda j: (float(j.get("next_run") or 0), j["job_id"]))
    return out


def record(tenant, job_id, status, snapshot=None, note="", now=None) -> dict | None:
    """Итог запуска: снимок и отличие от прошлого успешного запуска; следующий
    запуск — через интервал."""
    now = time.time() if now is None else now
    with _LOCK:
        job = _load(tenant, job_id)
        if not job:
            return None
        entry = {"ts": now, "status": status, "note": str(note or "")[:300]}
        if status == "ok" and snapshot is not None:
            snap = _compact(snapshot)
            prev = next((h for h in reversed(job.get("history") or [])
                         if h.get("status") == "ok"), None)
            entry.update(snap)
            if prev is None:
                entry["diff"] = {"first_run": True, "changed": True}
            else:
                entry["diff"] = diff_snapshots(prev, snap)
        job.setdefault("history", []).append(entry)
        job["history"] = job["history"][-HISTORY:]
        job["last_run"] = now
        job["runs"] = int(job.get("runs") or 0) + 1
        job["last_status"] = status
        job["next_run"] = now + int(job["every_hours"]) * 3600
        job.pop("running", None)
        _write(job)
    return entry


def run_once(run_fn, guard_fn, now=None) -> int:
    """Один такт планировщика: due → guard → run → record.

    Задания выполняются по одному, чтобы фоновые сканы не конкурировали с
    вызовами подписчиков; не более GLOBAL_RUNS_PER_HOUR запусков в час.
    guard_fn(job) → ("run" | "skip" | "drop", причина): drop удаляет задание
    (лицензия отозвана), skip только фиксирует пропуск.
    Возвращает число выполненных запусков."""
    purge_expired(now)
    ran = 0
    for job in due(now):
        tick = time.time()
        with _LOCK:
            recent = [t for t in _hour_runs if tick - t < 3600]
            _hour_runs[:] = recent
            if len(recent) >= GLOBAL_RUNS_PER_HOUR:
                break
            cur = _load(job["tenant"], job["job_id"])
            if (not cur or cur.get("running") or not cur.get("enabled", True)
                    or _expired(cur, tick)):
                continue
            cur["running"] = True
            _write(cur)
        verdict, why = guard_fn(cur)
        if verdict == "drop":
            with _LOCK:
                try:
                    os.unlink(_job_path(cur["tenant"], cur["job_id"]))
                except OSError:
                    pass
            _audit(cur["tenant"], "schedule_drop", True,
                             "%s %s" % (cur["job_id"], why))
            continue
        if verdict != "run":
            record(cur["tenant"], cur["job_id"], "skipped",
                   note=why, now=time.time())
            continue
        with _LOCK:
            _hour_runs.append(time.time())
        try:
            status, snapshot, note = run_fn(cur)
        except Exception as exc:                      # noqa: BLE001
            status, snapshot, note = "error", None, \
                ("%s: %s" % (type(exc).__name__, exc))[:200]
        record(cur["tenant"], cur["job_id"], status, snapshot, note)
        ran += 1
    return ran


def start(run_fn, guard_fn, tick=None):
    """Фоновый поток планировщика (живёт в процессе шлюза)."""
    global _thread
    if _thread is not None and _thread.is_alive():
        return _thread
    tick = int(tick or TICK_SEC)

    def _loop():
        while True:
            time.sleep(tick)
            try:
                run_once(run_fn, guard_fn)
            except Exception:                        # noqa: BLE001
                pass

    _thread = threading.Thread(target=_loop, name="kartech-schedule", daemon=True)
    _thread.start()
    return _thread


if __name__ == "__main__":
    import sys as _sys
    if len(_sys.argv) > 1 and _sys.argv[1] == "list":
        for _t in _all_tenants():
            for _j in sorted(_all(_t), key=lambda j: float(j.get("next_run") or 0)):
                v = _view(_j)
                print(json.dumps({"tenant": _t, **v}, ensure_ascii=False))
    else:
        print("usage: schedule_core.py list")
