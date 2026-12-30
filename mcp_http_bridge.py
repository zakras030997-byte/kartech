#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mcp_http_bridge.py — HTTP-шлюз MCP/REST для подписчиков «Картечь» (R2/R4/R5).

Только stdlib. Слушает ТОЛЬКО eth1 (dmz). Ядро = mcp_server.py (stdio JSON-RPC),
запускается как persistent subprocess. Мост = enforcement:
  - Bearer = base64url(license JSON); verify Ed25519 + срок + revoke (fail-closed)
  - профиль плана фильтрует tools/list и блокирует tools/call вне профиля
  - rate-limit per-token (req/min) + суточная квота
  - аудит каждого вызова -> .artefacts/subscriber_audit.jsonl

Маршруты:
  POST /mcp        JSON-RPC (initialize/tools/list/tools/call/ping;
                   prompts/list, prompts/get и tools/call guide — навигационные
                   тексты mcp_prompts.py под тариф лицензии, до PDP и без цели)
  GET  /health     200 без авторизации (мониторинг)
REST v1 (фаза 2) добавляется отдельными location в nginx -> тот же мост.
"""
from __future__ import annotations
import base64
import collections
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import license_keys  # noqa: E402
sys.path.insert(0, ROOT)
try:
    import order_service  # noqa: E402  — платёжный контур (заказы, промо, партнёры)
except ImportError:       # открытая сборка: платёжного контура нет
    order_service = None

# Маршруты платёжного контура: без него отвечают 404 «billing disabled in this build».
_BILLING_PREFIXES = ("/api/v1/order", "/api/v1/promo", "/api/v1/pricing", "/api/v1/stats",
                     "/api/v1/support", "/api/v1/partner", "/api/v1/c2/artifact/",
                     "/api/v1/internal/orders", "/api/v1/internal/order/",
                     "/api/v1/internal/partners", "/api/v1/internal/payments",
                     "/api/v1/internal/payouts", "/api/v1/internal/pricing",
                     "/api/v1/internal/support", "/api/v1/internal/active-expires")


def _billing_disabled(p: str) -> bool:
    return order_service is None and p.startswith(_BILLING_PREFIXES)

LISTEN_HOST = os.environ.get("KARTECH_LISTEN", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("KARTECH_PORT", "9090"))
INTERNAL_TOKEN = os.environ.get("KARTECH_INTERNAL_TOKEN", "")
PROFILES = os.path.join(ROOT, "mcp", "profiles")
PK_FILE = os.path.join(ROOT, "keys", "license_pk.hex")
REVOKE_FILE = os.path.join(ROOT, "keys", "revoke.json")
AUDIT = os.path.join(ROOT, ".artefacts", "subscriber_audit.jsonl")
PY = sys.executable or "/usr/bin/python3"

def _pubkey():
    return open(PK_FILE).read().strip()


def _revoke():
    if os.path.exists(REVOKE_FILE):
        return json.load(open(REVOKE_FILE))
    return []


def _profile(plan):
    p = os.path.join(PROFILES, plan + ".json")
    if not os.path.exists(p):
        return None
    return json.load(open(p))


def _audit(lic_id, plan, method, tool, ok, note=""):
    os.makedirs(os.path.dirname(AUDIT), exist_ok=True)
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "license_id": lic_id, "plan": plan, "method": method,
           "tool": tool, "ok": ok, "note": note[:160]}
    with open(AUDIT, "a") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


# --- пул воркеров -----------------------------------------------------------
# Один процесс mcp_server.py с общим замком означал: любой долгий вызов
# (скан на две-три минуты) останавливал вызовы всех подписчиков. Теперь
# N процессов, каждый со своим замком; долгие вызовы не занимают последний
# воркер — он остаётся для initialize / tools/list / ping.
_POOL_SIZE = max(1, int(os.environ.get("KARTECH_RPC_POOL", "4")))
_RPC_QUEUE_WAIT = float(os.environ.get("KARTECH_RPC_QUEUE_WAIT", "25"))


class _Worker:
    """Процесс mcp_server.py (stdio) со своим замком: одновременно обрабатывает
    один запрос; состояния между запросами не хранит."""

    __slots__ = ("proc", "lock")

    def __init__(self):
        self.proc = None
        self.lock = threading.Lock()


_workers: list = []                      # создаётся лениво, по первому вызову
_workers_guard = threading.Lock()


def _workers_list() -> list:
    with _workers_guard:
        while len(_workers) < _POOL_SIZE:
            _workers.append(_Worker())
        return list(_workers)


def _ensure_proc(w: _Worker):
    if w.proc is None or w.proc.poll() is not None:
        w.proc = subprocess.Popen(
            [PY, os.path.join(ROOT, "mcp_server.py")],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, cwd=ROOT)
    return w.proc


_RPC_TIMEOUT = int(os.environ.get("KARTECH_RPC_TIMEOUT", "240"))


def _acquire_worker(long_call: bool):
    """Свободный воркер (с взятым замком) или None, если все заняты дольше
    времени ожидания."""
    workers = _workers_list()
    pool = workers[:-1] if (long_call and len(workers) > 1) else workers
    wait = _RPC_QUEUE_WAIT if long_call else min(_RPC_QUEUE_WAIT, 8.0)
    deadline = time.monotonic() + wait
    while True:
        for w in pool:
            if w.lock.acquire(blocking=False):
                return w
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.2)


def _rpc(req):
    """Форвард JSON-RPC в процесс mcp_server.py из пула.

    Страховка зависания: readline с дедлайном; зависший воркер убивается и
    перезапускается, его замок не держится вечно."""
    import select
    w = _acquire_worker(req.get("method") == "tools/call")
    if w is None:
        return {"jsonrpc": "2.0", "id": req.get("id"),
                "error": {"code": -32000,
                          "message": "server busy: все воркеры заняты, "
                                     "повторите вызов позже"}}
    try:
        ch = _ensure_proc(w)
        try:
            ch.stdin.write(json.dumps(req) + "\n")
            ch.stdin.flush()
        except (BrokenPipeError, OSError, ValueError):
            try:
                ch.kill()
            except Exception:
                pass
            w.proc = None
            ch = _ensure_proc(w)
            ch.stdin.write(json.dumps(req) + "\n")
            ch.stdin.flush()
        deadline = time.time() + _RPC_TIMEOUT
        line = ""
        while time.time() < deadline:
            rl, _, _ = select.select([ch.stdout], [], [], 2.0)
            if rl:
                line = ch.stdout.readline()
                break
        if not line:
            try:
                ch.kill()
            except Exception:
                pass
            w.proc = None
            return {"jsonrpc": "2.0", "id": req.get("id"),
                    "error": {"code": -32603,
                              "message": "core timeout: worker restarted, "
                                         "повторите вызов"}}
    finally:
        w.lock.release()
    try:
        return json.loads(line)
    except ValueError:
        return {"jsonrpc": "2.0", "id": req.get("id"),
                "error": {"code": -32603, "message": "core bad json"}}


_RATE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          ".artefacts", "rate_limit.json")
_rate_cache = {"data": None, "loaded_at": 0.0}
# P0-1: per-IP rate limit для публичного REST /api/v1 (без лицензии)
_API_RL_LIMIT = int(os.environ.get("KARTECH_API_RL_LIMIT", "120"))
# За onion-сервисом все посетители приходят с 127.0.0.1 — «лимит на IP» был
# бы общим на весь сайт (120 запросов в минуту на всех). Для таких адресов
# действует общий предохранитель с отдельным потолком.
_API_RL_SHARED = int(os.environ.get("KARTECH_API_RL_SHARED", "600"))
_API_RL_WINDOW = 60
_api_rl = {}          # ip -> [timestamps]
_rl_lock = threading.Lock()


# Адреса, за которыми может стоять много клиентов: loopback, приватные и
# link-local сети, CGNAT, неопределённый (за onion-сервисом и обратным прокси
# все посетители приходят с такого адреса).
_SHARED_CLIENT_NETS = ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12",
                       "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
                       "0.0.0.0/8", "::1/128", "fc00::/7", "fe80::/10", "::/128")


def _is_shared_client_ip(ip) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    for net in _SHARED_CLIENT_NETS:
        n = ipaddress.ip_network(net)
        if n.version == addr.version and addr in n:
            return True
    return False


def _api_rl_limit(ip: str) -> int:
    return _API_RL_SHARED if _is_shared_client_ip(ip) else _API_RL_LIMIT


def _api_rl_ok(ip: str):
    """Публичный REST: 120 req/min на IP (600 — для общих адресов за
    прокси). Возвращает (ok, retry_after)."""
    limit = _api_rl_limit(ip)
    now = time.time()
    with _rl_lock:
        win = [t for t in _api_rl.get(ip, []) if now - t < _API_RL_WINDOW]
        if len(win) >= limit:
            retry = int(_API_RL_WINDOW - (now - win[0])) + 1
            return False, retry
        win.append(now)
        _api_rl[ip] = win[-limit * 2:]
        return True, 0


def _api_rl_headers(ip: str):
    limit = _api_rl_limit(ip)
    with _rl_lock:
        remaining = max(0, limit - len(_api_rl.get(ip, [])))
    return {"X-RateLimit-Limit": str(limit),
            "X-RateLimit-Remaining": str(remaining)}
_rate_dirty = {"ts": 0.0}


def _rate_load():
    """Загрузить счётчики из файла (переживают рестарт сервиса)."""
    now = time.time()
    if _rate_cache["data"] is not None and now - _rate_cache["loaded_at"] < 2:
        return _rate_cache["data"]
    data = {"min": {}, "day": {}, "daymark": {}}
    try:
        if os.path.exists(_RATE_FILE):
            data = json.load(open(_RATE_FILE))
    except Exception:
        pass
    for k in ("min", "day", "daymark"):
        data.setdefault(k, {})
    _rate_cache["data"] = data
    _rate_cache["loaded_at"] = now
    return data


def _rate_save(data):
    # батчинг: запись не чаще раза в 5 сек (защита от частых перезаписей)
    now = time.time()
    if now - _rate_dirty["ts"] < 5:
        _rate_cache["data"] = data
        return
    _rate_dirty["ts"] = now
    try:
        os.makedirs(os.path.dirname(_RATE_FILE), exist_ok=True)
        tmp = _RATE_FILE + ".tmp"
        json.dump(data, open(tmp, "w"))
        os.replace(tmp, _RATE_FILE)
        _rate_cache["data"] = data
        _rate_cache["loaded_at"] = now
    except Exception:
        pass
    _rate_cache["data"] = data
    _rate_cache["loaded_at"] = time.time()


def _rate_ok(lic, target=None):
    """Лимиты тарифа. Счётчики в файле → рестарт сервиса их НЕ обнуляет.

    max_targets: уникальные цели за весь срок лицензии. Считаем по
    хэшу цели (не храним саму цель в файле — приватность).

    Под локом: ThreadingHTTPServer обслуживает подписчиков параллельно, а
    read-modify-write общих словарей без лока терял счётчики (429 приходил
    раньше или позже расчётного номера).
    """
    # команда: все места делят один счётчик (лимиты в лицензии уже умножены
    # на число мест при выпуске); одиночная лицензия считает по license_id
    lid = str(lic.get("team_id") or lic["license_id"])
    lim = lic.get("limits", {})
    rpm = int(lim.get("rate_per_min", 20))
    quota = int(lim.get("daily_quota", 100))
    max_t = int(lim.get("max_targets", 999999))
    with _rl_lock:
        now = time.time()
        data = _rate_load()
        data.setdefault("targets", {})

        # минутное окно
        win = [t for t in data["min"].get(lid, []) if now - t < 60]
        if len(win) >= rpm:
            return False, "rate-limit"

        day = time.strftime("%Y-%m-%d", time.gmtime())
        if data["daymark"].get(lid) != day:
            data["daymark"][lid] = day
            data["day"][lid] = 0
        if int(data["day"].get(lid, 0)) >= quota:
            return False, "daily-quota"

        # max_targets: новая цель?
        if target:
            th = hashlib.sha256(target.encode()).hexdigest()[:16]
            seen_t = data["targets"].setdefault(lid, [])
            if th not in seen_t:
                if len(seen_t) >= max_t:
                    return False, "target-limit (%d/%d)" % (len(seen_t), max_t)
                seen_t.append(th)

        win.append(now)
        data["min"][lid] = win[-max(rpm * 4, 10):]
        data["day"][lid] = int(data["day"].get(lid, 0)) + 1
        _rate_save(data)
        return True, "ok"


def _is_notification(req: dict) -> bool:
    """JSON-RPC уведомление (нет id, в т.ч. notifications/initialized):
    клиент ответа не ждёт, ядро на него молчит."""
    return isinstance(req, dict) and "id" not in req


# Инструменты допуска целей (бывший C2-слой): tenant обязателен и равен
# идентификатору подписчика из initialize.
_TENANT_TOOLS = {"scope_create", "scope_add_target", "scope_status"}


def _own_tenant(lic: dict) -> str:
    """Список целей лицензии: у мест команды общий team_id, у одиночной
    лицензии — её license_id."""
    return str(lic.get("team_id") or lic.get("license_id") or "").strip().lower()


# --- владелец: полный доступ вне тарифов --------------------------------------
# Отдельный токен (не лицензия): KARTECH_OWNER_TOKEN (env) либо файл 0600
# KARTECH_OWNER_TOKEN_FILE. Даёт ВСЕ инструменты (включая приватный контур),
# без лимитов/квот/профиля тарифа; PDP и self_guard остаются. Опасные
# действия приватного контура — только с явным approve (mcp_server.call_tool).
OWNER_MODE = os.environ.get("KARTECH_OWNER_MODE", "combat")   # режим PDP владельца
OWNER_TOKEN_FILE = os.environ.get("KARTECH_OWNER_TOKEN_FILE", "")
_owner_tok_cache = {"mtime": None, "tok": ""}


def _owner_token() -> str:
    env = os.environ.get("KARTECH_OWNER_TOKEN", "")
    if env:
        return env.strip()
    if not OWNER_TOKEN_FILE:
        return ""
    try:
        st = os.stat(OWNER_TOKEN_FILE)
    except OSError:
        return ""
    if _owner_tok_cache["mtime"] != st.st_mtime:
        try:
            with open(OWNER_TOKEN_FILE, encoding="utf-8") as fh:
                _owner_tok_cache["tok"] = fh.read().strip()
            _owner_tok_cache["mtime"] = st.st_mtime
        except OSError:
            return ""
    return _owner_tok_cache["tok"]


def _is_owner(token: str) -> bool:
    tok = _owner_token()
    return bool(tok) and hmac.compare_digest(tok.encode(), token.encode())


_TENANT_TOOLS |= {"schedule_add", "schedule_list", "schedule_remove",
                  "schedule_results"}
# Регулярные перепроверки: контекст лицензии в аргументы подставляет шлюз.
_SCHED_TOOLS = {"schedule_add", "schedule_list", "schedule_remove",
                "schedule_results"}


def _sched_guard(job: dict):
    """Гейты фонового запуска — те же, что для вызова подписчика, и на каждом
    запуске, а не только при создании задания.
    Возвращает ("run" | "skip" | "drop", причина): drop удаляет задание."""
    import schedule_core
    import self_guard
    try:
        import c2_tenant
        targets = c2_tenant.tenant_targets(job.get("tenant") or "")
    except ImportError:                               # открытая сборка — реестр целей
        import targets_store
        targets = [e.get("value") for e in targets_store.list_entries(
            zone=job.get("tenant") or None) if e.get("value")]
    except Exception as exc:                         # noqa: BLE001
        return "skip", "tenant-state: %s" % type(exc).__name__
    if not schedule_core.target_in_allow(job.get("target") or "", targets):
        return "drop", "target_not_in_allowlist"
    if job.get("license_id") in _revoke():
        return "drop", "license-revoked"
    # self_guard.check_args без ctx делегирует в policy_engine.decide
    # (режим совместимости этапа 1: metadata/свои/private); полный
    # контекст планировщика с tenant-проектом — этап 9.
    try:
        ok_t, why = self_guard.check_args(
            {"target": job.get("target") or ""}, tool="vuln_scan", resolve=False)
    except Exception:                                # noqa: BLE001
        return "skip", "self-guard unavailable"
    if not ok_t:
        return "drop", "self-guard: " + why
    return "run", "ok"


def _sched_exec(job: dict):
    """Один фоновый запуск: пассивный vuln_scan напрямую ядром (долгий скан
    не занимает воркеров подписчиков); снимок — из полного отчёта скана.
    Возвращает (status, snapshot, note)."""
    import core
    import schedule_core
    started = time.time()
    res = core.run_tool(schedule_core.SCHEDULED_TOOL,
                        {"target": job["target"], "mode": "passive",
                         "ssh_hop": False, "enrich": False})
    if not res.get("ok"):
        return "error", None, str(res.get("note") or res.get("stderr")
                                  or "скан не выполнен")[:200]
    path = os.path.join(ROOT, "findings", "report_"
                        + job["target"].replace(":", "_") + ".json")
    try:
        # отчёт должен быть именно от этого запуска: старый файл дал бы
        # ложное «изменений нет»
        if os.path.getmtime(path) + 1 < started:
            return "error", None, "отчёт скана не обновлён"
        with open(path, encoding="utf-8") as fh:
            report = json.load(fh)
    except (OSError, ValueError) as exc:
        return "error", None, "отчёт скана не читается: %s" % type(exc).__name__
    return ("ok", schedule_core.snapshot_from_report(report),
            "неполный прогон (бюджет сети)" if report.get("partial") else "")


# --- поддержка: место в очереди по проверенному тарифу ----------------------
_ORDER_ID_RE = __import__("re").compile(r"^ord-[0-9a-f]{12}$")
_PLAN_RANK = {"passive": 0, "bb": 1, "combat": 2}
_PAID_WAITING = ("paid", "review", "approved")   # оплачен, ключ ещё не выпущен


def _license_ok(lic) -> bool:
    if not isinstance(lic, dict):
        return False
    try:
        ok, _reason = license_keys.verify(lic, pubkey_hex=_pubkey(), revoke=_revoke())
    except Exception:                                # noqa: BLE001
        return False
    return bool(ok)


def _support_subscriber(b: dict, auth: str = "") -> dict:
    """Кто обращается в поддержку — по проверке, а не по слову клиента.
    Возвращает словарь {plan, priority, order_id} (часть полей может
    отсутствовать):
      - ключ лицензии (Authorization: Bearer или поле token): подпись, срок
        и список отзыва; тариф — из лицензии;
      - заказ + его секрет (выдаётся один раз при создании): контекст заказа;
        приоритет — только если по заказу выпущен действующий ключ, либо
        standard, когда оплата получена и заказ ждёт активации/ревью.
    Поле plan из запроса не читается: его вписывает сам клиент."""
    import support_tickets as ST
    b = b if isinstance(b, dict) else {}      # тело запроса — данные клиента
    out = {}
    tok = str(b.get("token") or "").strip()
    if not tok and auth.startswith("Bearer "):
        tok = auth[7:].strip()
    if tok:
        try:
            lic = json.loads(base64.urlsafe_b64decode(tok + "=="))
        except Exception:                            # noqa: BLE001
            lic = None
        if _license_ok(lic):
            out = {"plan": lic["plan"],
                   "priority": ST.PRIORITY_OF_PLAN.get(lic["plan"], "free")}
    oid = str(b.get("order_id") or "").strip()
    sec = str(b.get("order_secret") or "")
    if _ORDER_ID_RE.match(oid) and sec:
        o = order_service.get_order(oid)
        if (o and o.get("order_secret")
                and secrets.compare_digest(sec, str(o["order_secret"]))):
            out["order_id"] = oid
            if not out.get("plan"):
                lic = o.get("license")
                if _license_ok(lic):
                    out.update({"plan": lic["plan"],
                                "priority": ST.PRIORITY_OF_PLAN.get(lic["plan"], "free")})
                elif o.get("status") in _PAID_WAITING:
                    out.update({"plan": o.get("plan"), "priority": "standard"})
    return out


def _contact_keys(tg=None, username=None) -> set:
    """Как контакт подписчика может быть записан в заказе."""
    keys = set()
    if tg:
        keys |= {"tg:%s" % tg, str(tg)}
    u = str(username or "").strip().lstrip("@").lower()
    if u:
        keys |= {"@" + u, u, "tg:@" + u, "tg:" + u}
    return keys


def _plan_for_contact(tg=None, username=None):
    """Тариф по Telegram-контакту: активный заказ этого контакта с
    действующим ключом. Идентификатор пользователя приходит от бота по
    внутреннему токену, а не от клиента."""
    keys = _contact_keys(tg, username)
    if not keys:
        return None
    best = None
    for o in order_service.list_orders("active"):
        # контакт клиент вписывает руками («@Other», «@other») — сравниваем
        # без учёта регистра
        contact = str(o.get("contact_id") or "").strip().lower()
        if not o.get("license") or contact not in keys:
            continue
        if _license_ok(o["license"]):
            plan = o["license"]["plan"]
            if best is None or _PLAN_RANK.get(plan, -1) > _PLAN_RANK.get(best, -1):
                best = plan
    return best


def _sched_start():
    """Поток планировщика живёт в процессе шлюза (без отдельного юнита);
    KARTECH_SCHEDULE=0 выключает."""
    if os.environ.get("KARTECH_SCHEDULE", "1") != "1":
        return None
    import schedule_core
    return schedule_core.start(_sched_exec, _sched_guard)

# Секрет браузера для входа в кабинет: login-code возвращает token, poll-login
# обязан прислать тот же token. Живёт в памяти процесса до истечения кода.
_login_secrets: dict = {}
_login_secrets_lock = threading.Lock()

# перебор кодов входа кабинета: глобальный счётчик неудачных попыток
_enter_code_fails: list = []
_enter_code_lock = threading.Lock()


def _remember_login_secret(code: str, secret: str, ttl_sec: int) -> None:
    now = time.time()
    with _login_secrets_lock:
        for k, rec in list(_login_secrets.items()):
            if rec["exp"] < now:
                _login_secrets.pop(k, None)
        _login_secrets[str(code)] = {
            "sha": hashlib.sha256(secret.encode()).hexdigest(),
            "exp": now + max(1, int(ttl_sec))}


def _login_secret_ok(code: str, token) -> bool:
    with _login_secrets_lock:
        rec = _login_secrets.get(str(code))
        if not rec or rec["exp"] < time.time():
            _login_secrets.pop(str(code), None)
            return False
        got = hashlib.sha256(str(token or "").encode()).hexdigest()
        return hmac.compare_digest(rec["sha"], got)


def _tenant_of(args) -> str:
    return str((args or {}).get("tenant", "") or "").strip().lower() \
        if isinstance(args, dict) else ""


def _normalize_target(val: str) -> str:
    """Цель для квоты — хост без схемы, порта и пути: example.com,
    https://example.com/ и http://example.com:8080/app — одна цель. Раньше
    каждая запись формы считалась отдельной, и лимит целей (у бесплатного
    тарифа — одна) уходил за пару вызовов по одному сайту."""
    v = val.strip()
    try:
        host = urllib.parse.urlsplit(v if "://" in v.lower() else "//" + v).hostname
        if host:
            return host.lower().rstrip(".")
    except ValueError:
        pass
    return v.lower()


def _target_of(args) -> "str | None":
    """Цель вызова для квоты max_targets: поля верхнего уровня и finding.host
    (shotgun_check) — цель из словаря находки раньше не учитывалась."""
    if not isinstance(args, dict):
        return None
    for key in ("target", "ip", "url", "host", "base"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return _normalize_target(val)
    finding = args.get("finding")
    if isinstance(finding, dict) and isinstance(finding.get("host"), str) \
            and finding["host"].strip():
        return _normalize_target(finding["host"])
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    _rl_hdr = None   # P0-1: заголовки rate limit для текущего ответа

    def _send(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if code == 200 and self._rl_hdr:
            for k, v in self._rl_hdr.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        n = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(n) or b"{}")

    def _internal_ok(self):
        """Сравнение за постоянное время (защита от timing-атак)."""
        import hmac
        got = self.headers.get("X-Internal-Token", "") or ""
        if not INTERNAL_TOKEN:
            return False
        return hmac.compare_digest(got, INTERNAL_TOKEN)

    def do_GET(self):
        p = self.path.split("?", 1)[0].rstrip("/")
        if _billing_disabled(p):
            self._send(404, {"error": "billing disabled in this build"})
            return
        # P0-1: per-IP rate limit для публичного REST
        if p.startswith("/api/v1") and not p.startswith("/api/v1/internal"):
            ip = self.client_address[0]
            ok_r, retry = _api_rl_ok(ip)
            self._rl_hdr = _api_rl_headers(ip)
            if not ok_r:
                self.send_response(429)
                self.send_header("Content-Type", "application/json")
                self.send_header("Retry-After", str(retry))
                self.send_header("X-RateLimit-Limit", str(_api_rl_limit(ip)))
                self.send_header("X-RateLimit-Remaining", "0")
                self.end_headers()
                self.wfile.write(json.dumps(
                    {"error": "rate limit exceeded, slow down"}).encode())
                return
        if p == "/health":
            self._send(200, {"ok": True, "service": "kartech-mcp-bridge"})
        elif p.startswith("/api/v1/order/"):
            oid = p.split("/")[-1]
            # секрет заказа — из query (?secret=...) или заголовка
            secret = ""
            if "?" in self.path:
                for kv in self.path.split("?", 1)[1].split("&"):
                    if kv.startswith("secret="):
                        secret = urllib.parse.unquote(kv.split("=", 1)[1])
            if not secret:
                secret = self.headers.get("X-Order-Secret", "")
            o = order_service.get_order(oid)
            if not o:
                self._send(404, {"error": "no order"})
                return
            # если субадрес ещё не создан — пробуем создать сейчас
            if o.get("status") in ("created", "awaiting_payment") and not o.get("subaddress"):
                try:
                    o = order_service.ensure_payment_ready(oid)
                except Exception:
                    pass
            v = order_service.public_view(o, secret=secret)
            # реквизиты и QR нужны на странице ожидания оплаты
            if o.get("status") in ("created", "awaiting_payment", "rate_expired"):
                v["payment"] = order_service.payment_details(o)
            self._send(200, v or {"error": "no order"})
        elif p == "/api/v1/internal/orders":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            status = None
            if "?" in self.path:
                q = self.path.split("?", 1)[1]
                for kv in q.split("&"):
                    if kv.startswith("status="):
                        status = kv.split("=", 1)[1]
            self._send(200, {"orders": order_service.list_orders(status)})
        elif p == "/api/v1/internal/partners/tree":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            import partners as PT
            self._send(200, {"tree": PT.tree(), "stats": PT.stats(),
                             "rules": PT.load_rules().get("version")})
        elif p == "/api/v1/internal/partners/report":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            week = None
            if "?" in self.path:
                for kv in self.path.split("?", 1)[1].split("&"):
                    if kv.startswith("week="):
                        week = urllib.parse.unquote(kv.split("=", 1)[1])
            import partners as PT
            self._send(200, PT.report(week))
        elif p == "/api/v1/internal/partners/by-tg":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            tg = 0
            if "?" in self.path:
                for kv in self.path.split("?", 1)[1].split("&"):
                    if kv.startswith("tg="):
                        try:
                            tg = int(kv.split("=", 1)[1])
                        except Exception:
                            pass
            import partners as PT
            self._send(200, {"partner": PT.partner_by_tg(tg)})
        elif p == "/api/v1/partner/session":
            # проверка сессии кабинета → данные партнёра
            tok = self.headers.get("X-Cabinet-Token", "")
            import partners as PT
            code = PT.session_partner(tok)
            if not code:
                self._send(401, {"error": "no session"})
                return
            self._send(200, PT.my_branch(code))
        elif p == "/api/v1/partner/session/dashboard":
            tok = self.headers.get("X-Cabinet-Token", "")
            import partners as PT
            code = PT.session_partner(tok)
            if not code:
                self._send(401, {"error": "no session"})
                return
            weeks = 8
            if "?" in self.path:
                for kv in self.path.split("?", 1)[1].split("&"):
                    if kv.startswith("weeks="):
                        try:
                            weeks = max(1, min(26, int(kv.split("=", 1)[1])))
                        except Exception:
                            pass
            self._send(200, PT.dashboard(code, weeks))
        elif p == "/api/v1/partner/session/weekly":
            tok = self.headers.get("X-Cabinet-Token", "")
            import partners as PT
            code = PT.session_partner(tok)
            if not code:
                self._send(401, {"error": "no session"})
                return
            self._send(200, {"weeks": PT.my_weekly(code)})
        elif p == "/api/v1/partner/session/calc":
            tok = self.headers.get("X-Cabinet-Token", "")
            import partners as PT
            code = PT.session_partner(tok)
            if not code:
                self._send(401, {"error": "no session"})
                return
            own = partners_n = sales_each = 0
            if "?" in self.path:
                for kv in self.path.split("?", 1)[1].split("&"):
                    k, _, v = kv.partition("=")
                    try:
                        v = int(urllib.parse.unquote(v))
                    except Exception:
                        continue
                    if k == "own": own = v
                    elif k == "partners": partners_n = v
                    elif k == "each": sales_each = v
            import order_service as O
            price = int(O.PRICING["bb"]["month"])
            rules = PT.load_rules()
            cm = rules.get("commission") or {}
            by_level = cm.get("by_seller_level") or {}
            me = PT.get_partner(code)
            my_depth = int(me["depth"]) if me else 1

            # мои личные продажи: сколько получаю Я как продавец
            my_spec = by_level.get(str(my_depth)) or []
            my_pct = sum(int(x.get("percent", 0)) for x in my_spec
                         if int(x.get("distance", 0)) == 0)
            own_income = own * price * my_pct // 100

            # приглашённые мной партнёры: их уровень = мой+1,
            # я получаю долю, где distance соответствует моему положению
            sub_depth = my_depth + 1
            sub_spec = by_level.get(str(sub_depth)) or []
            my_share = 0
            for x in sub_spec:
                d = int(x.get("distance", 0))
                if d == 0:
                    continue
                # distance 1 = прямой пригласивший (я),
                # distance 2 = старший ветки (я, если я на уровне 1)
                if d == 1 or (d == 2 and my_depth == 1):
                    my_share += int(x.get("percent", 0))
            down_sales = partners_n * sales_each
            down_income = down_sales * price * my_share // 100

            total = own_income + down_income
            self._send(200, {"projection": {
                "my_level": my_depth,
                "direct_percent": my_pct,
                "downline_percent": my_share,
                "own_sales": own, "own_income_rub": own_income,
                "referred_partners": partners_n,
                "downline_sales": down_sales,
                "downline_income_rub": down_income,
                "total_rub": total,
                "share_of_downline": (round(down_income * 100.0 / total, 1)
                                      if total else 0),
                "price_rub": price,
                "can_invite": int((rules.get("network") or {})
                                  .get("max_children", {}).get(str(my_depth), 0)),
            }, "rules": {
                "version": rules.get("version"),
                "cap_percent": cm.get("cap_percent"),
                "by_level": by_level,
                "min_payout_rub": (rules.get("rules") or {}).get("min_payout_rub"),
                "slots": PT.slots_status(),
            }})
        elif p.startswith("/api/v1/partner/"):
            self._send(403, {"error": "вход по коду отключён, используйте сессию"})
        elif p == "/api/v1/internal/partners/dashboard":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            code = ""
            if "?" in self.path:
                for kv in self.path.split("?", 1)[1].split("&"):
                    if kv.startswith("code="):
                        code = urllib.parse.unquote(kv.split("=", 1)[1])
            import partners as PT
            d = PT.dashboard(code)
            if not d:
                self._send(404, {"error": "no partner"})
            else:
                self._send(200, d)
        elif p == "/api/v1/internal/partners/calc/tree":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            import partner_calc as C, order_service as O
            q = {}
            if "?" in self.path:
                for kv in self.path.split("?", 1)[1].split("&"):
                    k, _, v = kv.partition("=")
                    q[k] = v
            price = int(O.PRICING["bb"]["month"])
            try:
                sales = int(q.get("sales", 10)); depth = int(q.get("depth", 3))
                branch = int(q.get("branch", 2)); price = int(q.get("price", price))
            except Exception:
                self._send(400, {"error": "bad params"}); return
            self._send(200, C.simulate_tree(sales, price, depth, branch))
        elif p == "/api/v1/internal/partners/calc/rules":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            import partner_calc as C
            self._send(200, C.rules_summary())
        elif p == "/api/v1/internal/support/list":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            import support_tickets as ST
            items = [ST.summary(t) for t in ST.list_open()]
            self._send(200, {"tickets": items})
        elif p.startswith("/api/v1/c2/artifact/"):
            # одноразовая выдача пакета артефакта (human-gate уже пройден)
            token = p.rsplit("/", 1)[-1]
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                return self._send(401, {"error": "missing bearer"})
            try:
                lic = json.loads(base64.urlsafe_b64decode(
                    auth[7:].strip() + "=="))
            except Exception:
                return self._send(401, {"error": "bad token"})
            ok, reason = license_keys.verify(lic, pubkey_hex=_pubkey(),
                                             revoke=_revoke())
            if not ok:
                return self._send(403, {"error": reason})
            import c2_tenant
            r = c2_tenant.redeem_artifact_link(token,
                                               lic.get("license_id", ""))
            if not r.get("ok"):
                _audit(lic.get("license_id", "?"),
                       lic.get("plan", "?"), "artifact_redeem", "-",
                       False, r.get("note", ""))
                return self._send(403, {"error": r.get("note", "отказ")})
            path = r["path"]
            with open(path, "rb") as fh:
                data = fh.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/gzip")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Artifact-SHA256", r.get("sha256", ""))
            self.send_header("Content-Disposition",
                             f'attachment; filename="{r.get("kind", "artifact")}.tar.gz"')
            self.end_headers()
            self.wfile.write(data)
            return
        elif p == "/api/v1/stats":
            # публичная статистика базы уязвимостей (для лендинга)
            try:
                import sqlite3 as _sq
                _db = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   "findings", "cve_db.sqlite")
                c = _sq.connect(f"file:{_db}?mode=ro", uri=True)
                total = c.execute("SELECT COUNT(*) FROM cve_cards").fetchone()[0]
                kev = c.execute("SELECT COUNT(*) FROM cve_cards WHERE kev=1").fetchone()[0]
                poc = c.execute("SELECT COUNT(*) FROM cve_cards WHERE poc=1").fetchone()[0]
                fresh = c.execute("SELECT MAX(published) FROM cve_cards").fetchone()[0]
                c.close()
                self._send(200, {"cve_total": total, "kev": kev,
                                 "poc": poc, "latest_published": fresh})
            except Exception as e:
                self._send(200, {"cve_total": None, "error": str(e)[:80]})
            return
        elif p == "/api/v1/pricing":
            # публичная сетка цен + живые курсы (для лендинга)
            try:
                import pricing_admin as PA, rates as RT
                d = PA.get_full()
                r = RT.current()
                self._send(200, {
                    "pricing": d["pricing"],
                    "terms": d["terms"],
                    "version": d.get("version"),
                    "updated_at": d.get("updated_at"),
                    # команда: цена = base × (1 + factor × (мест − 1))
                    "team_seat_factor": float(d.get("team_seat_factor",
                                                    order_service.seat_factor())),
                    "max_seats": order_service.MAX_SEATS,
                    "rates": {
                        "rub_per_xmr": r["rub_per_xmr"],
                        "rub_per_usdt": r["rub_per_usdt"],
                        "xmr_usd": r.get("xmr_usd"),
                        "live": r.get("live", False),
                        "fetched_at": r.get("fetched_at"),
                    },
                })
            except Exception as e:
                self._send(500, {"error": str(e)[:120]})
        elif p == "/api/v1/promo":
            # проверка промокода до заказа: процент и тарифы (для пересчёта цены)
            args = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            code = str((args.get("code") or [""])[0]).strip().upper()
            plan = str((args.get("plan") or [""])[0]).strip()
            rec, why = order_service.promo_check(code, plan) if code else (None, "укажите code")
            if rec is None:
                self._send(404, {"error": why})
            else:
                self._send(200, order_service.promo_public(rec, code))
        elif p == "/api/v1/internal/pricing":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            import pricing_admin as PA
            self._send(200, PA.get_full())
        elif p.startswith("/api/v1/support/"):
            # /api/v1/support/<ticket_id>  — клиент читает свой тикет
            tid = p.split("/")[-1]
            import support_tickets as ST
            t = ST.get(tid)
            if not t:
                self._send(404, {"error": "no ticket"})
            else:
                # отдаём только переписку и статус, без служебных полей
                self._send(200, {
                    "ticket_id": t["ticket_id"],
                    "status": t["status"],
                    "created_at": t["created_at"],
                    "updated_at": t["updated_at"],
                    "order_id": t.get("order_id"),
                    "messages": t.get("messages", []),
                })
        elif p == "/api/v1/internal/payments":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            limit, status = 50, None
            if "?" in self.path:
                for kv in self.path.split("?", 1)[1].split("&"):
                    if kv.startswith("limit="):
                        try:
                            limit = int(kv.split("=", 1)[1])
                        except Exception:
                            pass
                    elif kv.startswith("status="):
                        status = urllib.parse.unquote(kv.split("=", 1)[1])
            import payment_events as PEV
            self._send(200, {"events": PEV.list_events(limit=limit, status=status)})
        elif p == "/api/v1/internal/active-expires":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            contact = ""
            if "?" in self.path:
                for kv in self.path.split("?", 1)[1].split("&"):
                    if kv.startswith("contact="):
                        contact = urllib.parse.unquote(kv.split("=", 1)[1])
            self._send(200, {"expires_at": order_service.latest_active_expires(contact)})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        p = self.path.split("?", 1)[0].rstrip("/")
        if _billing_disabled(p):
            self._send(404, {"error": "billing disabled in this build"})
            return
        if p.startswith("/api/v1") and not p.startswith("/api/v1/internal"):
            ip = self.client_address[0]
            ok_r, retry = _api_rl_ok(ip)
            self._rl_hdr = _api_rl_headers(ip)
            if not ok_r:
                self.send_response(429)
                self.send_header("Content-Type", "application/json")
                self.send_header("Retry-After", str(retry))
                self.send_header("X-RateLimit-Limit", str(_api_rl_limit(ip)))
                self.send_header("X-RateLimit-Remaining", "0")
                self.end_headers()
                self.wfile.write(json.dumps(
                    {"error": "rate limit exceeded, slow down"}).encode())
                return
        if p == "/mcp":
            return self._handle_mcp()
        if p == "/api/v1/order":
            try:
                b = self._read_json()
                # P1-11: реальный IP клиента (ставит nginx лендинга X-Real-IP)
                rip = self.headers.get("X-Real-IP") or self.client_address[0]
                o = order_service.create_order(b["plan"], b["term"], b["contact"],
                                              b.get("method", "xmr"),
                                              ref=b.get("ref"), ip=rip,
                                              declaration=b.get("declaration"),
                                              seats=b.get("seats"),
                                              promo=b.get("promo"))
                # реквизиты готовим сразу: клиент не должен видеть пустую страницу
                try:
                    o = order_service.ensure_payment_ready(o["order_id"])
                except Exception as e:
                    print("[bridge] ensure_payment_ready:", str(e)[:80], flush=True)
                v = order_service.public_view(o, revealed=True)
                # секрет заказа выдаётся ОДИН РАЗ — при создании
                v["order_secret"] = o.get("order_secret")
                v["payment"] = order_service.payment_details(o)
                self._send(200, v)
            except order_service.RateLimited as e:
                self._send(429, {"error": str(e)})
            except (ValueError, KeyError) as e:
                self._send(400, {"error": str(e)})
            return
        if p == "/api/v1/admin/revoke":
            # P1-13: документированный путь отзыва лицензии (владелец/саппорт).
            # Требует X-Internal-Token; клиентский путь — тикет поддержки.
            # fail-closed: пустой KARTECH_INTERNAL_TOKEN раньше открывал путь без проверки
            if not self._internal_ok():
                self._send(403, {"error": "forbidden"})
                return
            try:
                b = self._read_json()
                lid = str(b.get("license_id") or "").strip()
                if not lid.startswith("kt-"):
                    self._send(400, {"error": "нужен license_id (kt-...)"})
                    return
                rev = _revoke()
                if lid not in rev:
                    rev.append(lid)
                    os.makedirs(os.path.dirname(REVOKE_FILE), exist_ok=True)
                    tmp = REVOKE_FILE + ".tmp"
                    with open(tmp, "w") as fh:
                        json.dump(rev, fh)
                    os.replace(tmp, REVOKE_FILE)
                _audit(lid, "-", "admin-revoke", "-", True, "revoked")
                self._send(200, {"ok": True, "license_id": lid,
                                 "status": "revoked",
                                 "note": "MCP auth теперь отвечает 403 revoked"})
            except (ValueError, KeyError) as e:
                self._send(400, {"error": str(e)})
            return
        if p == "/api/v1/free":
            try:
                b = self._read_json()
                # P0-2: bb бесплатен только в demo-режиме — ставим его по
                # умолчанию (pricing.bb.demo=0 обещает демо 7 дней)
                if b.get("plan") == "bb" and "demo" not in b:
                    b["demo"] = True
                hub = os.environ.get("KARTECH_HUB_URL", "")
                if hub:
                    # подпись только на хабе (privkey в LUKS); WS секретов не хранит
                    req = urllib.request.Request(hub.rstrip("/") + "/issue-free",
                                                 data=json.dumps(b).encode(), method="POST")
                    req.add_header("Content-Type", "application/json")
                    req.add_header("X-Internal-Token", INTERNAL_TOKEN)
                    with urllib.request.urlopen(req, timeout=60) as rr:
                        self._send(200, json.loads(rr.read()))
                else:
                    self._send(503, {"error": "hub not deployed: free/demo issuance requires the payment hub (privkey in LUKS). Set KARTECH_HUB_URL."})
            except (ValueError, KeyError) as e:
                self._send(400, {"error": str(e)})
            except urllib.error.HTTPError as e:
                try:
                    self._send(e.code, json.loads(e.read()))
                except Exception:
                    self._send(e.code, {"error": "hub rejected"})
            except Exception as e:
                self._send(502, {"error": "hub unreachable: " + str(e)[:120]})
            return
        if p == "/api/v1/support":
            try:
                b = self._read_json()
                import support_tickets as ST
                sub = _support_subscriber(b, self.headers.get("Authorization", ""))
                t = ST.create(b.get("message"), sub.get("order_id"),
                              sub.get("plan"), b.get("method"),
                              priority=sub.get("priority"))
                self._send(200, {"ticket_id": t["ticket_id"],
                                 "status": t["status"],
                                 "priority": t["priority"],
                                 "created_at": t["created_at"]})
            except (ValueError, KeyError) as e:
                self._send(400, {"error": str(e)})
            return
        if p.startswith("/api/v1/support/"):
            # /api/v1/support/<ticket_id>/reply  — доп. сообщение клиента
            parts = p.split("/")
            if len(parts) >= 6 and parts[5] == "reply":
                try:
                    b = self._read_json()
                    import support_tickets as ST
                    t = ST.client_message(parts[4], b.get("message"))
                    self._send(200, {"ticket_id": t["ticket_id"],
                                     "status": t["status"]})
                except (ValueError, KeyError) as e:
                    self._send(400, {"error": str(e)})
                return
        if p == "/api/v1/internal/partners/make-invite":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            n = int(self.headers.get("Content-Length", 0))
            b = json.loads(self.rfile.read(n) or b"{}")
            try:
                import partners as PT
                p = PT.partner_by_tg(int(b.get("tg_user_id") or 0))
                if not p or p.get("status") not in ("active", "owner"):
                    self._send(403, {"error": "активный партнёр не найден"})
                    return
                res = PT.make_invite(p["code"],
                                     ttl_days=int(b.get("ttl_days", 7)),
                                     note=b.get("note") or "через бота")
                self._send(200, {"ok": True, "invite_code": res["code"],
                                 "expires_at": res.get("expires_at"),
                                 "parent_code": res.get("parent_code")})
            except Exception as e:
                self._send(400, {"error": str(e)[:120]})
            return
        if p == "/api/v1/internal/partners/create":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            try:
                b = self._read_json()
                import partners as PT
                pr = PT.create_partner(b.get("name"), b.get("parent_code"),
                                       b.get("tg_contact"), b.get("notes"))
                self._send(200, pr)
            except (ValueError, KeyError) as e:
                self._send(400, {"error": str(e)})
            return
        if p == "/api/v1/internal/partners/status":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            try:
                b = self._read_json()
                import partners as PT
                self._send(200, PT.set_status(b["code"], b["status"]))
            except (ValueError, KeyError) as e:
                self._send(400, {"error": str(e)})
            return
        if p == "/api/v1/internal/payouts/mark-paid":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            try:
                b = self._read_json()
                import partners as PT
                self._send(200, PT.mark_paid(b["partner_code"], b["week"],
                                             b.get("method"), b.get("txid")))
            except (ValueError, KeyError) as e:
                self._send(400, {"error": str(e)})
            return
        if p == "/api/v1/internal/payouts/void":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            try:
                b = self._read_json()
                import partners as PT
                self._send(200, PT.void_order(b["order_id"], b.get("reason", "refund")))
            except (ValueError, KeyError) as e:
                self._send(400, {"error": str(e)})
            return
        if p == "/api/v1/internal/pricing/set":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            try:
                b = self._read_json()
                import pricing_admin as PA
                if "team_seat_factor" in b:
                    r = PA.update_seat_factor(b["team_seat_factor"])
                elif "changes" in b:
                    r = PA.update_bulk(b["changes"])
                else:
                    r = PA.update_price(b["plan"], b["term"], int(b["rub"]))
                r["updated_by"] = b.get("by", "admin")
                self._send(200, r)
            except (ValueError, KeyError) as e:
                self._send(400, {"error": str(e)})
            return
        if p == "/api/v1/internal/pricing/reset":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            import pricing_admin as PA
            self._send(200, PA.reset_defaults())
            return
        if p == "/api/v1/partner/enter-code":
            # вход по коду из бота: страница погашает код, сессия выдаётся
            # партнёру, к которому код выпущен. Код приходит только в личный
            # чат из бота, поэтому другим пользователям он недоступен.
            try:
                body = self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}"
                req = json.loads(body)
                now = time.time()
                with _enter_code_lock:
                    while _enter_code_fails and now - _enter_code_fails[0] > 600:
                        _enter_code_fails.pop(0)
                    if len(_enter_code_fails) >= 60:
                        self._send(429, {"error": "слишком много попыток, попробуйте позже"})
                        return
                import partners as PT
                try:
                    r = PT.use_login_code(req.get("code", ""))
                except Exception:
                    with _enter_code_lock:
                        _enter_code_fails.append(now)
                    # одна формулировка для «не найден»/«истёк»/«использован»:
                    # не подсказываем переборщику, какая из причин верна
                    self._send(400, {"error": "код не принят"})
                    return
                s2 = PT.make_session(r["partner_code"], r["tg_user_id"])
                self._send(200, {"status": "ok", "session": s2["token"],
                                 "expires_at": s2["expires_at"],
                                 "partner_code": r["partner_code"]})
            except Exception as e:
                self._send(400, {"error": str(e)[:100]})
            return
        if p == "/api/v1/partner/login-code":
            # страница кабинета просит код для подтверждения через Telegram.
            # Публичный эндпоинт НЕ принимает partner_code/tg_user_id из запроса:
            # код партнёра публичен (это ref в реферальных ссылках), и привязка
            # кода входа к чужому партнёру позволяла перехватить его кабинет.
            # Партнёр определяется по Telegram того, кто подтвердил код в боте.
            try:
                import partners as PT
                n = int(self.headers.get("Content-Length", 0))
                if n:
                    self.rfile.read(n)
                lc = PT.make_login_code()
                # секрет браузера: его же страница обязана прислать в poll-login
                secret = secrets.token_urlsafe(24)
                _remember_login_secret(lc["code"], secret,
                                       int(lc.get("ttl_sec", 300)))
                self._send(200, {"code": lc["code"],
                                 "ttl_sec": lc.get("ttl_sec"),
                                 "token": secret})
            except Exception as e:
                self._send(400, {"error": str(e)[:100]})
            return
        if p == "/api/v1/partner/poll-login":
            # страница опрашивает: подтверждён ли код и дать сессию
            try:
                body = self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}"
                req = json.loads(body)
                import partners as PT
                tok = req.get("token")
                code = req.get("code", "").strip().upper()
                # сессию получает только тот, кто заказывал код: без сверки
                # токена чужой /login КОД в боте отдавал кабинет инициатору
                if not tok or not _login_secret_ok(code, tok):
                    self._send(403, {"error": "no session"})
                    return
                c = PT._conn()
                try:
                    row = c.execute("SELECT * FROM login_codes WHERE code=?",
                                    (code,)).fetchone()
                finally:
                    c.close()
                if not row:
                    self._send(404, {"error": "no code"})
                    return
                if not row["used_at"]:
                    self._send(200, {"status": "waiting"})
                    return
                pcode = row["partner_code"]
                if not pcode and row["tg_user_id"]:
                    # код подтверждён ботом: ищем партнёра по Telegram
                    p = PT.partner_by_tg(row["tg_user_id"])
                    pcode = p["code"] if p else None
                if not pcode:
                    # последняя попытка: был ли код создан с привязкой
                    # и подтвердён — партнёр может быть root/owner
                    self._send(200, {"status": "unbound",
                                     "tg_user_id": row["tg_user_id"],
                                     "note": "Telegram не привязан к партнёру. "
                                             "Обратитесь к администратору."})
                    return
                s2 = PT.make_session(pcode, row["tg_user_id"])
                self._send(200, {"status": "ok", "session": s2["token"],
                                 "expires_at": s2["expires_at"],
                                 "partner_code": pcode})
            except Exception as e:
                self._send(400, {"error": str(e)[:100]})
            return
        if p == "/api/v1/partner/logout":
            try:
                tok = self.headers.get("X-Cabinet-Token", "")
                import partners as PT
                PT.drop_session(tok)
                self._send(200, {"ok": True})
            except Exception as e:
                self._send(400, {"error": str(e)[:100]})
            return
        if p == "/api/v1/internal/support/from-telegram":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            try:
                b = self._read_json()
                import support_tickets as ST
                # тикет от Telegram-клиента: ищем существующий открытый
                tg = b.get("tg_user_id")
                # тариф — по активному заказу с этим Telegram-контактом
                plan = _plan_for_contact(tg, b.get("username"))
                priority = ST.PRIORITY_OF_PLAN.get(plan) if plan else None
                existing = None
                for t in ST.list_open(limit=200):
                    if str(t.get("tg_user_id") or "") == str(tg):
                        existing = t
                        break
                if existing:
                    t = ST.client_message(existing["ticket_id"], b.get("message"))
                    if priority:
                        ST.set_priority(t["ticket_id"], priority, plan)
                else:
                    t = ST.create(b.get("message"),
                                  order_id=None,
                                  plan=plan, method=None,
                                  tg_user_id=tg,
                                  tg_username=b.get("username"),
                                  tg_name=b.get("name"),
                                  priority=priority)
                self._send(200, {"ok": True, "ticket_id": t["ticket_id"],
                                 "status": t["status"]})
            except Exception as e:
                self._send(400, {"ok": False, "error": str(e)[:120]})
            return
        if p == "/api/v1/internal/partners/claim":
            # партнёр подключается по коду-приглашению (свободный слот)
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            try:
                b = self._read_json()
                import partners as PT
                r = PT.claim_invite(b.get("code"), b.get("tg_user_id"),
                                    b.get("username"), b.get("name"))
                self._send(200, r)
            except ValueError as e:
                self._send(400, {"ok": False, "error": str(e)})
            except Exception as e:
                self._send(400, {"ok": False, "error": str(e)[:120]})
            return
        if p == "/api/v1/internal/partners/create":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            n = int(self.headers.get("Content-Length", 0))
            b = json.loads(self.rfile.read(n) or b"{}")
            try:
                import partners as PT
                res = PT.create_partner(
                    name=b.get("name") or "партнёр",
                    tg_contact=b.get("tg_contact"),
                    tg_user_id=b.get("tg_user_id"),
                    notes=b.get("notes"))
                self._send(200, {"ok": True, "code": res.get("code"),
                                 "depth": res.get("depth"),
                                 "invite_code": res.get("invite_code")})
            except Exception as e:
                self._send(400, {"error": str(e)[:120]})
            return
        if p == "/api/v1/internal/partners/login-confirm":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            try:
                b = self._read_json()
                import partners as PT
                r = PT.confirm_login_code(b.get("code"), b.get("tg_user_id"))
                out = {"ok": True}
                out.update(r)
                self._send(200, out)
            except ValueError as e:
                self._send(400, {"ok": False, "error": str(e)})
            except Exception as e:
                self._send(400, {"ok": False, "error": str(e)[:100]})
            return
        if p == "/api/v1/internal/support/reply":
            # ответ оператора (internal)
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            try:
                b = self._read_json()
                import support_tickets as ST
                t = ST.reply(b["ticket_id"], b["message"])
                self._send(200, {"ok": True, "status": t["status"]})
            except (ValueError, KeyError) as e:
                self._send(400, {"error": str(e)})
            return
        if p == "/api/v1/internal/payments/bind":
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            try:
                b = self._read_json()
                import payment_events as PEV
                ev, why = PEV.bind_to_order(b["event_id"], b["order_id"])
                if not ev:
                    self._send(404, {"error": why})
                else:
                    self._send(200, {"ok": True, "event": ev})
            except (ValueError, KeyError) as e:
                self._send(400, {"error": str(e)})
            return
        if p.startswith("/api/v1/internal/order/"):
            if not self._internal_ok():
                self._send(403, {"error": "internal auth"})
                return
            parts = p.split("/")
            oid = parts[5]
            action = parts[6] if len(parts) > 6 else ""
            try:
                b = self._read_json()
                if action == "subaddress":
                    o = order_service.set_subaddress(oid, b["subaddress"], b["index"])
                elif action == "paid":
                    o = order_service.mark_paid(oid, b["paid_at"], b["txid"], b.get("confirmations", 0))
                elif action == "rate-expired":
                    o = order_service.mark_rate_expired(oid)
                elif action == "activate":
                    o = order_service.activate_order(oid, b["license"], b["paid_at"], b["txid"],
                                                     b.get("confirmations", 0),
                                                     seat_licenses=b.get("seat_licenses"))
                elif action == "review":
                    # combat: оплата получена, заказ ждёт ревью владельца
                    o = order_service.mark_review(oid)
                elif action == "approve":
                    o = order_service.approve_order(oid)
                elif action == "decline":
                    o = order_service.decline_order(oid, str(b.get("reason") or ""))
                else:
                    self._send(404, {"error": "bad action"})
                    return
                self._send(200, {"ok": True, "status": o["status"]})
            except (ValueError, KeyError) as e:
                self._send(400, {"error": str(e)})
            return
        self._send(404, {"error": "not found"})

    def _handle_mcp(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            self._send(401, {"error": "missing bearer"})
            return
        token = auth[7:].strip()
        owner = _is_owner(token)
        if owner:
            # владелец: полный доступ вне тарифов — без лицензии, профиля и лимитов
            lic = {"license_id": "owner", "plan": "owner",
                   "expires_at": None, "limits": {}}
            plan = "owner"
            prof = {"name": "owner", "mode": OWNER_MODE}
            allowed = None
        else:
            try:
                lic = json.loads(base64.urlsafe_b64decode(token + "=="))
            except Exception:
                self._send(401, {"error": "bad token"})
                return
            ok, reason = license_keys.verify(lic, pubkey_hex=_pubkey(), revoke=_revoke())
            if not ok:
                _audit(lic.get("license_id", "?"), lic.get("plan", "?"),
                       "auth", "-", False, reason)
                self._send(403, {"error": reason})
                return
            plan = lic["plan"]
            prof = _profile(plan)
            if prof is None:
                self._send(403, {"error": "no profile"})
                return
            allowed = set(prof["tools_allowed"])
        # прочитать тело ОДИН раз (и для max_targets, и для обработки)
        n = int(self.headers.get("Content-Length", 0))
        try:
            raw = self.rfile.read(n) if n > 0 else b"{}"
            req = json.loads(raw or b"{}")
        except Exception:
            self._send(400, {"error": "bad json"})
            return
        if not isinstance(req, dict):
            self._send(400, {"error": "bad json"})
            return
        # конверт шлюза: клиентские _kt*-поля стираются (иначе подписчик мог бы
        # подставить _kt_owner); owner-метку ставит только шлюз после авторизации
        for _k in [k for k in list(req) if isinstance(k, str) and k.startswith("_kt")]:
            del req[_k]
        if owner:
            req["_kt_owner"] = True
            req["_kt_mode"] = OWNER_MODE
        method = req.get("method", "")
        params = req.get("params") or {}
        if not isinstance(params, dict):
            self._send(400, {"error": "bad params"})
            return
        tool = params.get("name", "") if method == "tools/call" else ""
        _args = (params.get("arguments") or {}) if method == "tools/call" else {}
        if not isinstance(_args, dict):
            self._send(400, {"error": "bad arguments"})
            return
        # уведомление (notifications/initialized и др.): ответа не ждут.
        # stdio-ядро на них молчит; раньше _rpc ждал строку до таймаута под
        # глобальным локом — каждое подключение стандартного MCP-клиента
        # останавливало вызовы всех подписчиков
        if _is_notification(req):
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        # цель для max_targets: регистрируется ТОЛЬКО после self_guard
        # (отклонённый вызов не расходует лимит целей лицензии)
        _target = _target_of(_args)

        # --- промты и ориентиры (MCP prompts) ---
        if method in ("prompts/list", "prompts/get"):
            import mcp_prompts as MP
            try:
                # владельцу — надмножество (combat) с приватным контуром
                if method == "prompts/list":
                    res = {"prompts": MP.prompts_list("combat" if owner else plan)}
                else:
                    res = MP.prompt_get(params.get("name", ""),
                                        "combat" if owner else plan,
                                        params.get("arguments") or {},
                                        owner=owner)
                self._send(200, {"jsonrpc": "2.0", "id": req.get("id"),
                                 "result": res})
            except Exception as e:
                self._send(200, {"jsonrpc": "2.0", "id": req.get("id"),
                                 "error": {"code": -32602,
                                           "message": str(e)[:200]}})
            _audit(lic["license_id"], plan, method, params.get("name", ""), True, "")
            return

        if method == "tools/call" and allowed is not None and tool not in allowed:
            _audit(lic["license_id"], plan, method, tool, False, "out-of-profile")
            self._send(200, {"jsonrpc": "2.0", "id": req.get("id"),
                             "error": {"code": -32601,
                                       "message": f"tool '{tool}' not in plan '{plan}'"}})
            return

        # --- guide: навигационный промт как инструмент (для клиентов без
        # prompts/get). Тот же текст, что prompts/get, под тариф лицензии:
        # без цели, без сети и без состояния — отдаётся до PDP, как и prompts/*.
        if tool == "guide":
            import mcp_prompts as MP
            try:
                _text = MP.guide_text(_args.get("topic") or "start_here",
                                      "combat" if owner else plan, owner=owner)
                resp = {"jsonrpc": "2.0", "id": req.get("id"),
                        "result": {"content": [{"type": "text", "text": _text}]}}
            except Exception as e:  # noqa: BLE001 — понятный ответ клиенту
                resp = {"jsonrpc": "2.0", "id": req.get("id"),
                        "error": {"code": -32602,
                                  "message": str(e).strip("'\"")[:200]}}
            _audit(lic["license_id"], plan, method, tool,
                   "error" not in resp, "" if "error" not in resp else "unknown topic")
            self._send(200, resp)
            return

        # --- tenant: идентификатор списка целей подписчика. Равен license_id, а у
        # --- мест одного командного заказа — общему team_id (исключения: c2_health,
        # --- c2_artifact_manifest). В остальных инструментах с аргументом tenant
        # --- (shotgun_check: allowlist тенанта) он необязателен, но если указан —
        # --- только свой: иначе чужим license_id можно было использовать чужой allowlist.
        # --- Свой tenant агент получает в ответе initialize.
        if method == "tools/call":
            t_req = _tenant_of(_args)
            c2_needs_tenant = ((tool.startswith("c2_") and
                                tool not in ("c2_health", "c2_artifact_manifest"))
                               or tool in _TENANT_TOOLS)
            own_tenant = _own_tenant(lic)
            if c2_needs_tenant and not t_req:
                _audit(lic["license_id"], plan, method, tool, False,
                       "tenant-required")
                self._send(200, {"jsonrpc": "2.0", "id": req.get("id"),
                                 "error": {"code": -32602,
                                           "message": "укажите tenant (= %s из ответа "
                                                      "initialize)" % own_tenant}})
                return
            if t_req and t_req != own_tenant:
                _audit(lic["license_id"], plan, method, tool, False,
                       "tenant-mismatch")
                self._send(200, {"jsonrpc": "2.0", "id": req.get("id"),
                                 "error": {"code": -32602,
                                           "message": "tenant не принадлежит этой лицензии"}})
                return

        # --- самозащита: единый PDP + второй слой self_guard ---
        if method == "tools/call":
            try:
                import policy_engine
                import self_guard
                # для инструментов, реально ходящих по сети, включаем резолв
                # (probe_http тоже: имя, резолвящееся в 127.0.0.1 или нашу
                # подсеть, иначе проходило мимо проверки IP-литерала)
                net_tools = {"vuln_scan", "recon_internetdb", "recon_oas",
                             "recon_sourcemaps", "shotgun_check", "window_detect",
                             "cve_intel", "probe_http"}
                _pdp_ctx = policy_engine.Context(
                    mode=str(prof.get("mode") or plan),
                    profile=prof,
                    license={"license_id": lic.get("license_id"),
                             "plan": plan,
                             "expires_at": lic.get("expires_at"),
                             "limits": lic.get("limits")},
                    source="mcp_http",
                    tenant=_own_tenant(lic))
                try:
                    _decision = policy_engine.decide(
                        tool, _args, _pdp_ctx, resolve=(tool in net_tools))
                except Exception as _exc:  # noqa: BLE001
                    why = "PDP недоступен (fail-closed): " + str(_exc)[:120]
                    _audit(lic["license_id"], plan, method, tool, False,
                           "PDP: " + why)
                    self._send(200, {"jsonrpc": "2.0", "id": req.get("id"),
                                     "error": {"code": -32603,
                                               "message": "защита недоступна, вызов отклонён"}})
                    return
                if not _decision.allow:
                    _audit(lic["license_id"], plan, method, tool, False,
                           "PDP: " + _decision.code + ": " + _decision.reason)
                    self._send(200, {"jsonrpc": "2.0", "id": req.get("id"),
                                     "error": {"code": -32602,
                                               "message": "цель запрещена: "
                                                          + _decision.reason}})
                    return
                ok_t, why = self_guard.check_args(
                    _args, tool=tool,
                    resolve=(tool in net_tools))
                if not ok_t:
                    self_guard.audit_denial(tool, json.dumps(
                        _args, ensure_ascii=False)[:200], why)
                    _audit(lic["license_id"], plan, method, tool, False,
                           "self-guard: " + why)
                    self._send(200, {"jsonrpc": "2.0", "id": req.get("id"),
                                     "error": {"code": -32602,
                                               "message": "цель запрещена: " + why}})
                    return
            except ImportError:
                # fail-closed: без модуля защиты вызовы запрещены
                _audit(lic["license_id"], plan, method, tool, False,
                       "self_guard unavailable (fail-closed)")
                self._send(200, {"jsonrpc": "2.0", "id": req.get("id"),
                                 "error": {"code": -32603,
                                           "message": "защита недоступна, вызов отклонён"}})
                return

        # тарифная граница (защита в глубину): bb — check-only по удару
        if tool == "shotgun_check" and plan == "bb":
            _args["_check_only"] = True
        # регулярные перепроверки: контекст лицензии ставит шлюз и
        # перезаписывает — клиент не может подставить чужую лицензию
        if tool in _SCHED_TOOLS:
            _args["_license"] = {"license_id": lic["license_id"], "plan": plan,
                                 "expires_at": lic.get("expires_at")}
        # лимиты тарифа (владельцу — без лимитов); цель регистрируется только для прошедших guard
        rok, rreason = (True, "owner") if owner else _rate_ok(lic, _target)
        if not rok:
            _audit(lic["license_id"], plan, "rate", "-", False, rreason)
            self._send(429, {"error": rreason})
            return

        resp = _rpc(req)

        # --- initialize: отдаём ориентиры и правила ---
        if method == "initialize" and "result" in resp:
            try:
                import mcp_prompts as MP
                if owner:
                    import mcp_server as MS
                    resp["result"]["instructions"] = (
                        "РЕЖИМ ВЛАДЕЛЬЦА (плацдарм): полный доступ вне тарифов — все "
                        "инструменты, включая приватный контур, без лимитов. PDP и "
                        "self_guard действуют: цель — с согласием (targets.json), "
                        "metadata — никогда. Опасные действия приватного контура "
                        "(brute_*, fleet_*, flash_run, steal_capture, sim_defender, "
                        "stalking_*, c2_*) — только с явным approve=true по прямому "
                        "поручению владельца; автоподстановка не делается. tenant=owner. "
                        "Начните с prompts/get name=start_here или tools/call guide.\n\n"
                        + MP.instructions("combat",
                                          sorted(t["name"] for t in MS.TOOLS_SPEC),
                                          {}, tenant="owner"))
                else:
                    resp["result"]["instructions"] = MP.instructions(
                        plan, sorted(allowed), lic.get("limits") or {},
                        tenant=_own_tenant(lic))
                # идентификатор списка целей: его подставляют в tenant
                resp["result"]["tenant"] = _own_tenant(lic)
                caps = resp["result"].setdefault("capabilities", {})
                caps["prompts"] = {"listChanged": False}
            except Exception:
                pass

        # --- tools/list: фильтр по тарифу + подсказки ---
        if method == "tools/list" and "result" in resp:
            tools = resp["result"].get("tools", [])
            if allowed is not None:            # владельцу — весь список
                tools = [t for t in tools if t.get("name") in allowed]
            try:
                import mcp_prompts as MP
                hints = MP.tool_hints()
                for t in tools:
                    h = hints.get(t.get("name"))
                    if h:
                        t["description"] = (t.get("description", "").rstrip()
                                            + "\n\n" + h)
            except Exception:
                pass
            resp["result"]["tools"] = tools

        _audit(lic["license_id"], plan, method, tool,
               "error" not in resp, "")
        self._send(200, resp)


def main():
    os.makedirs(os.path.dirname(AUDIT), exist_ok=True)
    try:
        _sched_start()
    except Exception as e:                           # noqa: BLE001
        print("[bridge] schedule thread not started:", str(e)[:80], flush=True)
    srv = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), Handler)
    print(f"kartech-mcp-bridge listening {LISTEN_HOST}:{LISTEN_PORT}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
