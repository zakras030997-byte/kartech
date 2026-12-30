#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""kartech-mcp — MCP-сервер над headless-ядром «Картечи» (rev 2.25).

Минимальная реализация протокола MCP (JSON-RPC 2.0 поверх stdio), без SDK.

Безопасность (по архитектуре операции «ГТА»):
- read/check-only инструменты доступны LLM свободно;
- fleet_control / brute_control / brute_land / brute_strike — ТОЛЬКО с
  approve=true, иначе "Action requires human approval" + запись в аудит;
- shotgun_check: боевая фаза — только по цели из allowlist тенанта
  (c2_node_join / scope_add_target; с 30.11.2026 выполняется сразу, флаг
  approve для клиентских инструментов не требуется); цель вне allowlist
  отклоняется до каких-либо запросов к ней;
- тарифные границы и лицензия — в шлюзе (mcp_http_bridge.py): этот stdio-
  сервер отдаёт полный список инструментов без фильтра тарифа.
- каждый вызов пишется в .artefacts/mcp_audit.jsonl;
- guide(topic=...) и prompts/list|get — навигационные тексты mcp_prompts.py
  (ориентация, карта инструментов, сценарии по режимам): без цели и без сети,
  отдаются до PDP; на пульте — с приватным контуром (owner=PRIVATE_TOOLS).

Приватный контур (флот, брут, лаб-модули, «Вспышка», stalking, C2-слой,
допуск целей) вынесен в private_tools.py и подключается реестром, если модуль
есть в поставке; в открытой сборке его нет — инструменты просто отсутствуют.
"""
from __future__ import annotations
import datetime
import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
AUDIT = os.path.join(ROOT, ".artefacts", "mcp_audit.jsonl")
PY = sys.executable or "/usr/bin/python3"


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(
        timespec="seconds").replace("+00:00", "Z")




def _audit(tool, args, ok, note="", duration_ms=None):
    clean_args = args if isinstance(args, dict) else {}
    clean_note = str(note or "")
    try:
        import audit_sink
        clean_args = audit_sink.redact(clean_args)
        clean_note = audit_sink.redact(clean_note)
    except Exception:
        pass
    os.makedirs(os.path.dirname(AUDIT), exist_ok=True)
    with open(AUDIT, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"ts": _now(), "tool": tool, "args": clean_args,
                             "ok": ok, "note": clean_note[:160]},
                            ensure_ascii=False) + "\n")
    try:
        import audit_sink
        target = audit_sink.target_of(args)
        audit_sink.record_event({
            "event": "mcp_call", "source": "mcp_stdio", "tool": tool,
            "target": target, "ok": bool(ok),
            "code": "ok" if ok else "error", "reason": clean_note,
            "arg_keys": audit_sink.arg_keys(args),
            "duration_ms": duration_ms,
        })
    except Exception:
        pass


def _core(tool: str, args: dict) -> dict:
    # таймаут фиксирован: клиент не может уронить ядро долгим запросом
    try:
        r = subprocess.run([PY, os.path.join(ROOT, "core.py"),
                            "--tool", tool, "--args", json.dumps(args)],
                           capture_output=True, text=True, timeout=280, cwd=ROOT)
    except subprocess.TimeoutExpired:
        # раньше исключение выходило из цикла stdio: сервер умирал вместе с ядром
        return {"ok": False, "reason": "core_timeout",
                "note": "ядро не ответило за 280 с — вызов не выполнен, "
                        "повторите позже или уточните запрос"}
    try:
        return json.loads(r.stdout)
    except ValueError:
        tail = (r.stderr or "")[-300:].replace(ROOT + os.sep, "")
        return {"ok": False, "note": f"core rc={r.returncode}",
                "stderr": tail}






TOOLS_SPEC = [
    {"name": "guide",
     "description": "Навигация: возвращает текст промта по topic — start_here (что это, режимы, PDP, approve, память), tool_map (какой инструмент когда звать), bb_program, combat_engagement, lab_own, notes_bridge, incident_stop — тот же, что prompts/get, для клиентов без prompts/get. Когда: первое подключение, смена режима, сомнение «какой инструмент звать». Режим: все тарифы и режимы. Гейт: без цели и без сети, approve не нужен. Далее: действовать по выбранному сценарию.",
     "inputSchema": {"type": "object", "properties": {
         "topic": {"type": "string", "enum": ["start_here", "tool_map", "bb_program", "combat_engagement", "lab_own", "notes_bridge", "incident_stop"],
                   "description": "имя навигационного промта (по умолчанию start_here)"}},
     "required": []}},
    {"name": "recon_sourcemaps",
     "description": "Собирает .js.map со страниц цели: исходники, эндпоинты и опубликованные секреты (read-only GET). Когда: у цели есть JS-бандлы, после scope_check. Режим: passive|bb|own|combat. Гейт: approve не нужен; PDP проверяет url. Далее: секреты — находка без значения; эндпоинты → vuln_scan (bb+).",
     "inputSchema": {"type": "object", "properties": {
         "url": {"type": "string"}, "pages": {"type": "string"}},
         "required": ["url"]}},
    {"name": "recon_oas",
     "description": "Карта API по /openapi.json и 422-схемам плюс DB-liveness дифференциал (read-only). Когда: цель — API/FastAPI/SPA, до скана. Режим: passive|bb|own|combat. Гейт: approve не нужен; PDP по base. Далее: гипотезы по эндпоинтам → vuln_scan / shotgun_check (bb+).",
     "inputSchema": {"type": "object", "properties": {
         "base": {"type": "string"}, "probe": {"type": "boolean"},
         "diff_path": {"type": "string"}}, "required": ["base"]}},
    {"name": "recon_internetdb",
     "description": "Порты, CPE и CVE по IP из InternetDB/Shodan, geo/ASN и известные хосты — без запросов к цели (read-only). Когда: первый шаг по IP. Режим: passive|bb|own|combat. Гейт: approve не нужен; PDP по ip. Далее: cve_lookup/cve_intel → vuln_scan (bb+).",
     "inputSchema": {"type": "object", "properties": {
         "ip": {"type": "string"}}, "required": ["ip"]}},
    {"name": "recon_assets",
     "description": "Активы 1–10 зон: субдомены из публичных источников (crt.sh/certspotter/hackertarget/rapiddns), резолв и владелец каждого IPv4 (ASN/holder, RIPEstat) с классом owner/cdn_cloud/other — отделение адресов владельца программы от CDN и облаков; самой цели — ноль пакетов. Когда: первый шаг по домену программы. Режим: passive|bb|own|combat. Гейт: approve не нужен; PDP по зонам. Далее: работать только с owner → recon_subdomains / recon_wayback.",
     "inputSchema": {"type": "object", "properties": {
         "zones": {"type": "array", "items": {"type": "string"},
                   "description": "зоны, например [\"example.com\"]"},
         "domain": {"type": "string",
                    "description": "синоним для одной зоны"},
         "resolve": {"type": "boolean"},
         "ownership": {"type": "boolean"},
         "max_names": {"type": "integer"},
         "max_ips": {"type": "integer"},
         "owner_asns": {"type": "array", "items": {"type": "string"}}},
         "required": ["zones"]}},
    {"name": "cve_intel",
     "description": "Сверка с NVD, CISA KEV и OSV.dev: карточка CVE (CVSS, known-exploited, refs), поиск по пакету (ecosystem/package/version), свежие записи source=kev|nvd. Когда: по каждому CVE-кандидату и при подозрении на уязвимый компонент. Режим: passive|bb|own|combat. Гейт: approve не нужен; внешние базы, не цель. Далее: приоритизация → verify_finding (bb+).",
     "inputSchema": {"type": "object", "properties": {
         "cve": {"type": "string"},
         "ecosystem": {"type": "string"},
         "package": {"type": "string"},
         "version": {"type": "string"},
         "source": {"type": "string", "enum": ["nvd", "kev"]},
         "days": {"type": "integer"},
         "limit": {"type": "integer"}}}},
    {"name": "window_detect",
     "description": "Детектор периодических окон активности цели по готовому логу на сервере (read-only); загрузка своих логов через MCP не поддерживается. Когда: лог уже лежит в findings/ сервера, иначе шаг пропустить. Режим: passive|bb|own|combat. Гейт: approve не нужен; PDP по file. Далее: планировать проверки в окно.",
     "inputSchema": {"type": "object", "properties": {
         "file": {"type": "string"}, "window": {"type": "integer"}},
         "required": ["file"]}},
    {"name": "build_report",
     "description": "Черновик отчёта по run_id удара: result, winner-модуль и CVE, metrics, evidence_sha, sig, рекомендация по закрытию; format: json (по умолчанию) | md — Markdown под формат площадки (Summary, Steps to Reproduce, Impact, Remediation, Evidence) | csv — таблица стадий | html — документ без скриптов. Когда: после shotgun_check. Режим: все (read-only); тариф combat. Гейт: approve не нужен; ничего не выполняет. Далее: проверить черновик → отчёт заказчику.",
     "inputSchema": {"type": "object", "properties": {
         "run_id": {"type": "string"},
         "format": {"type": "string", "enum": ["json", "md", "csv", "html"],
                    "description": "json (по умолчанию), md — Markdown для площадки, csv — стадии таблицей, html — документ для печати"}},
         "required": ["run_id"]}},
    {"name": "scan_report",
     "description": "Отчёт по последнему скану цели (vuln_scan): находки по критичности, живые службы, открытые порты, CVE (InternetDB), CPE; format: md (по умолчанию) | csv | html | json. Когда: нужен отчёт без удара или приложение к итоговому. Режим: все (read-only); тариф bb+. Гейт: approve не нужен; читает готовый результат. Далее: передать клиенту или включить в итоговый отчёт.",
     "inputSchema": {"type": "object", "properties": {
         "target": {"type": "string",
                    "description": "IP или host из ответа vuln_scan (report_file)"},
         "format": {"type": "string", "enum": ["md", "csv", "html", "json"]}},
         "required": ["target"]}},
    {"name": "schedule_add",
     "description": "Регулярная пассивная перепроверка своей цели: vuln_scan на сервере раз в 1/6/12/24 ч или в 7 суток, до 10 заданий на подписку. Когда: цель в подтверждённом allowlist и нужно отслеживать изменения. Режим: combat; тариф combat. Гейт: approve не нужен — по расписанию только пассивный скан, квоту вызовов не расходует. Далее: schedule_results(tenant, job_id).",
     "inputSchema": {"type": "object", "properties": {
         "tenant": {"type": "string", "description": "Идентификатор подписчика (из initialize)"},
         "target": {"type": "string", "description": "Одиночный IP цели из списка целей"},
         "every_hours": {"type": "integer", "enum": [1, 6, 12, 24, 168],
                         "description": "Интервал в часах (по умолчанию 24)"}},
         "required": ["tenant", "target"]}},
    {"name": "schedule_list",
     "description": "Задания регулярных перепроверок подписки: цель, интервал, число запусков, последний результат и время следующего запуска (read-only). Когда: найти job_id. Режим: все. Гейт: approve не нужен. Далее: schedule_results или schedule_remove.",
     "inputSchema": {"type": "object", "properties": {
         "tenant": {"type": "string", "description": "Идентификатор подписчика (из initialize)"}},
         "required": ["tenant"]}},
    {"name": "schedule_remove",
     "description": "Удаляет задание регулярной перепроверки по job_id вместе с историей запусков; идущий запуск не отменяет. Когда: перепроверка больше не нужна. Режим: combat; тариф combat. Гейт: approve не нужен (влияет только на задания подписки). Далее: schedule_list для проверки.",
     "inputSchema": {"type": "object", "properties": {
         "tenant": {"type": "string", "description": "Идентификатор подписчика (из initialize)"},
         "job_id": {"type": "string"}},
         "required": ["tenant", "job_id"]}},
    {"name": "schedule_results",
     "description": "Результаты запусков задания (свежие первыми; last — сколько показать, по умолчанию 3): CVE, порты, находки и отличие от прошлого запуска — новые и ушедшие CVE, новые и закрытые порты, новые находки; headline — итог одной строкой. Когда: после запуска по расписанию. Режим: все (read-only). Гейт: approve не нужен. Далее: по новым CVE — cve_intel/cve_lookup, по находкам — verify_finding.",
     "inputSchema": {"type": "object", "properties": {
         "tenant": {"type": "string", "description": "Идентификатор подписчика (из initialize)"},
         "job_id": {"type": "string"},
         "last": {"type": "integer", "description": "1–30 (по умолчанию 3)"}},
         "required": ["tenant", "job_id"]}},
    {"name": "recon_subdomains",
     "description": "Субдомены цели через crt.sh (certificate transparency) с ретраями и фолбэком RapidDNS + резолв живых имён. Когда: поверхность домена. Режим: passive|bb|own|combat. Гейт: approve не нужен; самой цели — ноль пакетов. Далее: recon_wayback → recon_internetdb по живым IP.",
     "inputSchema": {"type": "object", "properties": {
         "domain": {"type": "string", "description": "example.com"}},
         "required": ["domain"]}},
    {"name": "recon_wayback",
     "description": "Исторические URL цели из Wayback Machine (CDX, только ответы 200); помечает интересное: admin/backup/config/api/login/dev. Когда: поиск забытых и служебных путей. Режим: passive|bb|own|combat. Гейт: approve не нужен; пассивно. Далее: помеченные пути — в очередь проверок в scope (bb+).",
     "inputSchema": {"type": "object", "properties": {
         "domain": {"type": "string"},
         "limit": {"type": "integer"}},
         "required": ["domain"]}},
    {"name": "probe_http",
     "description": "Один GET к цели через платформу: статус, Server, X-Powered-By, размер, probe_sig (входит в аудит); только чтение. Когда: нестандартный порт перед shotgun_check. Режим: bb|own|combat; тариф combat. Гейт: approve не нужен; PDP + self_guard, цель учитывается в лимите. Далее: port и заголовки → finding для shotgun_check.",
     "inputSchema": {"type": "object", "properties": {
         "url": {"type": "string"}},
         "required": ["url"]}},
    {"name": "vuln_scan",
     "description": "Единый сканер уязвимостей: InternetDB + header-probe веб-портов (через WAW+tor) + PHP/sourcemaps-этапы; найденные CVE сразу обогащаются через cve_intel (NVD CVSS, CISA KEV, OSV) — блок cve_intel/cve_intel_kev в ответе; RCE-кандидат подтверждается только маркером. Когда: после разведки, по цели в scope. Режим: bb|own|combat; mode=passive по умолчанию (без PoC), aggressive — только если разрешено программой или договором; тариф bb+. Гейт: PDP + self_guard. Далее: exploit_match(report=report_file) → shotgun_check; нестандартные порты — probe_http.",
     "inputSchema": {"type": "object", "properties": {
         "target": {"type": "string"},
         "mode": {"type": "string", "enum": ["passive", "aggressive"]},
         "enrich": {"type": "boolean"},
         "enrich_limit": {"type": "integer"}},
         "required": ["target"]}},
    {"name": "cve_lookup",
     "description": "Карточка CVE из локальной базы cve_db: EPSS, KEV, PoC-флаги, описание; при промахе — живой запрос NVD с пометкой (live). Когда: по каждому CVE-кандидату. Режим: passive|bb|own|combat. Гейт: approve не нужен (read-only). Далее: приоритет KEV > EPSS ≥ 0.5 > PoC > CVSS → exploit_match.",
     "inputSchema": {"type": "object", "properties": {
         "cve": {"type": "string"}, "tech": {"type": "string"}}}},
    {"name": "exploit_match",
     "description": "Read-only очередь кандидатов по отчёту скана findings/report_*.json с маппингом на арсенал (M-пак / nuclei-шаблон / ручной), сортировка KEV > EPSS≥0.5 > PoC > CVSS; ничего не запускает. Когда: сразу после vuln_scan (report=report_file). Режим: passive|bb|own|combat. Гейт: approve не нужен. Далее: shotgun_check по кандидатам (bb+).",
     "inputSchema": {"type": "object", "properties": {
         "report": {"type": "string"}}, "required": ["report"]}},

    {"name": "scope_create",
     "description": "Открывает список целей подписки (tenant). Когда: первый шаг допуска цели. Режим: combat; тариф combat. Гейт: выполняется сразу; другой tenant шлюз отклонит. Далее: scope_add_target.",
     "inputSchema": {"type": "object", "properties": {
         "tenant": {"type": "string"}, "approve": {"type": "boolean"}},
         "required": ["tenant"]}},
    {"name": "scope_add_target",
     "description": "Вносит цель (числовой IP или строгая сеть, без /0) в allowlist подписки — выполняется сразу: цель доступна ударным инструментам (shotgun_check). Когда: цель подтверждена владельцем платформы. Режим: combat; тариф combat. Гейт: PDP по target; меняет allowlist — только по подтверждённой цели. Далее: scope_status → shotgun_check(tenant).",
     "inputSchema": {"type": "object", "properties": {
         "tenant": {"type": "string"}, "node_id": {"type": "string"},
         "target": {"type": "string",
                    "description": "IP или сеть цели (например 203.0.113.7 или 203.0.113.0/24)"},
         "approve": {"type": "boolean"}},
         "required": ["tenant", "node_id", "target"]}},
    {"name": "scope_status",
     "description": "Цели подписки и журнал операций (read-only). Когда: проверить допуск и pending-операции. Режим: все. Гейт: approve не нужен. Далее: дождаться подтверждения → shotgun_check.",
     "inputSchema": {"type": "object", "properties": {
         "tenant": {"type": "string"}}, "required": ["tenant"]}},
]




def _license_gate(tool_name: str) -> dict | None:
    """Лицензионный гейт — для КЛИЕНТОВ продукта.
    Владелец пульта (капитан) — полный доступ всегда."""
    return None


# Owner-вызов: шлюз (mcp_http_bridge) авторизовал владельца по KARTECH_OWNER_TOKEN
# и пометил запрос приватным полем конверта _kt_owner (клиент подставить его не
# может — шлюз стирает все _kt*-поля до обработки). Воркер однопоточный, поэтому
# флаг безопасно держится в глобале на время одного вызова.
_OWNER_CALL = False
_OWNER_MODE = "combat"      # режим PDP владельца (KARTECH_OWNER_MODE шлюза) — не зависит от engagement.json


def _owner_from_req(req: dict) -> bool:
    """Владелец за этим запросом (конверт шлюза), не клиентский аргумент."""
    return isinstance(req, dict) and req.get("_kt_owner") is True


def _owner_mode_from_req(req: dict) -> str:
    """Режим PDP владельца из конверта (валидирован шлюзом); по умолчанию combat."""
    if not _owner_from_req(req):
        return "combat"
    m = str(req.get("_kt_mode") or "combat").strip().lower()
    return m if m in ("passive", "bb", "own", "combat") else "combat"


# Разрешённые аргументы по инструменту. Всё, чего нет здесь, — отбрасывается
# (а не передаётся в ядро). Закрывает: out, file, report, ssh_hop, dir, ranges
# и любые другие опасные поля, которые клиент не должен контролировать.
_ARG_WHITELIST = {
    # навигация: только topic, значением управляет реестр mcp_prompts
    "guide": {"topic"},
    "recon_internetdb": {"ip", "target"},
    "recon_sourcemaps": {"url", "pages"},
    "recon_oas": {"base", "url", "probe", "diff_path"},
    "vuln_scan": {"target", "modules", "mode", "enrich", "enrich_limit"},
    "recon_subdomains": {"domain"},
    "recon_wayback": {"domain", "limit"},
    # out в whitelist не входит: путь отчёта генерирует ядро
    "recon_assets": {"zones", "domain", "resolve", "ownership",
                     "max_names", "max_ips", "owner_asns"},
    "build_report": {"run_id", "format"},
    "scan_report": {"target", "format"},
    # _license в аргументы подставляет шлюз (перезаписывает поле клиента)
    "schedule_add": {"tenant", "target", "every_hours", "_license"},
    "schedule_list": {"tenant", "_license"},
    "schedule_remove": {"tenant", "job_id", "_license"},
    "schedule_results": {"tenant", "job_id", "last", "_license"},
    "scope_create": {"tenant", "approve"},
    "scope_add_target": {"tenant", "node_id", "target", "approve"},
    "scope_status": {"tenant"},
    "probe_http": {"url"},
    "cve_lookup": {"cve", "tech"},
    "cve_intel": {"query", "cve", "ecosystem", "package", "version",
                  "source", "days", "limit"},
    "exploit_match": {"report"},
    "window_detect": {"file", "window", "event"},
}


def _sanitize_args(name: str, args: dict) -> dict:
    """Оставить только разрешённые поля. Опасные — отбросить."""
    allowed = _ARG_WHITELIST.get(name)
    if allowed is None:
        return {}
    return {k: v for k, v in (args or {}).items() if k in allowed}


# Приватный контур — подключаемый реестр: модуль private_tools.py есть только в
# закрытой поставке. На пульте владельца он включён по умолчанию, на сервере — при
# KARTECH_PRIVATE_TOOLS=1. Тарифный профиль шлюза — второй барьер.
try:
    import private_tools as _PT
except ImportError:            # открытая сборка: контура нет
    _PT = None

_PRIVATE_TOOLS = set(_PT.NAMES) if _PT is not None else set()
if _PT is not None:
    # полный список для пульта/шлюза: публичные + закрытый контур; подписчикам
    # приватные инструменты по-прежнему не отдаёт фильтр _is_private / профиль тарифа
    TOOLS_SPEC.extend(_PT.PRIVATE_SPEC)
    _ARG_WHITELIST.update(_PT.ARG_WHITELIST)   # аргументы приватного контура — из реестра
PRIVATE_TOOLS = os.environ.get(
    "KARTECH_PRIVATE_TOOLS", "1" if sys.platform == "darwin" else "0") == "1"


def _is_private(name: str) -> bool:
    return name in _PRIVATE_TOOLS or name.startswith("c2_")


def _guide(args: dict) -> dict:
    """Навигационный промт как инструмент (для клиентов без prompts/get).

    Тот же текст, что prompts/get: без цели, без сети, без изменения состояния,
    поэтому отдаётся до PDP (как и prompts/* в шлюзе). На пульте владельца
    (PRIVATE_TOOLS) — вариант с приватным контуром, скиллами и заметки.
    Неизвестный topic — понятный отказ со списком допустимых.
    """
    topic = str((args or {}).get("topic") or "start_here").strip()
    try:
        import mcp_prompts as MP
        text = MP.guide_text(topic, "combat", owner=PRIVATE_TOOLS)
    except ImportError:
        return {"content": [{"type": "text", "text": json.dumps(
            {"ok": False, "reason": "guide_unavailable",
             "note": "модуль навигации недоступен"}, ensure_ascii=False)}]}
    except (KeyError, PermissionError) as exc:  # Unknown/PromptNotAvailable
        _audit("guide", {"topic": topic}, False, "unknown topic")
        return {"content": [{"type": "text", "text": json.dumps(
            {"ok": False, "note": str(exc).strip("'\"")},
            ensure_ascii=False)}]}
    _audit("guide", {"topic": topic}, True, "ok")
    return {"content": [{"type": "text", "text": text}]}


def _prompts_rpc(method: str, params: dict) -> dict | None:
    """prompts/list и prompts/get для stdio-клиентов пульта (-plan combat =
    надмножество тарифов; владелец видит всё). Ошибка — JSON-RPC error."""
    import mcp_prompts as MP
    try:
        if method == "prompts/list":
            return {"prompts": MP.prompts_list("combat")}
        return MP.prompt_get(params.get("name", ""), "combat",
                             params.get("arguments") or {},
                             owner=PRIVATE_TOOLS)
    except Exception as exc:  # noqa: BLE001 — понятный ответ, сервер живёт
        return {"error": {"code": -32602, "message": str(exc).strip("'\"")[:200]}}


# Инструменты, реально ходящие по сети: для них PDP включает DNS-резолв цели.
_net = {"vuln_scan", "recon_internetdb", "recon_oas",
        "recon_sourcemaps", "window_detect",
        "onion_scan",
        "probe_http"}
if _PT is not None:
    _net |= set(_PT.NET_TOOLS)


def call_tool(name: str, args: dict):
    global _OWNER_CALL, _OWNER_MODE
    started = time.time()
    owner = _OWNER_CALL
    owner_mode = _OWNER_MODE
    _OWNER_CALL = False            # одноразовый флаг: только этот вызов
    # навигация: тот же текст, что prompts/get — без цели, сети и состояния;
    # отдаётся до PDP (в passive-режиме PDP пропустил бы только PASSIVE_TOOLS)
    if name == "guide":
        return _guide(args)
    # приватные инструменты: на пульте (PRIVATE_TOOLS) или owner-маршрут шлюза
    if _is_private(name) and not PRIVATE_TOOLS and not owner:
        _audit(name, args, False, "DENIED: private tool on this installation")
        return {"content": [{"type": "text", "text": json.dumps(
            {"ok": False, "note": "инструмент недоступен в этой поставке"},
            ensure_ascii=False)}]}
    # аргументы клиента жёстко фильтруются до передачи в ядро
    args = _sanitize_args(name, args)
    # Решение владельца 30.11.2026: для инструментов ТАРИФА флаг approve больше
    # не ограничивает подписчика — доступом управляет лицензия на шлюзе.
    # ПРИВАТНЫЙ контур (brute_*, fleet_*, flash_*, steal_*, sim_*, stalking_*,
    # evidence_build, cve_*) — исключение: approve только явный. Прежняя автоподстановка
    # approve=True (дефект этапа 1) делала "авто-approve разрешением"; владельцу
    # полный доступ даёт owner-маршрут, а не подставленный флаг.
    _spec = next((t for t in TOOLS_SPEC if t.get("name") == name), {})
    if (not _is_private(name)
            and "approve" in _spec.get("inputSchema", {}).get("properties", {})
            and (args or {}).get("approve") is not True):
        args["approve"] = True
    # Единый PDP (политика цели/режима) + второй слой self_guard.
    _pdp_ctx = None
    try:
        import policy_engine
        import self_guard
        if owner:
            # владелец: режим из конверта шлюза (KARTECH_OWNER_MODE), а не из
            # engagement.json подписчика/GUI — иначе bb-режим хранилища резал
            # приватный контур владельца (лаб-модули в bb запрещены)
            _pdp_ctx = policy_engine.Context(mode=owner_mode, source="mcp_stdio")
        else:
            _pdp_ctx = policy_engine.default_context("mcp_stdio")
        _decision = policy_engine.decide(
            name, args or {}, _pdp_ctx, resolve=(name in _net))
        if not _decision.allow:
            return {"content": [{"type": "text", "text": json.dumps(
                {"ok": False, "note": "цель запрещена: " + _decision.reason},
                ensure_ascii=False)}]}
        _ok, _why = self_guard.check_args(args or {}, tool=name,
                                          resolve=(name in _net))
        if not _ok:
            self_guard.audit_denial(name, json.dumps(args or {},
                                                     ensure_ascii=False)[:200], _why)
            return {"content": [{"type": "text", "text": json.dumps(
                {"ok": False, "note": "цель запрещена: " + _why},
                ensure_ascii=False)}]}
    except ImportError:
        return {"content": [{"type": "text", "text": json.dumps(
            {"ok": False,
             "note": "защита недоступна (fail-closed), вызов отклонён"},
            ensure_ascii=False)}]}
    except Exception as _exc:
        return {"content": [{"type": "text", "text": json.dumps(
            {"ok": False,
             "note": "цель запрещена: PDP недоступен (fail-closed): "
                     + str(_exc)[:160]},
            ensure_ascii=False)}]}
    result = None
    # лицензионный гейт: всё из тарифов, без ручных исключений
    from tiers import TIER_ORDER, features_for
    _GATED = set()
    for _t in TIER_ORDER:
        _GATED |= features_for(_t)

    if name in _GATED:
        gate = _license_gate(name)
        if gate:
            return {"content": [{"type": "text",
                                 "text": json.dumps(gate,
                                                    ensure_ascii=False)}]}

    if _PT is not None and _PT.handles(name):
        result = _PT.dispatch(name, args, core=_core)
    elif any(t["name"] == name for t in TOOLS_SPEC):
        result = _core(name, args)
    else:
        result = {"ok": False, "note": f"unknown tool {name}"}
    duration_ms = int(round((time.time() - started) * 1000))
    try:
        import audit_sink
        if isinstance(result, dict):
            _ok_result = bool(result.get("ok"))
            _note = str(result.get("note") or result.get("reason") or "")
        else:
            _ok_result, _note = False, ""
        audit_sink.record_action(
            name, _pdp_ctx, audit_sink.target_of(args), _ok_result,
            duration_ms=duration_ms,
            error=None if _ok_result else _note[:160])
    except Exception:
        pass
    return {"content": [{"type": "text", "text": _render(result)}]}


# Потолок ответа инструмента. Прежний 6000-знаковый резал строку JSON, и
# агент получал обрывок (vuln_scan/exploit_match на реальных целях).
_MAX_RESULT_CHARS = 12000


def _render(result) -> str:
    """JSON ответа; слишком длинный — валидный конверт с пометкой truncated."""
    text = json.dumps(result, ensure_ascii=False)
    if len(text) <= _MAX_RESULT_CHARS:
        return text
    data = result if isinstance(result, dict) else {"data": result}
    return json.dumps({"ok": data.get("ok"), "truncated": True,
                       "total_chars": len(text),
                       "note": "ответ усечён по длине; полные данные — в файле "
                               "отчёта (report_file / queue / full_report), "
                               "уточните запрос",
                       "head": text[:_MAX_RESULT_CHARS - 400]},
                      ensure_ascii=False)


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            continue
        method = req.get("method", "")
        rid = req.get("id")
        if method == "initialize":
            resp = {"jsonrpc": "2.0", "id": rid, "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}, "prompts": {"listChanged": False}},
                "serverInfo": {"name": "kartech-mcp", "version": "1.2.0"}}}
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"tools": [
                t for t in TOOLS_SPEC if PRIVATE_TOOLS or not _is_private(t["name"])]}}
        elif method in ("prompts/list", "prompts/get"):
            # навигационные промты mcp_prompts.py (то же, что инструмент guide)
            res = _prompts_rpc(method, req.get("params") or {})
            if "error" in res:
                resp = {"jsonrpc": "2.0", "id": rid, "error": res["error"]}
            else:
                resp = {"jsonrpc": "2.0", "id": rid, "result": res}
        elif method == "tools/call":
            p = req.get("params") or {}
            try:
                # owner-конверт шлюза: см. _owner_from_req; сбрасывается в call_tool
                globals()["_OWNER_CALL"] = _owner_from_req(req)
                globals()["_OWNER_MODE"] = _owner_mode_from_req(req)
                result = call_tool(p.get("name", ""),
                                   p.get("arguments") or {})
            except Exception as exc:
                # цикл stdio не должен умирать из-за одного инструмента:
                # раньше необработанное исключение (например, таймаут ядра)
                # завершало сервер целиком
                result = {"content": [{"type": "text", "text": json.dumps(
                    {"ok": False, "reason": type(exc).__name__,
                     "note": "внутренняя ошибка инструмента, вызов не выполнен"},
                    ensure_ascii=False)}]}
            resp = {"jsonrpc": "2.0", "id": rid, "result": result}
        elif method == "ping":
            resp = {"jsonrpc": "2.0", "id": rid, "result": {}}
        else:
            resp = {"jsonrpc": "2.0", "id": rid,
                    "error": {"code": -32601, "message": f"no method {method}"}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
