# -*- coding: utf-8 -*-
"""Единый аудит решений «Картечи» (этап 1).

Файл <store>/audit/decisions.jsonl: append-only, одна JSON-запись в строку,
UTF-8. Секреты и значения чувствительных аргументов не пишутся: redaction
работает и по именам ключей, и по содержимому строк. Ротация при размере
больше ROTATE_BYTES: decisions.jsonl -> decisions.jsonl.1 (и далее по
свободному номеру), история не удаляется.
"""
from __future__ import annotations

import datetime
import json
import os
import re
import uuid

SCHEMA_VERSION = 1
MAX_STR = 300
ROTATE_BYTES = 50 * 1024 * 1024

_SECRET_KEY_RE = re.compile(
    r"(password|passwd|secret|token|cookie|authorization|api[_-]?key|"
    r"session|credential)", re.I)
_HEADER_KEY = "headers"
_REDACTED = "[REDACTED]"
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+")
_KV_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|secret|token|cookie|authorization|api[_-]?key|"
    r"session|credential)\s*([=:])\s*([^\s,;&\"']+)")
_URL_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*://)([^/?#\s]*)([^?#\s]*)(.*)$")


def new_id() -> str:
    """Уникальный идентификатор решения (UUID hex)."""
    return uuid.uuid4().hex


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(
        timespec="seconds").replace("+00:00", "Z")


def _clean_string(text: str) -> str:
    s = str(text)
    s = _BEARER_RE.sub(r"\1 " + _REDACTED, s)
    s = _KV_SECRET_RE.sub(lambda m: "%s%s%s" % (m.group(1), m.group(2),
                                                _REDACTED), s)
    return s


def _clean_url(s: str) -> str:
    m = _URL_RE.match(s)
    if not m:
        return s
    scheme, authority, path, tail = m.groups()
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    if "?" in tail or "#" in tail:
        tail = ""
        return "%s%s%s" % (scheme, authority, path)
    return "%s%s%s%s" % (scheme, authority, path, tail)


def redact(value, _key=None, _depth=0):
    """Рекурсивная зачистка секретов и длинных строк.

    - значения ключей password/passwd/secret/token/cookie/authorization/
      api_key/session/credential заменяются на [REDACTED];
    - для headers остаются только имена заголовков (не значения);
    - URL очищаются от query и userinfo;
    - строки обрезаются до MAX_STR символов.
    """
    if _depth > 8:
        return "[...]"
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            key = str(k)
            lk = key.lower()
            if _SECRET_KEY_RE.search(key):
                out[key] = _REDACTED
                continue
            if lk == _HEADER_KEY and isinstance(v, dict):
                out[key] = {str(name): _REDACTED for name in list(v)[:64]}
                continue
            if lk == _HEADER_KEY and isinstance(v, (list, tuple)):
                out[key] = [_REDACTED] * min(len(v), 64)
                continue
            out[key] = redact(v, key, _depth + 1)
        return out
    if isinstance(value, (list, tuple, set)):
        return [redact(item, _key, _depth + 1) for item in list(value)[:200]]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    text = _clean_url(_clean_string(str(value)))
    if len(text) > MAX_STR:
        text = text[:MAX_STR - 3] + "..."
    return text


def sanitize_target(value):
    """Цель для аудита: host/ip без userinfo и query; onion — целиком."""
    if value is None:
        return None
    if isinstance(value, dict):
        for key in ("target", "target_ip", "target_host", "target_url",
                    "url", "host", "hostname", "ip", "domain", "endpoint",
                    "uri", "addr", "cidr", "onion", "value"):
            if key in value and value[key]:
                value = value[key]
                break
        else:
            return None
    text = str(value).strip()
    if not text:
        return None
    try:
        import self_guard
        host = self_guard._extract_host(text)
    except Exception:
        host = text
    if not host:
        return None
    if host.endswith(".onion"):
        return redact(host)
    return redact(host)


def arg_keys(args) -> list:
    """Только имена аргументов (без значений), отсортированные и без секретов."""
    if not isinstance(args, dict):
        return []
    return sorted(str(k) for k in args)[:100]


def target_of(args):
    """Первая цель из аргументов по единому списку целевых полей."""
    if not isinstance(args, dict):
        return None
    try:
        import self_guard
        for value in self_guard.iter_target_values(args):
            if value is not None and str(value).strip():
                return str(value)
    except Exception:
        pass
    for key in ("target", "target_ip", "target_host", "target_url", "url",
                "host", "hostname", "ip", "domain", "endpoint", "uri",
                "addr", "cidr", "onion"):
        if args.get(key):
            return args.get(key)
    return None


def _rotate_if_needed(path: str):
    try:
        size = os.path.getsize(path)
    except OSError:
        return
    if size <= ROTATE_BYTES:
        return
    highest = 0
    while os.path.exists("%s.%d" % (path, highest + 1)):
        highest += 1
    try:
        for index in range(highest, 0, -1):
            os.replace("%s.%d" % (path, index),
                       "%s.%d" % (path, index + 1))
        os.replace(path, "%s.1" % path)
    except OSError:
        pass


def _append(record: dict, base_dir=None) -> bool:
    try:
        if base_dir:
            directory = base_dir
            path = os.path.join(directory, "decisions.jsonl")
        else:
            import store
            p = store.paths()
            directory = p.audit_dir
            path = p.decisions
        os.makedirs(directory, mode=0o700, exist_ok=True)
        import store
        with store.file_lock(path + ".lock", exclusive=True):
            _rotate_if_needed(path)
            with open(path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        return True
    except Exception:
        return False


def _base_record(**fields) -> dict:
    record = {
        "ts": _now_iso(),
        "decision_id": fields.get("decision_id") or new_id(),
        "source": fields.get("source") or "gui",
        "tool": fields.get("tool") or "-",
        "project_id": fields.get("project_id"),
        "mode": fields.get("mode"),
        "profile": fields.get("profile"),
        "tenant": fields.get("tenant"),
        "target": sanitize_target(fields.get("target")),
        "zone": fields.get("zone"),
        "decision": fields.get("decision") or "allow",
        "code": fields.get("code") or "ok",
        "reason": redact(fields.get("reason") or ""),
        "arg_keys": list(fields.get("arg_keys") or []),
        "ok": fields.get("ok"),
        "duration_ms": fields.get("duration_ms"),
        "schema_version": SCHEMA_VERSION,
    }
    return record


def record_decision(decision, ctx, tool, arg_keys_=None, base_dir=None,
                    ok=None) -> dict:
    """Запись решения PDP. decision — объект policy_engine.Decision."""
    profile = None
    if ctx is not None:
        profile = getattr(ctx, "profile", None)
    if isinstance(profile, dict):
        profile = profile.get("_name") or profile.get("program")
    fields = {
        "decision_id": getattr(decision, "decision_id", None),
        "source": getattr(ctx, "source", "gui") if ctx is not None else "gui",
        "tool": tool,
        "project_id": getattr(ctx, "project_id", None) if ctx is not None else None,
        "mode": getattr(ctx, "mode", None) if ctx is not None else None,
        "profile": profile,
        "tenant": getattr(ctx, "tenant", None) if ctx is not None else None,
        "target": getattr(decision, "target", None),
        "zone": getattr(decision, "zone", None),
        "decision": "allow" if getattr(decision, "allow", False) else "deny",
        "code": getattr(decision, "code", None),
        "reason": getattr(decision, "reason", None),
        "arg_keys": arg_keys_ if arg_keys_ is not None else [],
        "ok": ok,
        "duration_ms": None,
    }
    record = _base_record(**fields)
    _append(record, base_dir=base_dir)
    return record


def record_action(tool, ctx, target, ok, duration_ms=None, error=None,
                  base_dir=None, request_id=None, extra=None) -> dict:
    """Запись факта выполнения инструмента (результат, длительность, ошибка)."""
    profile = None
    if ctx is not None:
        profile = getattr(ctx, "profile", None)
    if isinstance(profile, dict):
        profile = profile.get("_name") or profile.get("program")
    fields = {
        "decision_id": request_id,
        "source": getattr(ctx, "source", "gui") if ctx is not None else "cli",
        "tool": tool,
        "project_id": getattr(ctx, "project_id", None) if ctx is not None else None,
        "mode": getattr(ctx, "mode", None) if ctx is not None else None,
        "profile": profile,
        "tenant": getattr(ctx, "tenant", None) if ctx is not None else None,
        "target": target,
        "zone": None,
        "decision": "allow",
        "code": "ok" if ok else "error",
        "reason": error or "",
        "arg_keys": [],
        "ok": bool(ok),
        "duration_ms": duration_ms,
    }
    if extra:
        for key, value in extra.items():
            if key not in fields and key != "ts":
                fields[key] = value
    record = _base_record(**fields)
    _append(record, base_dir=base_dir)
    return record


def record_event(event, base_dir=None) -> dict:
    """Произвольное событие (смена режима, миграция) с зачисткой секретов."""
    clean = redact(event if isinstance(event, dict) else {"event": event})
    record = _base_record(
        source=clean.get("source") or clean.get("event") or "gui",
        tool=clean.get("tool") or clean.get("event") or "event",
        project_id=clean.get("project_id"),
        mode=clean.get("mode"),
        profile=clean.get("profile"),
        tenant=clean.get("tenant"),
        target=clean.get("target"),
        zone=clean.get("zone"),
        decision=clean.get("decision") or "allow",
        code=clean.get("code") or clean.get("event") or "event",
        reason=clean.get("reason") or "",
        arg_keys=clean.get("arg_keys") or [],
        ok=clean.get("ok"),
        duration_ms=clean.get("duration_ms"),
    )
    for key, value in clean.items():
        if key not in record and key != "ts":
            record[key] = value
    _append(record, base_dir=base_dir)
    return record


def record_denial(tool, target, reason, source="gui", ctx=None,
                  base_dir=None) -> dict:
    """Запись отказа (совместимость с self_guard.audit_denial)."""
    record = _base_record(
        source=source,
        tool=tool,
        mode=getattr(ctx, "mode", None) if ctx is not None else None,
        target=target,
        decision="deny",
        code="denied",
        reason=reason,
    )
    _append(record, base_dir=base_dir)
    return record


def decisions_path(base_dir=None) -> str:
    if base_dir:
        return os.path.join(base_dir, "decisions.jsonl")
    import store
    return store.paths().decisions
