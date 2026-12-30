# -*- coding: utf-8 -*-
"""Режим прицела «Картечи» (rev 2.18): combat vs bb.

combat — полная сила на своих активах: ничего не глушится, паки боевые.
bb     — bug bounty: exploit/realmine выключены гейтом режима (паки НЕ
         удаляются — отказ движка на время прогона), цель обязана попасть
         в scope_domains профиля программы, pacing не быстрее профиля,
         каждый прогон — запись в append-only аудит.

Профили программ — единый формат с bb-bench:
~/.config/bughunter/profiles/*.json (scope_domains обязателен; pace —
опционально [min,max] секунд между итерациями; остальные поля — справочно).
Файл режима и аудит живут рядом с allowlist (тот же STORE_DIR, те же
дисциплины блокировки и атомарной записи). Неизвестный режим/битый профиль —
fail-closed EngagementError, ядро превращает её в configuration_error.
"""
import contextlib
import fcntl
import json
import logging
import math
import os
import re

import store

_INITIAL = store.paths()
STORE_DIR = _INITIAL.root
ENGAGEMENT_PATH = _INITIAL.engagement
ENGAGEMENT_LOCK = _INITIAL.engagement_lock
AUDIT_PATH = _INITIAL.engagement_audit
PROFILE_DIRS = [
    os.path.expanduser("~/.config/bughunter/profiles"),
    _INITIAL.profiles_dir,
]
_INIT_STORE_DIR = STORE_DIR
_INIT_ENGAGEMENT_PATH = ENGAGEMENT_PATH
_INIT_ENGAGEMENT_LOCK = ENGAGEMENT_LOCK
_INIT_AUDIT_PATH = AUDIT_PATH
_INIT_PROFILE_DIRS = list(PROFILE_DIRS)

MODES = ("passive", "bb", "own", "combat")
MODE_PASSIVE, MODE_BB, MODE_OWN, MODE_COMBAT = MODES


class EngagementError(ValueError):
    pass


def _active_paths():
    """Актуальные пути хранилища с поддержкой monkeypatch в тестах."""
    p = store.paths()
    root = STORE_DIR if STORE_DIR != _INIT_STORE_DIR else p.root
    if ENGAGEMENT_PATH != _INIT_ENGAGEMENT_PATH:
        eng = ENGAGEMENT_PATH
    else:
        eng = os.path.join(root, "engagement.json")
    if ENGAGEMENT_LOCK != _INIT_ENGAGEMENT_LOCK:
        lock = ENGAGEMENT_LOCK
    else:
        lock = eng + ".lock"
    return root, eng, lock


def _active_audit_path():
    root, _eng, _lock = _active_paths()
    if AUDIT_PATH != _INIT_AUDIT_PATH:
        return AUDIT_PATH
    return os.path.join(root, "engagement_audit.jsonl")


def _active_profile_dirs():
    if PROFILE_DIRS != _INIT_PROFILE_DIRS:
        return list(PROFILE_DIRS)
    root, _eng, _lock = _active_paths()
    return [os.path.expanduser("~/.config/bughunter/profiles"),
            os.path.join(root, "profiles")]


# ── профили программ ────────────────────────────────────────────────────────

def _valid_domain(value):
    """Строка скоупа: домен или *.wildcard, без схемы/пути/порта."""
    raw = str(value or "").strip().lower()
    if not raw or len(raw) > 253:
        return ""
    if raw.startswith("*."):
        raw = raw[2:]
    if not raw or "/" in raw or ":" in raw or raw.startswith("."):
        return ""
    labels = raw.split(".")
    if len(labels) < 2:
        return ""
    for label in labels:
        if not label or len(label) > 63:
            return ""
        if label.startswith("-") or label.endswith("-"):
            return ""
        allowed = "abcdefghijklmnopqrstuvwxyz0123456789-"
        if any(ch not in allowed for ch in label):
            return ""
    return str(value).strip().lower()


def validate_profile(raw, source="profile"):
    """Строгая проверка профиля программы. Возвращает нормализованный dict."""
    if not isinstance(raw, dict):
        raise EngagementError(f"{source}: профиль должен быть JSON-объектом")
    domains_raw = raw.get("scope_domains")
    if not isinstance(domains_raw, list) or not domains_raw:
        raise EngagementError(f"{source}: scope_domains — пустой или не список")
    domains, seen = [], set()
    for item in domains_raw:
        dom = _valid_domain(item)
        if not dom:
            raise EngagementError(
                f"{source}: недопустимый домен в scope_domains: {item!r}")
        if dom not in seen:
            seen.add(dom)
            domains.append(dom)
    known = {"program", "plan", "scope_domains", "exclude_domains",
             "scope_note", "rules", "pace", "max_rps", "headers",
             "exploit_allowed", "notes"}
    unknown = sorted(k for k in raw.keys() if k not in known)
    if unknown:
        logging.getLogger(__name__).info(
            "%s: неизвестные поля профиля отброшены: %s",
            source, ", ".join(str(k)[:60] for k in unknown))
    exclude_raw = raw.get("exclude_domains")
    exclude = []
    if exclude_raw is not None:
        if not isinstance(exclude_raw, list):
            raise EngagementError(
                f"{source}: exclude_domains — должен быть списком")
        seen_ex = set()
        for item in exclude_raw:
            dom = _valid_domain(item)
            if not dom:
                raise EngagementError(
                    f"{source}: недопустимый домен в exclude_domains: {item!r}")
            if dom not in seen_ex:
                seen_ex.add(dom)
                exclude.append(dom)
    rules_raw = raw.get("rules")
    if isinstance(rules_raw, str):
        rules = [rules_raw[:300]]
    elif rules_raw is None:
        rules = []
    else:
        try:
            rules = [str(rule)[:300] for rule in rules_raw][:20]
        except TypeError:
            raise EngagementError(f"{source}: rules — список строк") from None
    exploit_allowed = raw.get("exploit_allowed", False)
    if not isinstance(exploit_allowed, bool):
        raise EngagementError(
            f"{source}: exploit_allowed — только true/false")
    profile = {
        "program": str(raw.get("program") or os.path.basename(str(source)))[:120],
        "scope_domains": domains,
        "exclude_domains": exclude,
        "scope_note": str(raw.get("scope_note") or "")[:500],
        "rules": rules,
        "exploit_allowed": exploit_allowed,
        "notes": str(raw.get("notes") or "")[:1000],
    }
    if raw.get("plan") is not None:
        profile["plan"] = str(raw.get("plan"))[:64]
    max_rps = raw.get("max_rps")
    if max_rps is not None:
        if (isinstance(max_rps, bool) or not isinstance(max_rps, (int, float))
                or not math.isfinite(float(max_rps))
                or not (0 < float(max_rps) <= 1000)):
            raise EngagementError(
                f"{source}: max_rps — число в (0, 1000]")
        profile["max_rps"] = float(max_rps) if isinstance(max_rps, float) else int(max_rps)
    pace = raw.get("pace")
    if pace is not None:
        try:
            lo, hi = float(pace[0]), float(pace[1])
        except (TypeError, IndexError, ValueError):
            raise EngagementError(f"{source}: pace — [min,max] секунд") from None
        if not (0.0 <= lo <= hi <= 120.0) or not (math.isfinite(lo)
                                                  and math.isfinite(hi)):
            raise EngagementError(f"{source}: pace вне 0..120 или min>max")
        profile["pace"] = (lo, hi)
    headers = raw.get("headers")
    if headers is not None:
        # Маркировка BB-трафика (User-Agent, X_Bug_Bounty и т.п.): строгая
        # валидация, CRLF-инъекция исключена конструктивно.
        if not isinstance(headers, dict) or not headers:
            raise EngagementError(f"{source}: headers — непустой объект")
        if len(headers) > 8:
            raise EngagementError(f"{source}: headers — не больше 8 штук")
        clean = {}
        for name, value in headers.items():
            if not isinstance(name, str) or not isinstance(value, str):
                raise EngagementError(
                    f"{source}: имя и значение заголовка — только строки")
            if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", name):
                raise EngagementError(f"{source}: недопустимое имя заголовка {name!r}")
            if not value or len(value) > 200 or "\r" in value or "\n" in value:
                raise EngagementError(
                    f"{source}: недопустимое значение заголовка {name!r}")
            clean[name] = value
        profile["headers"] = clean
    return profile


def load_profile(path):
    """Загрузить и проверить профиль с диска; добавить _name/_path."""
    try:
        with open(path, encoding="utf-8") as source:
            raw = json.load(source)
    except FileNotFoundError:
        raise EngagementError(f"профиль не найден: {path}") from None
    except (OSError, ValueError) as exc:
        raise EngagementError(f"профиль не читается: {exc}") from exc
    profile = validate_profile(raw, source=path)
    profile["_name"] = os.path.splitext(os.path.basename(path))[0]
    profile["_path"] = os.path.abspath(path)
    return profile


def list_profiles():
    """[(name, path)] по всем PROFILE_DIRS; битые файлы пропускаются."""
    found, seen = [], set()
    for directory in _active_profile_dirs():
        try:
            names = sorted(os.listdir(directory))
        except OSError:
            continue
        for name in names:
            if not name.endswith(".json") or name.startswith("_"):
                continue
            path = os.path.join(directory, name)
            base = name[:-5]
            if base in seen:
                continue
            try:
                load_profile(path)
            except EngagementError:
                continue
            seen.add(base)
            found.append((base, path))
    return found


# ── скоуп ───────────────────────────────────────────────────────────────────

def scope_match(host, domains):
    """host (домен) против списка скоупа: exact или *.wildcard (субдомены)."""
    candidate = str(host or "").strip().lower().rstrip(".")
    if not candidate:
        return False
    for dom in domains or []:
        dom = str(dom).lower()
        if dom.startswith("*."):
            apex = dom[2:]
            if candidate == apex or candidate.endswith("." + apex):
                return True
        elif candidate == dom:
            return True
    return False


def effective_pace(pace, profile):
    """BB-режим: темп не быстрее профиля (берём более медленный из двух)."""
    profile_pace = (profile or {}).get("pace")
    if not profile_pace:
        return pace
    lo = max(float(pace[0]), float(profile_pace[0]))
    hi = max(float(pace[1]), float(profile_pace[1]))
    if lo > hi:
        lo = hi
    return (lo, hi)


def constraints_label(profile):
    """Короткая человеческая строка ограничений для GUI."""
    if not profile:
        return ""
    parts = [f"скоуп: {', '.join(profile['scope_domains'])}"]
    if profile.get("pace"):
        parts.append(f"темп ≥ {profile['pace'][0]:.0f}–{profile['pace'][1]:.0f} с")
    if profile.get("exploit_allowed") is True:
        parts.append("exploit разрешён профилем")
    else:
        parts.append("exploit/realmine выключены")
    return "; ".join(parts)


# ── хранилище режима (та же дисциплина, что allowlist_store) ────────────────

@contextlib.contextmanager
def _lock(exclusive=False):
    root, _eng, lock_path = _active_paths()
    os.makedirs(root, mode=0o700, exist_ok=True)
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _normalize(mode, profile_name, profile_path):
    mode = str(mode or MODE_COMBAT).strip().lower()
    if mode not in MODES:
        raise EngagementError(
            f"неизвестный режим прицела: {mode!r} (есть {', '.join(MODES)})")
    if mode != MODE_BB:
        return {"mode": mode, "profile": None, "profile_path": None}
    if not profile_path:
        raise EngagementError("bb-режим требует профиль программы")
    load_profile(profile_path)               # fail-closed: битый профиль не сохраняем
    return {"mode": MODE_BB, "profile": str(profile_name or ""),
            "profile_path": os.path.abspath(profile_path)}


def current():
    """Текущий режим. Отсутствующий файл = combat (исторический дефолт).
    Битый файл/ошибка нормализации = unknown (НЕ откат в combat: тихая
    эскалация режима недопустима — вызывающий обязан видеть unknown)."""
    _root, eng_path, _lock_path = _active_paths()
    with _lock():
        try:
            with open(eng_path, encoding="utf-8") as source:
                raw = json.load(source)
        except FileNotFoundError:
            return {"mode": MODE_COMBAT, "profile": None,
                    "profile_path": None}
        except (OSError, ValueError) as exc:
            return {"mode": "unknown", "error": str(exc)[:120],
                    "profile": None, "profile_path": None}
    try:
        return _normalize(raw.get("mode"), raw.get("profile"),
                          raw.get("profile_path"))
    except EngagementError as exc:
        return {"mode": "unknown", "error": str(exc)[:120],
                "profile": None, "profile_path": None}


def save(mode, profile_name=None, profile_path=None):
    """Атомарно сохранить режим; bb без валидного профиля не сохраняется."""
    data = _normalize(mode, profile_name, profile_path)
    root, eng_path, _lock_path = _active_paths()
    with _lock(exclusive=True):
        store.atomic_write_json(eng_path, data)
    audit({"event": "mode_change", "mode": data["mode"],
           "profile": data.get("profile")})
    return data


# ── validate-gate lite (rev 2.18) ────────────────────────────────────────────

def validate_gate_lite(result):
    """7Q-gate lite по подписанному результату run_shotgun — локально, без LLM.

    Полный гейт (7 вопросов с рассуждением) делает связка ABH/оператор; здесь —
    машинно проверяемый скелет: скоуп, доказательность, честность результата.
    Сбой разбора не роняет прогон: возвращает verdict "unknown".
    """
    try:
        import arsenal
    except ImportError:
        arsenal = None
    try:
        if not isinstance(result, dict) or "result" not in result:
            return {"verdict": "unknown", "checks": {}}
        stages = result.get("stages") or []
        kinds = [s.get("stage") for s in stages]
        value = result.get("result")
        checks = {
            "scope_stage": "scope" in kinds,
            "check_stage": "check" in kinds,
            "signed": bool(result.get("sig")),
            "taxonomy": value in ("delivered", "not_vulnerable", "not_tested",
                                  "inconclusive", "error", "timeout", "aborted",
                                  "no_applicable_cve", "target_forbidden",
                                  "configuration_error"),
        }
        if value == "delivered":
            verdict = "candidate_confirmed"
        elif value == "not_tested" and ("exploit_refused" in kinds
                                        or "module_unavailable" in kinds):
            verdict = "candidate_behavioral"
        elif value == "not_vulnerable":
            verdict = "negative"
        elif value == "target_forbidden":
            verdict = "blocked_out_of_scope"
        elif value in ("error", "configuration_error"):
            verdict = "invalid"
        else:
            verdict = "inconclusive"
        gate = {"verdict": verdict, "checks": checks}
        if arsenal is not None:
            try:
                gate["arsenal_present"] = len(arsenal.present())
            except Exception:
                pass
        return gate
    except Exception:
        return {"verdict": "unknown", "checks": {}}


# ── аудит (append-only) ─────────────────────────────────────────────────────

def audit(event):
    """Одна JSON-строка в engagement_audit.jsonl + audit_sink decisions.jsonl."""
    audit_path = _active_audit_path()
    clean = dict(event or {})
    try:
        import audit_sink
        clean = audit_sink.redact(clean)
    except Exception:
        pass
    try:
        directory = os.path.dirname(os.path.abspath(audit_path))
        os.makedirs(directory, mode=0o700, exist_ok=True)
        record = dict(clean)
        import time
        record["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        with open(audit_path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        try:
            os.chmod(audit_path, 0o600)
        except OSError:
            pass
    except OSError:
        pass
    try:
        import audit_sink
        if AUDIT_PATH != _INIT_AUDIT_PATH:
            base_dir = os.path.dirname(os.path.abspath(audit_path))
            audit_sink.record_event(clean, base_dir=base_dir)
        else:
            audit_sink.record_event(clean)
    except Exception:
        pass
