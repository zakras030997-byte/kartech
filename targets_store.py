# -*- coding: utf-8 -*-
"""Реестр целей «Картечи» (этап 1): targets.json, schema_version 2.

Записи: kind (cidr|ip|domain|url|onion), value, zone (private|public|onion),
purpose (lab|own_asset|bb|client|other), consent, owner_override, expires,
note, added, tags, legacy.

Правила:
- зона вычисляется автоматически и не может быть занижена вручную;
- consent.given=true обязателен для zone=private/onion и purpose in
  (lab, own_asset, client), кроме legacy-импорта;
- секреты в note/tags: явные признаки блокируются, длинные base64-строки
  маскируются;
- истёкшая запись (expires < now) не действует (fail-closed);
- миграция старых allowlist.json / onion_allow.txt идемпотентна, оригиналы
  не изменяются и не удаляются, их копии кладутся в legacy/.

Этап 2 (свои активы и приватные сети):
- metadata-адреса не могут быть целью (metadata_denied); 0.0.0.0/0 и ::/0
  запрещены всегда; публичная сеть с purpose lab/own_asset/client требует
  явного owner_override (с override — предупреждение и отметка в аудите);
- каждое добавление/удаление/подтверждение/изменение срока пишется в
  audit/decisions.jsonl (tool=targets_store, code=consent_changed) без
  значений секретов;
- consent_entry создаёт новую ревизию consent, не переписывая историю;
- флаги записи: allow_private_dns (домен может резолвиться в приватный IP —
  только own/combat) и tls_insecure (только purpose=lab, только own).
"""
from __future__ import annotations

import dataclasses
import ipaddress
import json
import os
import re
import secrets
import shutil
import time
import urllib.parse

import store

ROOT = os.path.dirname(os.path.abspath(__file__))
SCHEMA_VERSION = 2
KINDS = ("cidr", "ip", "domain", "url", "onion")
ZONES = ("private", "public", "onion")
PURPOSES = ("lab", "own_asset", "bb", "client", "other")
CONSENT_PURPOSES = ("lab", "own_asset", "client")


def _forbidden_ips():
    """Адреса, исключённые приказом владельца — self_guard_policy.json: forbidden_ips.
    Цель и любая покрывающая её сеть отклоняются; IPv4-mapped IPv6 — тоже."""
    try:
        import self_guard
        return [ipaddress.ip_address(str(x).strip())
                for x in (self_guard.load_policy().get("forbidden_ips") or [])
                if str(x).strip()]
    except Exception:
        return []


# Совместимость: GUI (kartech_tab) показывает первый исключённый адрес как «KZ_IP».
KZ_IP = next((str(x) for x in _forbidden_ips()), None)
_BASE32_RE = re.compile(r"^[a-z2-7]+$")
_B64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_EXPLICIT_SECRET_RE = re.compile(
    r"(?i)(bearer\s+\S|password\s*[=:]|passwd\s*[=:]|token\s*[=:]|"
    r"secret\s*[=:]|api[_-]?key\s*[=:]|authorization\s*:|cookie\s*:|"
    r"private\s+key|-----begin\s+[a-z ]*private)")
_ULID_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


class TargetStoreError(ValueError):
    pass


@dataclasses.dataclass
class MigrationReport:
    imported: int = 0
    skipped: int = 0
    sources: list = dataclasses.field(default_factory=list)
    errors: list = dataclasses.field(default_factory=list)
    legacy_copied: list = dataclasses.field(default_factory=list)

    def as_dict(self):
        return dataclasses.asdict(self)

    def __str__(self):
        return ("миграция целей: импортировано %d, пропущено %d, источников %d, "
                "ошибок %d" % (self.imported, self.skipped, len(self.sources),
                               len(self.errors)))


# ── ID ───────────────────────────────────────────────────────────────────────

def _ulid() -> str:
    ts_ms = int(time.time() * 1000) & ((1 << 48) - 1)
    rand = secrets.token_bytes(10)
    value = (ts_ms << 80) | int.from_bytes(rand, "big")
    chars = []
    for _ in range(26):
        chars.append(_ULID_ALPHABET[value & 31])
        value >>= 5
    return "tgt_" + "".join(reversed(chars))


# ── Нормализация ─────────────────────────────────────────────────────────────

def _canonical_ip(value):
    ip = ipaddress.ip_address(str(value or "").strip().strip("[]"))
    return ip.ipv4_mapped if ip.version == 6 and ip.ipv4_mapped else ip


def validate_cidr(text):
    """Канонический CIDR; host bits в сети НЕ расширяют разрешение молча."""
    raw = str(text or "").strip()
    if not raw:
        raise TargetStoreError("Пустое поле. Впиши IP своего сервера или сеть.")
    try:
        if "/" not in raw:
            address = _canonical_ip(raw)
            raw = f"{address}/{address.max_prefixlen}"
        network = ipaddress.ip_network(raw.strip("[]"), strict=True)
    except ValueError:
        try:
            canonical = ipaddress.ip_network(raw.strip("[]"), strict=False)
            hint = f" Укажи адрес сети: {canonical}."
        except ValueError:
            hint = ""
        raise TargetStoreError(
            "Не похоже на строгий IP/CIDR. Для одиночного сервера используй "
            f"/32 или /128.{hint}") from None
    if network.prefixlen == 0:
        raise TargetStoreError("0.0.0.0/0 и ::/0 нельзя добавить как цель: "
                               "согласие на «весь интернет» не выдаётся.")
    for forbidden in _forbidden_ips():
        mapped = (ipaddress.ip_address("::ffff:" + str(forbidden))
                  if forbidden.version == 4 else None)
        if ((network.version == forbidden.version and forbidden in network)
                or (mapped is not None and network.version == 6 and mapped in network)):
            raise TargetStoreError("Адрес исключён приказом владельца "
                                   "(self_guard_policy.json: forbidden_ips), включая "
                                   "покрывающие сети и IPv4-mapped IPv6.")
    if network.version == 6 and network.prefixlen >= 96:
        first, last = network.network_address, network.broadcast_address
        if first.ipv4_mapped and last.ipv4_mapped:
            network = ipaddress.ip_network(
                (first.ipv4_mapped, network.prefixlen - 96), strict=True)
    return str(network)


def _normalize_ip(text) -> str:
    raw = str(text or "").strip().strip("[]")
    if "/" in raw:
        raise TargetStoreError("Для kind=ip укажи одиночный адрес без /маски.")
    try:
        address = _canonical_ip(raw)
    except ValueError:
        raise TargetStoreError("Не похоже на IP-адрес.") from None
    canonical = validate_cidr(str(address))
    if "/" in canonical and not canonical.endswith(
            "/32" if address.version == 4 else "/128"):
        raise TargetStoreError("Недопустимый IP-адрес.")
    return str(address)


def _normalize_domain(text) -> str:
    raw = str(text or "").strip().lower()
    if raw.endswith("."):
        raw = raw[:-1]
    if not raw or len(raw) > 253:
        raise TargetStoreError("Недопустимый домен.")
    wildcard = raw.startswith("*.")
    if wildcard:
        raw = raw[2:]
    if (not raw or "/" in raw or ":" in raw or "@" in raw
            or raw.startswith(".") or "*" in raw):
        raise TargetStoreError("Недопустимый домен: укажи домен или *.домен.")
    labels = raw.split(".")
    if len(labels) < 2:
        raise TargetStoreError("Недопустимый домен: нужно хотя бы две метки.")
    out = []
    for label in labels:
        if not label or len(label) > 63 or label.startswith("-") or label.endswith("-"):
            raise TargetStoreError("Недопустимый домен.")
        try:
            ascii_label = label.encode("idna").decode("ascii")
        except UnicodeError:
            raise TargetStoreError("Недопустимый домен (IDNA).") from None
        if not re.fullmatch(r"[a-z0-9-]{1,63}", ascii_label):
            raise TargetStoreError("Недопустимый домен.")
        out.append(ascii_label)
    result = ".".join(out)
    return "*." + result if wildcard else result


def _normalize_onion(text, legacy=False) -> str:
    host = str(text or "").strip().lower().rstrip(".")
    if not host.endswith(".onion"):
        raise TargetStoreError("Onion-адрес должен оканчиваться на .onion.")
    stem = host[:-6]
    if stem.startswith("*.") or not stem or "." in stem:
        raise TargetStoreError("Недопустимый onion-адрес.")
    if len(stem) == 56:
        if not _BASE32_RE.fullmatch(stem):
            raise TargetStoreError("Недопустимый onion v3 (ожидается base32).")
        return host
    if len(stem) == 16:
        if not _BASE32_RE.fullmatch(stem):
            raise TargetStoreError("Недопустимый onion v2 (ожидается base32).")
        if not legacy:
            raise TargetStoreError(
                "Onion v2 устарел; допустим только явный импорт legacy.")
        return host
    raise TargetStoreError("Onion v3 — 56 символов base32 + .onion.")


def _normalize_url(text) -> str:
    raw = str(text or "").strip()
    parts = urllib.parse.urlsplit(raw)
    if parts.scheme.lower() not in ("http", "https"):
        raise TargetStoreError("URL цели: допустимы только http/https.")
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise TargetStoreError("URL цели: не указан хост.")
    if host.endswith(".onion"):
        return _normalize_onion(host)
    try:
        return _normalize_ip(host)
    except TargetStoreError:
        pass
    return _normalize_domain(host)


def _infer_kind(value) -> str:
    raw = str(value or "").strip()
    low = raw.lower()
    if low.startswith("http://") or low.startswith("https://"):
        return "url"
    if low.endswith(".onion"):
        return "onion"
    if "/" in raw:
        try:
            ipaddress.ip_network(raw, strict=False)
            return "cidr"
        except ValueError:
            pass
    if "/" not in raw:
        try:
            _canonical_ip(raw)
            return "ip"
        except ValueError:
            pass
    return "domain"


def normalize_target(kind, value, legacy=False):
    """Нормализует kind/value; ставит kind автоматически, если он None."""
    if kind is None:
        kind = _infer_kind(value)
    kind = str(kind).strip().lower()
    if kind not in KINDS:
        raise TargetStoreError("Неизвестный вид цели: %r" % (kind,))
    if kind == "cidr":
        return kind, validate_cidr(value)
    if kind == "ip":
        return kind, _normalize_ip(value)
    if kind == "domain":
        return kind, _normalize_domain(value)
    if kind == "url":
        return kind, _normalize_url(value)
    return kind, _normalize_onion(value, legacy=legacy)


# ── Классификация зон ────────────────────────────────────────────────────────

def _network_is_private(net):
    import self_guard
    for candidate in (net.network_address, net.broadcast_address):
        if self_guard.is_private(candidate):
            return True
    try:
        for subnet in self_guard.POLICY.get("private_subnets", []):
            sn = ipaddress.ip_network(subnet, strict=False)
            if sn.version == net.version and net.overlaps(sn):
                return True
    except ValueError:
        pass
    return False


def classify(value) -> str:
    """Зона цели: private | public | onion."""
    raw = str(value or "").strip()
    if not raw:
        return "public"
    low = raw.lower()
    if low.endswith(".onion") or ".onion/" in low or ".onion:" in low:
        return "onion"
    if "/" in raw and "://" not in raw:
        try:
            net = ipaddress.ip_network(raw, strict=False)
            return "private" if _network_is_private(net) else "public"
        except ValueError:
            pass
    if "://" in raw:
        host = urllib.parse.urlsplit(raw).hostname or ""
        if host.lower().rstrip(".").endswith(".onion"):
            return "onion"
    import self_guard
    cls = self_guard.classify(raw)
    if cls in ("metadata", "private", "loopback"):
        return "private"
    if cls == "onion":
        return "onion"
    # our_asset: домен/публичный IP остаётся public; наш onion — onion.
    try:
        host = self_guard._extract_host(raw)
    except Exception:
        host = raw.lower()
    if host.endswith(".onion"):
        return "onion"
    return "public"


_ZONE_RANK = {"public": 0, "private": 1, "onion": 1}


# ── Секреты, согласие, срок ──────────────────────────────────────────────────

def _check_text(label, text):
    if _EXPLICIT_SECRET_RE.search(text):
        raise TargetStoreError(
            f"{label}: похоже на секрет (пароль/токен/ключ) — запись отклонена.")
    if _B64_RE.search(text):
        text = _B64_RE.sub("[MASKED]", text)
    return text


def sanitize_note(note) -> str:
    text = str(note or "")
    text = _check_text("note", text)
    return text[:300]


def _sanitize_tags(tags) -> list:
    if tags is None:
        return []
    if isinstance(tags, str):
        tags = [tags]
    if not isinstance(tags, (list, tuple, set)):
        raise TargetStoreError("tags — список строк.")
    out = []
    for item in list(tags)[:20]:
        text = _check_text("tags", str(item))[:60]
        if text and text not in out:
            out.append(text)
    return out


def _normalize_consent(consent) -> dict:
    if consent is None:
        return {"given": False, "by": None, "at": None, "ref": None}
    if isinstance(consent, bool):
        raise TargetStoreError("consent — объект {given, by, at, ref}.")
    if not isinstance(consent, dict):
        raise TargetStoreError("consent — объект {given, by, at, ref}.")
    given = bool(consent.get("given"))
    return {
        "given": given,
        "by": (str(consent["by"])[:100] if consent.get("by") else None),
        "at": (str(consent["at"])[:40] if consent.get("at") else None),
        "ref": (str(consent["ref"])[:200] if consent.get("ref") else None),
    }


def _parse_expires(value):
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise TargetStoreError("expires — ISO-дата/время или null.")
    raw = value.strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
        raw = raw + "T23:59:59+00:00"
    elif raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        import datetime
        dt = datetime.datetime.fromisoformat(raw)
    except ValueError:
        raise TargetStoreError("expires: неверная ISO-дата/время.") from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    dt = dt.astimezone(datetime.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _expires_ts(entry) -> float:
    expires = entry.get("expires")
    if not expires:
        return None
    try:
        import datetime
        raw = str(expires)
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.timestamp()
    except Exception:
        return float("-inf")  # fail-closed: битый срок = истёк


def is_expired(entry, now=None) -> bool:
    ts = _expires_ts(entry)
    if ts is None:
        return False
    return ts < (time.time() if now is None else float(now))


# ── Опасные записи и аудит согласий (этап 2) ────────────────────────────────

DANGEROUS_PURPOSES = CONSENT_PURPOSES


def _now_iso() -> str:
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).isoformat(
        timespec="seconds").replace("+00:00", "Z")


def check_dangerous(kind, value, zone, purpose, owner_override, legacy):
    """Защита от опасных записей (этап 2, п. 2.1).

    - metadata-адреса не могут быть целью ни в каком виде (metadata_denied);
    - 0.0.0.0/0 и ::/0 запрещены всегда (validate_cidr);
    - публичная СЕТЬ (не одиночный адрес) с purpose lab/own_asset/client
      требует явного owner_override; с override — разрешена, но вызывающий
      код предупреждает и помечает запись в аудите.
    Возвращает None или строку предупреждения.
    """
    if self_guard_classify(value) == "metadata":
        raise TargetStoreError(
            "metadata_denied: служебный адрес облачных метаданных нельзя "
            "добавить как цель.")
    if legacy:
        return None
    if (kind == "cidr" and zone == "public"
            and purpose in DANGEROUS_PURPOSES):
        try:
            network = ipaddress.ip_network(value, strict=False)
            is_network = network.prefixlen < network.max_prefixlen
        except ValueError:
            is_network = False
        if is_network:
            if not owner_override:
                raise TargetStoreError(
                    f"Публичная сеть {value} с назначением {purpose} требует "
                    "явного owner_override (подтверждение владельца, что это "
                    "его актив/стенд/заказчик).")
            return ("public_network_override: добавлена публичная сеть "
                    f"{value} с назначением {purpose} по owner_override")
    return None


def self_guard_classify(value) -> str:
    import self_guard
    return self_guard.classify(value)


def _audit_consent(action, entry, source=None, warning=None):
    """Событие согласия в audit/decisions.jsonl: tool=targets_store,
    decision=allow, code=consent_changed. Только имена аргументов и
    служебные поля записи; note/tags и значения секретов не пишутся."""
    try:
        import audit_sink
        consent = entry.get("consent") or {}
        ref = str(consent.get("ref") or "").strip()
        event = {
            "event": "consent_changed",
            "source": source or "cli",
            "tool": "targets_store",
            "target": entry.get("value"),
            "zone": entry.get("zone"),
            "decision": "allow",
            "code": "consent_changed",
            "reason": f"{action}: {entry.get('kind')} "
                      f"purpose={entry.get('purpose')}",
            "arg_keys": ["action", "entry_id", "kind", "zone", "purpose",
                         "owner_override", "expires", "consent.given",
                         "consent.by", "ref", "legacy"],
            "action": action,
            "entry_id": entry.get("id"),
            "kind": entry.get("kind"),
            "value": entry.get("value"),
            "purpose": entry.get("purpose"),
            "owner_override": bool(entry.get("owner_override")),
            "expires": entry.get("expires"),
            "consent_given": bool(consent.get("given")),
            "consent_by": consent.get("by"),
            "ref": audit_sink.redact(ref[:120]) if ref else None,
            "legacy": bool(entry.get("legacy")),
        }
        if warning:
            event["warning"] = warning
        audit_sink.record_event(event)
    except Exception:
        pass


# ── Хранилище ────────────────────────────────────────────────────────────────

def _targets_path():
    return store.paths().targets


def _load_raw_unlocked():
    path = _targets_path()
    try:
        with open(path, encoding="utf-8") as handle:
            raw = json.load(handle)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise TargetStoreError(f"targets.json повреждён/не читается: {exc}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("entries"), list):
        raise TargetStoreError("targets.json: ожидался объект с entries.")
    for index, entry in enumerate(raw["entries"]):
        if not isinstance(entry, dict):
            raise TargetStoreError(f"targets.json[{index}]: не объект")
        for key in ("id", "kind", "value", "zone", "purpose"):
            if key not in entry:
                raise TargetStoreError(f"targets.json[{index}]: нет поля {key}")
    return raw


def _save_unlocked(data):
    store.atomic_write_json(_targets_path(), data)


def _legacy_sources(p):
    sources = []
    root_allow = os.path.join(ROOT, "allowlist.json")
    store_allow = os.path.join(p.root, "allowlist.json")
    if os.path.isfile(store_allow):
        sources.append(("allowlist", store_allow, "allowlist.json"))
    if os.path.isfile(root_allow) and os.path.abspath(root_allow) != os.path.abspath(store_allow):
        sources.append(("allowlist", root_allow, "root-allowlist.json"))
    store_onion = p.onion_allow
    root_onion = os.path.join(ROOT, "onion_allow.txt")
    if os.path.isfile(store_onion):
        sources.append(("onion_allow", store_onion, "onion_allow.txt"))
    elif os.path.isfile(root_onion):
        sources.append(("onion_allow", root_onion, "root-onion_allow.txt"))
    return sources


def _copy_legacy(src, dest_dir, dest_name):
    os.makedirs(dest_dir, mode=0o700, exist_ok=True)
    dest = os.path.join(dest_dir, dest_name)
    try:
        if os.path.exists(dest):
            with open(src, "rb") as a, open(dest, "rb") as b:
                if a.read() == b.read():
                    return dest
        shutil.copy2(src, dest)
        try:
            os.chmod(dest, 0o600)
        except OSError:
            pass
    except OSError:
        return None
    return dest


def _existing_keys(entries):
    return {(e.get("kind"), e.get("value"), e.get("zone"), e.get("purpose"))
            for e in entries}


def _make_entry(kind, value, zone, purpose, consent, owner_override, expires,
                note, tags, legacy, added=None, entry_id=None,
                allow_private_dns=False, tls_insecure=False):
    computed = classify(value)
    if zone is not None:
        zone = str(zone).strip().lower()
        if zone not in ZONES:
            raise TargetStoreError("Неизвестная зона цели: %r" % (zone,))
        if _ZONE_RANK[zone] < _ZONE_RANK[computed]:
            raise TargetStoreError(
                f"Зону нельзя занизить: для {value!r} зона = {computed}.")
    zone = computed
    purpose = str(purpose or "other").strip().lower()
    if purpose not in PURPOSES:
        raise TargetStoreError("Неизвестное назначение цели: %r" % (purpose,))
    check_dangerous(kind, value, zone, purpose, bool(owner_override), legacy)
    if tls_insecure and purpose != "lab":
        raise TargetStoreError(
            "tls_insecure допустим только для записей purpose=lab (локальный "
            "стенд); в bb TLS всегда проверяется.")
    consent = _normalize_consent(consent)
    if (not legacy and
            (zone in ("private", "onion") or purpose in CONSENT_PURPOSES)
            and not consent["given"]):
        raise TargetStoreError(
            "Для этой цели требуется согласие (consent.given=true).")
    expires_norm = _parse_expires(expires)
    note_clean = sanitize_note(note)
    tags_clean = _sanitize_tags(tags)
    ts = float(added) if added is not None else time.time()
    entry = {
        "id": entry_id or _ulid(),
        "kind": kind,
        "value": value,
        "zone": zone,
        "purpose": purpose,
        "consent": consent,
        "owner_override": bool(owner_override),
        "expires": expires_norm,
        "note": note_clean,
        "added": ts,
        "tags": tags_clean,
        "legacy": bool(legacy),
    }
    if allow_private_dns:
        entry["allow_private_dns"] = True
    if tls_insecure:
        entry["tls_insecure"] = True
    return entry


def _parse_onion_line(line):
    raw = line.strip()
    if not raw or raw.startswith("#"):
        return None
    low = raw.lower()
    if low.endswith(".onion"):
        return "onion", _normalize_onion(raw, legacy=True)
    try:
        if "/" in raw:
            return "cidr", validate_cidr(raw)
        return "ip", _normalize_ip(raw)
    except TargetStoreError:
        pass
    try:
        return "domain", _normalize_domain(raw)
    except TargetStoreError:
        pass
    try:
        return "url", _normalize_url(raw)
    except TargetStoreError:
        return None


def _import_legacy_unlocked(data, p):
    """Импорт legacy-файлов в data (in-memory). Возвращает MigrationReport."""
    report = MigrationReport()
    if not os.path.exists(p.targets):
        pass
    existing = data["entries"]
    keys = _existing_keys(existing)
    sources = _legacy_sources(p)
    for kind_src, path, copy_name in sources:
        report.sources.append(path)
        copied = _copy_legacy(path, p.legacy_dir, copy_name)
        if copied:
            report.legacy_copied.append(copied)
        try:
            if kind_src == "allowlist":
                with open(path, encoding="utf-8") as handle:
                    raw = json.load(handle)
                if isinstance(raw, dict):
                    raw = raw.get("entries")
                if not isinstance(raw, list):
                    report.errors.append(f"{path}: ожидался список")
                    continue
                items = []
                for item in raw:
                    if isinstance(item, str):
                        item = {"cidr": item}
                    if not isinstance(item, dict):
                        continue
                    items.append((item.get("cidr") or "", item.get("note") or "",
                                  item.get("added")))
                for cidr_value, note, added in items:
                    try:
                        value = validate_cidr(cidr_value)
                        try:
                            clean_note = sanitize_note(note)
                        except TargetStoreError:
                            clean_note = "[note удалён: секрет]"
                        entry = _make_entry(
                            "cidr", value, None, "other", None, False, None,
                            clean_note, (), True, added=added)
                    except (TargetStoreError, TypeError, ValueError) as exc:
                        report.errors.append(f"{path}: {cidr_value!r}: {exc}")
                        continue
                    key = (entry["kind"], entry["value"], entry["zone"],
                           entry["purpose"])
                    if key in keys:
                        report.skipped += 1
                        continue
                    keys.add(key)
                    existing.append(entry)
                    report.imported += 1
            else:
                with open(path, encoding="utf-8") as handle:
                    lines = handle.readlines()
                for line in lines:
                    parsed = _parse_onion_line(line)
                    if parsed is None:
                        if line.strip() and not line.strip().startswith("#"):
                            report.errors.append(f"{path}: не разобрана строка "
                                                 f"{line.strip()[:60]!r}")
                        continue
                    kind, value = parsed
                    try:
                        entry = _make_entry(kind, value, None, "other", None,
                                            False, None, "legacy onion_allow",
                                            (), True)
                    except TargetStoreError as exc:
                        report.errors.append(f"{path}: {value!r}: {exc}")
                        continue
                    key = (entry["kind"], entry["value"], entry["zone"],
                           entry["purpose"])
                    if key in keys:
                        report.skipped += 1
                        continue
                    keys.add(key)
                    existing.append(entry)
                    report.imported += 1
        except OSError as exc:
            report.errors.append(f"{path}: {exc}")
    if report.sources:
        store.ensure_version(migrated_from=report.sources)
    return report


def _load_or_init_unlocked(p):
    raw = _load_raw_unlocked()
    if raw is not None:
        return raw
    data = {"schema_version": SCHEMA_VERSION, "entries": []}
    if _legacy_sources(p):
        _import_legacy_unlocked(data, p)
        _save_unlocked(data)
        return data
    return data


def migrate_legacy(paths=None) -> MigrationReport:
    """Импорт legacy-файлов allowlist.json / onion_allow.txt в targets.json."""
    p = paths if paths is not None else store.paths()
    with store.file_lock(p.targets + ".lock", exclusive=True):
        raw = _load_raw_unlocked()
        data = raw if raw is not None else {
            "schema_version": SCHEMA_VERSION, "entries": []}
        report = _import_legacy_unlocked(data, p)
        if raw is None or report.imported or report.sources:
            data["schema_version"] = SCHEMA_VERSION
            _save_unlocked(data)
    return report


# ── Операции ─────────────────────────────────────────────────────────────────

def _read_snapshot(p):
    """Чтение targets.json; авто-миграция при отсутствии — только под
    эксклюзивной блокировкой (shared-лок не даёт права писать)."""
    with store.file_lock(p.targets + ".lock", exclusive=False):
        raw = _load_raw_unlocked()
    if raw is not None:
        return raw
    with store.file_lock(p.targets + ".lock", exclusive=True):
        return _load_or_init_unlocked(p)


def list_entries(zone=None, purpose=None, include_expired=False, now=None):
    p = store.paths()
    data = _read_snapshot(p)
    entries = list(data["entries"])
    out = []
    for entry in entries:
        if not include_expired and is_expired(entry, now):
            continue
        if zone is not None and entry.get("zone") != zone:
            continue
        if purpose is not None and entry.get("purpose") != purpose:
            continue
        out.append(dict(entry))
    return out


def get_entry(entry_id):
    p = store.paths()
    data = _read_snapshot(p)
    for entry in data["entries"]:
        if entry.get("id") == entry_id:
            return dict(entry)
    return None


def add_entry(kind=None, value=None, zone=None, purpose="other", consent=None,
              owner_override=False, expires=None, note="", tags=(),
              legacy=False, allow_private_dns=False, tls_insecure=False,
              source="cli"):
    """Добавить цель. Возвращает (entry, created). Дубликат не создаётся.

    allow_private_dns — разрешить доменной записи резолвиться в приватный IP
    (только own/combat, см. policy_engine); tls_insecure — только для
    purpose=lab. Создание записи пишется в аудит (consent_changed).
    """
    if value is None and kind is not None and str(kind).lower() not in KINDS:
        value, kind = kind, None
    if value is None or str(value).strip() == "":
        raise TargetStoreError("Пустое значение цели.")
    kind_norm, value_norm = normalize_target(kind, value, legacy=legacy)
    entry = _make_entry(kind_norm, value_norm, zone, purpose, consent,
                        owner_override, expires, note, tags, legacy,
                        allow_private_dns=allow_private_dns,
                        tls_insecure=tls_insecure)
    warning = check_dangerous(entry["kind"], entry["value"], entry["zone"],
                              entry["purpose"], entry["owner_override"], legacy)
    p = store.paths()
    with store.file_lock(p.targets + ".lock", exclusive=True):
        data = _load_or_init_unlocked(p)
        for existing in data["entries"]:
            if (existing.get("kind") == entry["kind"]
                    and existing.get("value") == entry["value"]
                    and existing.get("zone") == entry["zone"]
                    and existing.get("purpose") == entry["purpose"]):
                return dict(existing), False
        data["entries"].append(entry)
        data["schema_version"] = SCHEMA_VERSION
        _save_unlocked(data)
        created_entry = dict(entry)
    _audit_consent("add", created_entry, source=source, warning=warning)
    return created_entry, True


def remove_entry(target_or_id, source="cli"):
    """Удалить запись по id или значению цели. Возвращает (entries, removed)."""
    key = str(target_or_id or "").strip()
    if not key:
        raise TargetStoreError("Пустой идентификатор цели.")
    match_cidr = None
    try:
        match_cidr = validate_cidr(key)
    except TargetStoreError:
        match_cidr = None
    p = store.paths()
    with store.file_lock(p.targets + ".lock", exclusive=True):
        data = _load_or_init_unlocked(p)
        remaining, removed, removed_entries = [], False, []
        for entry in data["entries"]:
            hit = entry.get("id") == key or entry.get("value") == key
            if not hit and match_cidr and entry.get("value") == match_cidr:
                hit = True
            if hit:
                removed = True
                removed_entries.append(dict(entry))
            else:
                remaining.append(entry)
        if removed:
            data["entries"] = remaining
            _save_unlocked(data)
        out = ([dict(e) for e in remaining], removed)
    for entry in removed_entries:
        _audit_consent("remove", entry, source=source)
    return out


_UNSET = object()


def consent_entry(entry_id, consent=None, expires=_UNSET, by=None, ref=None,
                  source="cli"):
    """Подтвердить согласие по записи (новая ревизия consent).

    Предыдущая ревизия сохраняется в consent_history записи, а событие —
    в аудите; срок (expires) можно задать/снять одновременно. История
    согласий не переписывается.
    """
    key = str(entry_id or "").strip()
    if not key:
        raise TargetStoreError("Пустой идентификатор цели.")
    expires_norm = _UNSET if expires is _UNSET else _parse_expires(expires)
    if consent is None:
        consent = {"given": True, "by": by or "owner", "at": _now_iso(),
                   "ref": ref}
    consent = _normalize_consent(consent)
    if not consent["given"]:
        raise TargetStoreError("consent_entry подтверждает согласие: given=true.")
    p = store.paths()
    with store.file_lock(p.targets + ".lock", exclusive=True):
        data = _load_or_init_unlocked(p)
        for entry in data["entries"]:
            if entry.get("id") == key:
                previous = entry.get("consent") or {}
                if previous.get("given") or previous.get("at"):
                    history = [dict(item) for item in
                               (entry.get("consent_history") or [])]
                    history.append(dict(previous))
                    entry["consent_history"] = history[-20:]
                entry["consent"] = consent
                if expires_norm is not _UNSET:
                    entry["expires"] = expires_norm
                _save_unlocked(data)
                updated = dict(entry)
                break
        else:
            raise TargetStoreError("Запись цели не найдена.")
    _audit_consent("consent" if expires_norm is _UNSET else "consent+expires",
                   updated, source=source)
    return updated


def update_entry_expiry(entry_id, expires, source="cli"):
    """Изменить/снять срок действия записи (expires=None снимает срок)."""
    key = str(entry_id or "").strip()
    if not key:
        raise TargetStoreError("Пустой идентификатор цели.")
    expires_norm = _parse_expires(expires)
    p = store.paths()
    with store.file_lock(p.targets + ".lock", exclusive=True):
        data = _load_or_init_unlocked(p)
        for entry in data["entries"]:
            if entry.get("id") == key:
                entry["expires"] = expires_norm
                _save_unlocked(data)
                updated = dict(entry)
                break
        else:
            raise TargetStoreError("Запись цели не найдена.")
    _audit_consent("expires", updated, source=source)
    return updated


def update_entry_note(entry_id, note):
    clean = sanitize_note(note)
    p = store.paths()
    with store.file_lock(p.targets + ".lock", exclusive=True):
        data = _load_or_init_unlocked(p)
        for entry in data["entries"]:
            if entry.get("id") == entry_id:
                entry["note"] = clean
                _save_unlocked(data)
                return dict(entry)
    raise TargetStoreError("Запись цели не найдена.")


def _domain_matches(host, pattern):
    if pattern.startswith("*."):
        apex = pattern[2:]
        return host == apex or host.endswith("." + apex)
    return host == pattern


def find_matches(host_or_ip, now=None, ips=None, include_expired=False):
    """Найти действующие записи, покрывающие host/ip (CIDR, домен, wildcard)."""
    import self_guard
    entries = list_entries(include_expired=include_expired, now=now)
    if not entries:
        return []
    raw = str(host_or_ip or "").strip()
    host = self_guard._extract_host(raw) if raw else ""
    candidates = []
    for ip in list(ips or []):
        try:
            cand = _canonical_ip(ip)
            if cand not in candidates:
                candidates.append(cand)
        except ValueError:
            continue
    for cand in self_guard._ip_candidates(host):
        canonical = cand.ipv4_mapped if (isinstance(cand, ipaddress.IPv6Address)
                                         and cand.ipv4_mapped) else cand
        if canonical not in candidates:
            candidates.append(canonical)
    domain_host = None
    if host and not candidates and not host.endswith(".onion"):
        try:
            domain_host = _normalize_domain(host)
        except TargetStoreError:
            domain_host = None
    elif host and host.endswith(".onion"):
        domain_host = host.lower().rstrip(".")
    elif host and candidates:
        try:
            domain_host = _normalize_domain(host)
        except TargetStoreError:
            domain_host = None
    matches = []
    for entry in entries:
        kind = entry.get("kind")
        value = str(entry.get("value") or "")
        hit = False
        if kind == "cidr":
            try:
                net = ipaddress.ip_network(value, strict=False)
            except ValueError:
                continue
            for cand in candidates:
                if net.version == cand.version and cand in net:
                    hit = True
                    break
        elif kind == "ip":
            try:
                target_ip = _canonical_ip(value)
            except ValueError:
                continue
            for cand in candidates:
                if cand == target_ip:
                    hit = True
                    break
        elif kind == "onion":
            if domain_host and domain_host.endswith(".onion") and domain_host == value.lower():
                hit = True
        elif kind in ("domain", "url"):
            if domain_host:
                try:
                    pattern = _normalize_domain(value)
                except TargetStoreError:
                    pattern = value.lower()
                if _domain_matches(domain_host, pattern):
                    hit = True
        if hit:
            matches.append(dict(entry))
    return matches
