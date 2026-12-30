# -*- coding: utf-8 -*-
"""self_guard.py — самозащита инфраструктуры «Картечь».

Подключённые клиенты работают через наши инструменты, но не должны иметь
возможности атаковать саму платформу: наши onion, серверы, внутренние
сети и домены. Модуль проверяет цель BEFORE любого действия инструмента.

Принципы:
1. Никаких сетевых запросов по умолчанию (resolve=False).
2. Запрещены не только НАШИ активы, но и любые приватные диапазоны —
   клиент не должен сканировать внутреннюю сеть через платформу.
3. Раскрываются обходы: десятичная/восьмеричная/hex-запись IP, ведущие
   нули, URL-кодирование и двойное кодирование, короткие формы (127.1),
   IPv4-mapped IPv6 (::ffff:127.0.0.1), userinfo, порты, trailing dot.
4. Пустая цель разрешена — не все инструменты требуют цель (cve_lookup).

Политика читается из self_guard_policy.json рядом с модулем; отсутствующие
ключи дополняются встроенными значениями по умолчанию.

API:
    check_target(target, resolve=False) -> (allowed, reason)
    check_args(args, tool=None, resolve=False) -> (allowed, reason)
    is_private(addr) -> bool
    load_policy() / POLICY
    audit_denial(tool, target, reason)  — журнал .artefacts/self_guard_denials.jsonl

Классификация (этап 1–2): metadata | private | loopback | our_asset | onion |
public. Приватными считаются RFC1918/loopback/link-local/ULA/CGNAT/benchmark/
multicast/reserved/site-local, а также IPv4-mapped IPv6 (::ffff:a.b.c.d).

Только стандартная библиотека. Комментарии и сообщения — по-русски.
"""
from __future__ import annotations

import datetime
import ipaddress
import json
import os
import re
import socket
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.abspath(__file__))

__all__ = [
    "check_target", "check_args", "is_private", "classify",
    "load_policy", "POLICY", "audit_denial", "iter_target_values",
    "TARGET_KEYS",
]

# ---------------------------------------------------------------------------
# Политика: встроенные значения по умолчанию + self_guard_policy.json
# ---------------------------------------------------------------------------

DEFAULT_POLICY = {
    # Свои адреса — только в self_guard_policy.json (см. пример в корне). Здесь пусто:
    # у открытой сборки нет «нашей» инфраструктуры.
    "our_onions": [],
    "our_ips": [],
    "our_subnets": [],
    "our_domains": [],
    # Приватные/служебные диапазоны ЛЮБЫХ сетей — запрет для всех клиентов.
    "private_subnets": [
        "127.0.0.0/8",          # loopback
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",       # link-local
        "0.0.0.0/8",            # «эта сеть», включая 0.0.0.0
        "255.255.255.255/32",   # broadcast
        "100.64.0.0/10",        # CGNAT (RFC 6598)
        "198.18.0.0/15",        # benchmark (RFC 2544)
        "224.0.0.0/4",          # multicast
        "240.0.0.0/4",          # reserved
        "::1/128",              # IPv6 loopback
        "::/128",               # unspecified
        "fc00::/7",             # IPv6 ULA
        "fe80::/10",            # IPv6 link-local
        "fec0::/10",            # IPv6 site-local (устарел, служебный)
        "ff00::/8",             # IPv6 multicast
    ],
    "protected_ports": [2052, 2053, 9090, 9091, 18083],
    # Адреса, исключённые приказом владельца: цель и покрывающая сеть отклоняются
    # реестром целей; IPv4-mapped IPv6 — тоже.
    "forbidden_ips": [],
    "resolve_timeout": 2.0,
}

POLICY = {}


def load_policy():
    """Читает self_guard_policy.json рядом с модулем и дополняет дефолтами.

    Файл может переопределить любой ключ; отсутствующие ключи берутся из
    DEFAULT_POLICY. Ошибка чтения/разбора не ломает модуль — дефолты.
    """
    global POLICY
    policy = {k: (list(v) if isinstance(v, list) else v)
              for k, v in DEFAULT_POLICY.items()}
    path = os.path.join(ROOT, "self_guard_policy.json")
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            for k, v in data.items():
                policy[k] = v
    except (OSError, ValueError):
        pass
    POLICY = policy
    return policy


# ---------------------------------------------------------------------------
# Нормализация цели
# ---------------------------------------------------------------------------

_OPAQUE_SCHEME_RE = re.compile(r"^(?:monero|bitcoin|mailto|tel):")
_NUM_PART_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")


def _extract_host(target: str) -> str:
    """Выделяет hostname/IP из URL, host:port, голого адреса и т.п.

    Срезает схему (http://, https://, socks5://, monero: и любую другую),
    userinfo, путь/запрос/фрагмент, порт, trailing dot; приводит к нижнему
    регистру. Раскрывает URL-кодирование, в том числе двойное.
    """
    s = str(target).strip()
    # Многократное декодирование: %2531 -> %31 -> 1 (двойное кодирование).
    for _ in range(4):
        decoded = urllib.parse.unquote(s)
        if decoded == s:
            break
        s = decoded
    s = s.lower()
    # Управляющие символы (включая \x00) не должны маскировать адрес.
    s = "".join(ch for ch in s if ch.isprintable()).strip()
    s = s.replace("\\", "/")
    # Схему срезаем только при «://» либо у известных непрозрачных схем.
    # Иначе голый IPv6 (fc00::1) ошибочно принимался бы за «схему fc00:».
    if "://" in s:
        s = s.split("://", 1)[1]
    else:
        m = _OPAQUE_SCHEME_RE.match(s)
        if m:
            s = s[m.end():]
    #Authority — всё до пути/запроса/фрагмента.
    authority = re.split(r"[/?#]", s, maxsplit=1)[0]
    if "@" in authority:  # userinfo: user:pass@host
        authority = authority.rsplit("@", 1)[1]
    host = authority
    if host.startswith("["):  # IPv6 в скобках: [::1]:8080
        end = host.find("]")
        if end != -1:
            host = host[1:end]
    elif host.count(":") == 1:  # host:port (не голый IPv6)
        h, p = host.rsplit(":", 1)
        if p.isdigit():
            host = h
    return host.rstrip(".")


def _parse_inet_aton(parts, mode):
    """Разбирает числовую запись IP в стиле inet_aton.

    mode='auto': 0x… — hex, ведущий 0 — восьмеричная, иначе десятичная.
    mode='dec': все части десятичные (ведущие нули игнорируются).
    Поддерживает 1–4 части: 2130706433, 127.1, 0x7f.0.0.1, 0177.0.0.1.
    Возвращает IPv4Address или None.
    """
    vals = []
    for p in parts:
        try:
            if mode == "dec":
                v = int(p, 10)
            elif p.startswith(("0x", "0X")):
                v = int(p, 16)
            elif len(p) > 1 and p.startswith("0"):
                v = int(p, 8)
            else:
                v = int(p, 10)
        except ValueError:
            return None
        vals.append(v)
    n = len(vals)
    for v in vals[:-1]:
        if not 0 <= v < 256:
            return None
    if not 0 <= vals[-1] < 256 ** (5 - n):
        return None
    total = vals[-1]
    for i, v in enumerate(vals[:-1]):
        total |= v << (8 * (3 - i))
    try:
        return ipaddress.IPv4Address(total)
    except ValueError:
        return None


def _ip_candidates(host: str):
    """Все правдоподобные IP-интерпретации строки.

    Обычный IP, IPv4-mapped IPv6, а также обфусцированные формы
    (decimal/octal/hex, ведущие нули, короткие записи). Для неоднозначных
    форм (ведущие нули) возвращаются ОБЕ интерпретации — консервативно:
    если хотя бы одна попадает под запрет, цель запрещается.
    """
    out = []
    h = host
    if ":" in h and "%" in h:  # IPv6 zone id: fe80::1%eth0
        h = h.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(h)
        out.append(ip)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            out.append(ip.ipv4_mapped)
        return out
    except ValueError:
        pass
    parts = h.split(".")
    if 1 <= len(parts) <= 4 and all(_NUM_PART_RE.match(p) for p in parts):
        for mode in ("auto", "dec"):
            ip = _parse_inet_aton(parts, mode)
            if ip is not None and ip not in out:
                out.append(ip)
    return out


# ---------------------------------------------------------------------------
# Критические запреты: облачные метаданные и свои активы
# ---------------------------------------------------------------------------

METADATA_IPS = ("169.254.169.254", "fd00:ec2::254", "100.100.100.200")
METADATA_HOSTS = (
    "metadata.google.internal", "metadata", "metadata.goog",
    "instance-data", "instance-data.ec2.internal", "metadata.azure.com",
)


def _canon_ip(ip):
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def _is_metadata_host(host) -> bool:
    """Служебные адреса/имена облачных метаданных (запрещены всегда)."""
    h = str(host or "").strip().lower().rstrip(".")
    if not h:
        return False
    if h in METADATA_HOSTS:
        return True
    targets = []
    for raw in METADATA_IPS:
        try:
            targets.append(_canon_ip(ipaddress.ip_address(raw)))
        except ValueError:
            continue
    for cand in _ip_candidates(h):
        canonical = _canon_ip(cand)
        if canonical in targets:
            return True
    return False


def _is_our_ip(ip) -> bool:
    candidate = _canon_ip(ip)
    for ours in POLICY.get("our_ips", []):
        try:
            if candidate == _canon_ip(ipaddress.ip_address(ours)):
                return True
        except ValueError:
            continue
    for net in POLICY.get("our_subnets", []):
        try:
            network = ipaddress.ip_network(net, strict=False)
            if network.version == candidate.version and candidate in network:
                return True
        except ValueError:
            continue
    return False


def _is_our_onion(host) -> bool:
    h = str(host or "").strip().lower().rstrip(".")
    if not h.endswith(".onion"):
        return False
    stem = h[:-6]
    for ours in POLICY.get("our_onions", []):
        our = str(ours).strip().lower().rstrip(".")
        if our.endswith(".onion"):
            our = our[:-6]
        if stem == our:
            return True
    return False


def _is_our_domain(host) -> bool:
    h = str(host or "").strip().lower().rstrip(".")
    for domain in POLICY.get("our_domains", []):
        d = str(domain).strip().lower().rstrip(".")
        if d and (h == d or h.endswith("." + d)):
            return True
    return False


def _is_loopback_ip(ip) -> bool:
    canonical = _canon_ip(ip)
    try:
        return canonical.is_loopback
    except AttributeError:
        return False


def classify(value) -> str:
    """Чистая классификация цели без сети и диска.

    Возвращает: metadata | private | loopback | our_asset | onion | public.
    """
    if value is None:
        return "public"
    text = str(value).strip()
    if not text:
        return "public"
    host = _extract_host(text)
    if not host:
        return "public"
    if _is_metadata_host(host):
        return "metadata"
    if host.endswith(".onion"):
        return "our_asset" if _is_our_onion(host) else "onion"
    if _is_our_domain(host):
        return "our_asset"
    candidates = _ip_candidates(host)
    for ip in candidates:
        if _is_our_ip(ip):
            return "our_asset"
    for ip in candidates:
        if _is_private_ip(ip):
            return "loopback" if _is_loopback_ip(ip) else "private"
    return "public"


# ---------------------------------------------------------------------------
# Проверки
# ---------------------------------------------------------------------------

def _is_private_ip(ip) -> bool:
    """Приватный/служебный адрес: private_subnets политики + свойства ipaddress.

    IPv4-mapped IPv6 (::ffff:127.0.0.1) проверяется по вложенному IPv4;
    multicast/reserved/unspecified/site-local считаются служебными (этап 2).
    """
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        if _is_private_ip(ip.ipv4_mapped):
            return True
    for attr in ("is_multicast", "is_reserved", "is_unspecified"):
        if getattr(ip, attr, False):
            return True
    if isinstance(ip, ipaddress.IPv6Address) and getattr(ip, "is_site_local", False):
        return True
    for net in POLICY.get("private_subnets", []):
        try:
            if ip in ipaddress.ip_network(net, strict=False):
                return True
        except ValueError:
            continue
    return False


def is_private(addr) -> bool:
    """Приватный/loopback/link-local адрес (см. private_subnets политики).

    Принимает строку или объект ipaddress; обфусцированные числовые формы
    тоже раскрываются. Нераспознанная строка — False.
    """
    if isinstance(addr, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return _is_private_ip(addr)
    try:
        return _is_private_ip(ipaddress.ip_address(str(addr)))
    except ValueError:
        cands = _ip_candidates(str(addr).strip().lower().rstrip("."))
        return any(_is_private_ip(c) for c in cands)


def _ip_verdict(ip):
    """Запрет по нашим IP/подсетям и любым приватным диапазонам."""
    ips = [ip]
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ips.append(ip.ipv4_mapped)
    for candidate in ips:
        for ours in POLICY.get("our_ips", []):
            try:
                if candidate == ipaddress.ip_address(ours):
                    return False, "запрещено: цель относится к защищаемой инфраструктуре"
            except ValueError:
                continue
        for net in POLICY.get("our_subnets", []):
            try:
                if candidate in ipaddress.ip_network(net, strict=False):
                    # номер нашей подсети наружу не отдаём — единая формулировка
                    return False, "запрещено: цель относится к защищаемой инфраструктуре"
            except ValueError:
                continue
        if _is_private_ip(candidate):
            return False, ("запрещено: приватный/внутренний диапазон "
                           f"({candidate}) — сканирование внутренних сетей запрещено")
    return True, ""


def _resolve_host(host: str):
    """Опциональный DNS-резолв с таймаутом. По умолчанию НЕ вызывается."""
    timeout = float(POLICY.get("resolve_timeout", 2.0))
    try:
        with ThreadPoolExecutor(max_workers=1) as ex:
            fut = ex.submit(socket.getaddrinfo, host, None)
            infos = fut.result(timeout=timeout)
        seen = []
        for info in infos:
            addr = info[4][0]
            try:
                ip = ipaddress.ip_address(addr.split("%", 1)[0])
            except ValueError:
                continue
            if ip not in seen:
                seen.append(ip)
        return seen
    except Exception:
        return []


def _check_target_legacy(target: str, resolve: bool = False):
    """Прежняя hazard-проверка цели через PDP в режиме совместимости.

    Оставлена как тонкая обёртка для старых вызовов; логика запретов —
    только в policy_engine.decide (ctx mode=compat).
    """
    if target is None or not str(target).strip():
        return True, "цель не задана — проверка не требуется"
    try:
        import policy_engine
        decision = policy_engine.decide(
            "check_target", {"target": str(target)},
            policy_engine.compat_context(), resolve=resolve, audit=False)
    except Exception as exc:  # noqa: BLE001
        return False, f"PDP недоступен (fail-closed): {exc}"
    if decision.allow:
        return True, decision.reason or "цель не относится к защищаемой инфраструктуре"
    return False, decision.reason or decision.code


def check_target(target: str, resolve: bool = False, ctx=None):
    """Проверка цели. Без ctx — PDP в режиме совместимости (hazard)."""
    if target is None or not str(target).strip():
        return True, "цель не задана — проверка не требуется"
    try:
        import policy_engine
        if ctx is None:
            ctx = policy_engine.compat_context()
            decision = policy_engine.decide(
                "check_target", {"target": str(target)}, ctx,
                resolve=resolve, audit=False)
        else:
            decision = policy_engine.decide(
                "check_target", {"target": str(target)}, ctx, resolve=resolve)
    except Exception as exc:  # noqa: BLE001
        return False, f"PDP недоступен (fail-closed): {exc}"
    if decision.allow:
        return True, decision.reason or "разрешено PDP"
    return False, decision.reason or decision.code


# Поля аргументов инструмента, в которых могут лежать цели.
TARGET_KEYS = {
    "target", "url", "host", "ip", "domain",
    "hosts", "targets", "endpoint", "uri", "addr",
    "base", "probe_url", "endpoint_url",
    "target_ip", "target_host", "target_url", "hostname",
    "cidr", "onion", "fqdn",
}


def iter_target_values(args: dict):
    """Генератор значений целевых полей аргументов (как старый walk)."""
    if not isinstance(args, dict):
        return

    def visit(value):
        if isinstance(value, str):
            yield value
        elif isinstance(value, (list, tuple, set)):
            for item in value:
                yield from visit(item)
        elif isinstance(value, dict):
            yield from walk(value)

    def walk(d):
        for key, value in d.items():
            if isinstance(key, str) and key.lower() in TARGET_KEYS:
                yield from visit(value)
            elif isinstance(value, dict):
                yield from walk(value)
            elif isinstance(value, (list, tuple)):
                for item in value:
                    if isinstance(item, dict):
                        yield from walk(item)

    yield from walk(args)


def _legacy_check_args(args, tool=None, resolve=False):
    """Совместимость: hazard-проверка аргументов через PDP (compat)."""
    return check_args(args, tool=tool, resolve=resolve, ctx=None)


def check_args(args: dict, tool: str = None, resolve: bool = False, ctx=None):
    """Проверка целей в аргументах инструмента через единый PDP.

    Без ctx — PDP в режиме совместимости (hazard: metadata/свои/private,
    прежнее поведение test_self_guard), с записью отказа в аудит при
    указанном tool. С ctx — полный policy_engine.decide с режимом/скоупом.
    Ошибка загрузки/решения — fail-closed.
    """
    if not isinstance(args, dict):
        return True, "аргументы не словарь — нечего проверять"
    compat = ctx is None
    try:
        import policy_engine
        if compat:
            ctx = policy_engine.compat_context()
        decision = policy_engine.decide(
            tool or "check_args", args, ctx, resolve=resolve,
            audit=not compat)
    except Exception as exc:  # noqa: BLE001
        reason = f"PDP недоступен (fail-closed): {exc}"
        if tool:
            audit_denial(tool, "", reason)
        return False, reason
    if decision.allow:
        if compat:
            return True, "цели в аргументах не найдены или все внешние"
        return True, decision.reason or "разрешено PDP"
    if tool:
        audit_denial(tool, decision.target or "", decision.reason)
    return False, decision.reason or decision.code


# ---------------------------------------------------------------------------
# Журнал запретов
# ---------------------------------------------------------------------------

def _now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(
        timespec="seconds").replace("+00:00", "Z")


def audit_denial(tool, target, reason):
    """Дописывает запрет в .artefacts/self_guard_denials.jsonl и audit_sink.

    Никогда не падает: ошибки записи молча игнорируются, чтобы журнал
    не мог сломать работу инструмента.
    """
    try:
        import audit_sink
        clean_target = audit_sink.redact(target)
        clean_reason = audit_sink.redact(reason)
    except Exception:
        clean_target = str(target)
        clean_reason = str(reason)
    try:
        directory = os.path.join(ROOT, ".artefacts")
        os.makedirs(directory, exist_ok=True)
        record = {
            "ts": _now_iso(),
            "tool": str(tool),
            "target": clean_target,
            "reason": clean_reason,
        }
        path = os.path.join(directory, "self_guard_denials.jsonl")
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    except Exception:
        pass
    try:
        import audit_sink
        audit_sink.record_denial(tool, target, reason, source="self_guard")
    except Exception:
        pass


# Политика загружается при импорте; load_policy() можно вызвать повторно.
load_policy()
