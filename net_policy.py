# -*- coding: utf-8 -*-
"""Сетевая политика «Картечи» (этап 2): DNS-pin и проверка всех IP цели.

Правила:
- разрешение выполняется ОДИН раз на запрос (resolve_pinned / PinCache);
  подключение идёт к chosen по IP, повторного DNS-запроса нет;
- PDP проверяет и hostname, и КАЖДЫЙ полученный адрес (evaluate): metadata
  запрещён всегда, приватные/loopback/свои — по правилам режима;
- порядок адресов детерминированный (IPv4 → IPv6, по числовому значению);
- пустой ответ или ошибка резолвера — DnsError (fail-closed), а не «разрешить»;
- резолвер инъектируется (по умолчанию socket.getaddrinfo с таймаутом), чтобы
  тесты работали без сети.

Только стандартная библиотека. Комментарии и сообщения — по-русски.
"""
from __future__ import annotations

import dataclasses
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor

import self_guard

DEFAULT_RESOLVE_TIMEOUT = 2.0
NO_FAMILY = 0

__all__ = [
    "DnsError", "ResolvedTarget", "ResolvedVerdict", "PinCache",
    "resolve_pinned", "default_resolver", "normalize_host", "canonical_ip",
    "evaluate", "all_public",
]


class DnsError(ValueError):
    """Резолв не дал адресов или завершился ошибкой — отказ (fail-closed)."""


def normalize_host(value) -> str:
    """Нормализованный hostname/IP: схема, userinfo, порт, trailing dot сняты."""
    return self_guard._extract_host(str(value or "").strip()).lower().rstrip(".")


def canonical_ip(value):
    """IPv4Address/IPv6Address; IPv4-mapped IPv6 → IPv4. ValueError, если не IP."""
    ip = value if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)) \
        else ipaddress.ip_address(str(value).strip().strip("[]").split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def default_resolver(host, port=None, timeout=None) -> list:
    """socket.getaddrinfo с таймаутом (в отдельном потоке), SOCK_STREAM.

    Возвращает список строк-адресов (A/AAAA) без повторов; IPv4-mapped IPv6
    канонизируется в IPv4. Ошибка/таймаут — исключение наверх (fail-closed).
    """
    limit = DEFAULT_RESOLVE_TIMEOUT if timeout is None else float(timeout)
    with ThreadPoolExecutor(max_workers=1) as ex:
        fut = ex.submit(socket.getaddrinfo, host, port or 0, 0,
                        socket.SOCK_STREAM)
        infos = fut.result(timeout=limit)
    out = []
    for info in infos or ():
        try:
            ip = canonical_ip(info[4][0])
        except ValueError:
            continue
        text = str(ip)
        if text not in out:
            out.append(text)
    return out


def _sort_key(ip):
    return (ip.version, int(ip))


@dataclasses.dataclass(frozen=True)
class ResolvedTarget:
    host: str            # нормализованный hostname или IP
    is_ip: bool
    addrs: tuple         # все A/AAAA (v4+v6), детерминированный порядок
    chosen: str          # адрес, к которому будет подключение
    family: int          # socket.AF_INET / AF_INET6 (0 — без IP, напр. onion)

    def as_dict(self) -> dict:
        return {"host": self.host, "is_ip": self.is_ip,
                "addrs": list(self.addrs), "chosen": self.chosen,
                "family": self.family}


def resolve_pinned(host: str, port: int | None = None, *, resolver=None,
                   timeout=None) -> ResolvedTarget:
    """Разрешить хост один раз и закрепить адрес подключения.

    - IP-литерал (вкл. IPv4-mapped IPv6 и обфусцированные формы) — без DNS;
    - onion — без DNS (addrs пуст, family=0);
    - иначе — резолвер (инъекция или getaddrinfo); пусто/ошибка → DnsError.
    """
    h = normalize_host(host)
    if not h:
        raise DnsError("пустой хост")
    if h.endswith(".onion"):
        return ResolvedTarget(host=h, is_ip=False, addrs=(), chosen=h,
                              family=NO_FAMILY)
    literal = self_guard._ip_candidates(h)
    if literal:
        ips = []
        for cand in literal:
            canonical = canonical_ip(cand)
            if canonical not in ips:
                ips.append(canonical)
        ordered = sorted(ips, key=_sort_key)
        addrs = tuple(str(ip) for ip in ordered)
        chosen = ordered[0]
        return ResolvedTarget(host=h, is_ip=True, addrs=addrs, chosen=addrs[0],
                              family=socket.AF_INET if chosen.version == 4
                              else socket.AF_INET6)
    try:
        raw = default_resolver(h, port, timeout) if resolver is None \
            else resolver(h)
        found = []
        for item in raw or ():
            try:
                ip = canonical_ip(item)
            except ValueError:
                continue
            if ip not in found:
                found.append(ip)
    except DnsError:
        raise
    except Exception as exc:  # noqa: BLE001 — любая ошибка резолвера = отказ
        raise DnsError(f"резолв {h} не выполнен ({exc.__class__.__name__})") from None
    if not found:
        raise DnsError(f"резолв {h} не дал адресов")
    ordered = sorted(found, key=_sort_key)
    addrs = tuple(str(ip) for ip in ordered)
    chosen = ordered[0]
    return ResolvedTarget(host=h, is_ip=False, addrs=addrs, chosen=addrs[0],
                          family=socket.AF_INET if chosen.version == 4
                          else socket.AF_INET6)


class PinCache:
    """Один резолв на запрос: закреплённые адреса кэшируются по (host, port).

    Повторный вызов для того же хоста возвращает тот же ResolvedTarget —
    DNS rebinding (изменение ответа между проверкой и подключением) не
    проходит: подключение идёт к chosen из первого pin.
    """

    def __init__(self, resolver=None, timeout=None):
        self._resolver = resolver
        self._timeout = timeout
        self._cache = {}

    def resolve(self, host: str, port: int | None = None) -> ResolvedTarget:
        key = (normalize_host(host), port)
        if key not in self._cache:
            self._cache[key] = resolve_pinned(host, port, resolver=self._resolver,
                                              timeout=self._timeout)
        return self._cache[key]

    def get(self, host: str, port: int | None = None):
        return self._cache.get((normalize_host(host), port))

    def __len__(self):
        return len(self._cache)


@dataclasses.dataclass(frozen=True)
class ResolvedVerdict:
    """Классификация каждого полученного адреса (без сети и диска)."""
    addrs: tuple
    metadata: tuple = ()
    our: tuple = ()
    loopback: tuple = ()
    private: tuple = ()
    public: tuple = ()

    @property
    def has_private(self) -> bool:
        return bool(self.loopback or self.private)

    @property
    def forbidden(self) -> bool:
        return bool(self.metadata or self.our or self.has_private)


def evaluate(addrs) -> ResolvedVerdict:
    """Разложить адреса по классам: metadata > our > loopback > private > public."""
    verdict = {"metadata": [], "our": [], "loopback": [], "private": [],
               "public": []}
    ordered = []
    for item in addrs or ():
        try:
            ip = canonical_ip(item)
        except ValueError:
            continue
        text = str(ip)
        if text in ordered:
            continue
        ordered.append(text)
        if self_guard._is_metadata_host(text):
            verdict["metadata"].append(text)
        elif self_guard._is_our_ip(ip):
            verdict["our"].append(text)
        elif self_guard._is_loopback_ip(ip):
            verdict["loopback"].append(text)
        elif self_guard._is_private_ip(ip):
            verdict["private"].append(text)
        else:
            verdict["public"].append(text)
    return ResolvedVerdict(addrs=tuple(ordered),
                           metadata=tuple(verdict["metadata"]),
                           our=tuple(verdict["our"]),
                           loopback=tuple(verdict["loopback"]),
                           private=tuple(verdict["private"]),
                           public=tuple(verdict["public"]))


def all_public(addrs) -> bool:
    """True, только если каждый адрес — публичный (не metadata/наш/приватный)."""
    verdict = evaluate(addrs)
    return bool(verdict.public) and not verdict.forbidden
