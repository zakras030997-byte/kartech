# -*- coding: utf-8 -*-
"""Явный сетевой выход (egress) «Картечи» (этап 2).

Конфигурация — <store>/egress.json (KARTECH_HOME или Application Support),
права 0o600, редактируется владельцем/CLI:

    {
      "default": "direct",
      "routes": {
        "waw": {"kind": "ssh_hop", "host": "root@<ip>", "port": 22,
                "key": "~/.ssh/<ключ>", "known_hosts": "~/.ssh/<known_hosts>",
                "hostkey_alias": "fleet-WAW",
                "options": ["BindInterface=en0", "GlobalKnownHostsFile=/dev/null"]},
        "tor": {"kind": "socks5", "host": "127.0.0.1", "port": 9050}
      }
    }

Правила:
- никаких скрытых значений по умолчанию: нет egress.json / маршрут не выбран
  → direct; выбранный маршрут не настроен → EgressConfigError («маршрут не
  настроен»), без тихого переключения на direct;
- виды: direct | socks5 | http_proxy | ssh_hop. ssh_hop — именованный маршрут
  с ключом и known_hosts; StrictHostKeyChecking=no и UserKnownHostsFile=/dev/null
  отклоняются; учётные данные прокси (user:pass@) в конфиге не хранятся;
- невалидный конфиг — ошибка (fail-closed), а не «разрешить прямое»;
- выбор маршрута фиксируется в аудите (effective.egress).

Интеграция в HTTP-вызовы — net_executor (этап 3); здесь только загрузка,
валидация, argv для ssh_hop и CLI-проверка доступности.
"""
from __future__ import annotations

import dataclasses
import json
import os
import re
import socket
import subprocess
import time

import store

SCHEMA_VERSION = 1
KINDS = ("direct", "socks5", "http_proxy", "ssh_hop")
DIRECT = "direct"
DEFAULT_NAME = "direct"

_ROUTE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
_OPTION_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]+=\S+$")
_FORBIDDEN_OPTIONS = {
    ("stricthostkeychecking", "no"), ("stricthostkeychecking", "off"),
    ("userknownhostsfile", "/dev/null"),
}
_PATH_TOKEN_RE = re.compile(r"(?:~|/)\S*")


class EgressConfigError(ValueError):
    """Конфиг egress невалиден или маршрут не настроен (fail-closed)."""

    def __init__(self, message: str, code: str = "egress_invalid"):
        super().__init__(message)
        self.code = code


@dataclasses.dataclass(frozen=True)
class Route:
    name: str
    kind: str
    host: str | None = None        # socks5/http_proxy: host; ssh_hop: [user@]host
    port: int | None = None
    key: str | None = None         # ssh_hop: путь к приватному ключу
    known_hosts: str | None = None
    hostkey_alias: str | None = None
    options: tuple = ()

    @property
    def is_direct(self) -> bool:
        return self.kind == DIRECT

    def describe(self) -> dict:
        """Краткое описание без путей к ключам (для CLI/аудита)."""
        out = {"name": self.name, "kind": self.kind,
               "host": self.host, "port": self.port}
        if self.kind == "ssh_hop":
            out["key"] = "задан" if self.key else "—"
            out["known_hosts"] = "задан" if self.known_hosts else "—"
            out["hostkey_alias"] = self.hostkey_alias
            out["options"] = list(self.options)
        return out


DIRECT_ROUTE = Route(name=DIRECT, kind=DIRECT)


@dataclasses.dataclass(frozen=True)
class EgressConfig:
    default: str
    routes: dict
    path: str
    loaded: bool = False          # False — файла не было (значения по умолчанию)


def config_path() -> str:
    return os.path.join(store.paths().root, "egress.json")


def _check_name(name, where) -> str:
    text = str(name or "").strip()
    if not _ROUTE_NAME_RE.fullmatch(text):
        raise EgressConfigError(
            f"egress.json: недопустимое имя маршрута {where}: {name!r}")
    return text


def _check_hostport(host, port, where, require_port=True, allow_user=False):
    """host[:port] для прокси или [user@]host для ssh_hop; без секретов."""
    host = str(host or "").strip()
    if not host:
        raise EgressConfigError(f"egress.json: {where}: не указан host")
    user = None
    if allow_user and "@" in host:
        user, _, host = host.rpartition("@")
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", user) or not host:
            raise EgressConfigError(f"egress.json: {where}: недопустимый user@host")
    if "@" in host or "://" in host or "/" in host or " " in host:
        raise EgressConfigError(
            f"egress.json: {where}: host должен быть именем/IP без userinfo, "
            "схемы и пути (учётные данные прокси в конфиге не хранятся)")
    if ":" in host:
        import ipaddress
        try:
            ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            raise EgressConfigError(
                f"egress.json: {where}: host — имя, IPv4 или IPv6 в скобках") from None
    port_num = _port(port, where, require_port)
    if user:
        host = f"{user}@{host}"
    return host, port_num


def _port(port, where, require_port=True):
    if port is None:
        if require_port:
            raise EgressConfigError(f"egress.json: {where}: не указан port")
        return None
    try:
        port_num = int(port)
    except (TypeError, ValueError):
        raise EgressConfigError(f"egress.json: {where}: port — число") from None
    if not 1 <= port_num <= 65535:
        raise EgressConfigError(f"egress.json: {where}: port вне 1..65535")
    return port_num


def _check_path(value, where, label) -> str:
    text = str(value or "").strip()
    if not text:
        raise EgressConfigError(f"egress.json: {where}: не указан {label}")
    if "\n" in text or "\x00" in text:
        raise EgressConfigError(f"egress.json: {where}: недопустимый путь {label}")
    return os.path.expanduser(text)


def _validate_route(name, raw) -> Route:
    where = f"routes[{name!r}]"
    if not isinstance(raw, dict):
        raise EgressConfigError(f"egress.json: {where}: ожидался объект")
    kind = str(raw.get("kind") or "").strip().lower()
    if kind not in KINDS:
        raise EgressConfigError(
            f"egress.json: {where}: неизвестный вид маршрута {kind!r} "
            f"(допустимо: {', '.join(KINDS)})")
    allowed = {"kind"}
    if kind == DIRECT:
        allowed |= set()
        host = port = key = known_hosts = alias = None
        options = ()
    elif kind in ("socks5", "http_proxy"):
        allowed |= {"host", "port"}
        host, port = _check_hostport(raw.get("host"), raw.get("port"), where)
        key = known_hosts = alias = None
        options = ()
    else:
        allowed |= {"host", "port", "key", "known_hosts", "hostkey_alias",
                    "options"}
        host, port = _check_hostport(raw.get("host"), raw.get("port", 22),
                                     where, require_port=False, allow_user=True)
        key = _check_path(raw.get("key"), where, "key (путь к ключу)")
        known_hosts = _check_path(raw.get("known_hosts"), where,
                                  "known_hosts")
        alias = str(raw.get("hostkey_alias") or "").strip() or None
        options_list = raw.get("options") or []
        if isinstance(options_list, str):
            options_list = [options_list]
        if not isinstance(options_list, list):
            raise EgressConfigError(f"egress.json: {where}: options — список")
        options = tuple(_check_option(item, where) for item in options_list)
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise EgressConfigError(
            f"egress.json: {where}: неизвестные поля: {', '.join(unknown)}")
    if alias and not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", alias):
        raise EgressConfigError(f"egress.json: {where}: недопустимый hostkey_alias")
    return Route(name=name, kind=kind, host=host, port=port, key=key,
                 known_hosts=known_hosts, hostkey_alias=alias, options=options)


def _check_option(item, where) -> str:
    text = str(item or "").strip()
    if not _OPTION_RE.fullmatch(text):
        raise EgressConfigError(
            f"egress.json: {where}: недопустимая опция ssh {item!r} (ожидалось Key=Value)")
    key, _, value = text.partition("=")
    if (key.lower(), value.lower()) in _FORBIDDEN_OPTIONS:
        raise EgressConfigError(
            f"egress.json: {where}: опция {text!r} запрещена (проверка host key "
            "не отключается)")
    return text


def validate(data) -> tuple:
    """Валидирует словарь egress.json → (default_name, routes)."""
    if not isinstance(data, dict):
        raise EgressConfigError("egress.json: ожидался объект")
    unknown = sorted(set(data) - {"default", "routes", "schema_version",
                                  "_описание"})
    if unknown:
        raise EgressConfigError(
            f"egress.json: неизвестные поля: {', '.join(unknown)}")
    routes_raw = data.get("routes")
    if routes_raw is None:
        routes_raw = {}
    if not isinstance(routes_raw, dict):
        raise EgressConfigError("egress.json: routes — объект имя → маршрут")
    routes = {}
    for name, raw in routes_raw.items():
        route = _validate_route(_check_name(name, "routes"), raw)
        if route.name == DIRECT:
            raise EgressConfigError(
                "egress.json: имя 'direct' зарезервировано для прямого выхода")
        routes[route.name] = route
    default = str(data.get("default") or DEFAULT_NAME).strip()
    if default == DIRECT:
        return DIRECT, routes
    if default not in routes:
        raise EgressConfigError(
            f"egress.json: default ссылается на неизвестный маршрут {default!r}",
            code="egress_not_configured")
    return default, routes


def load(path=None) -> EgressConfig:
    """Загрузка и валидация. Нет файла → direct без маршрутов. Битый → ошибка."""
    p = path or config_path()
    try:
        with open(p, encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        return EgressConfig(default=DIRECT, routes={}, path=p, loaded=False)
    except (OSError, ValueError) as exc:
        raise EgressConfigError(
            f"egress.json не читается (fail-closed): "
            f"{exc.__class__.__name__}") from None
    default, routes = validate(data)
    return EgressConfig(default=default, routes=routes, path=p, loaded=True)


def select(name=None, cfg: EgressConfig | None = None) -> Route:
    """Выбор маршрута: None → default из конфига; неизвестный → ошибка.

    Возвращает Route(kind=direct), если конфига нет/default=direct.
    """
    cfg = cfg if cfg is not None else load()
    chosen = str(name).strip() if name not in (None, "") else None
    if chosen is None:
        chosen = cfg.default
    if chosen == DIRECT:
        return DIRECT_ROUTE
    route = cfg.routes.get(chosen)
    if route is None:
        raise EgressConfigError(
            f"маршрут не настроен: {chosen!r} (egress.json: "
            f"{', '.join(sorted(cfg.routes)) or 'нет маршрутов'})",
            code="egress_not_configured")
    return route


def route_as_dict(route: Route) -> dict:
    """Конфигураторное представление маршрута (без пустых полей)."""
    out = {"kind": route.kind}
    if route.kind != DIRECT:
        out["host"] = route.host
        out["port"] = route.port
    if route.kind == "ssh_hop":
        out["key"] = route.key
        out["known_hosts"] = route.known_hosts
        if route.hostkey_alias:
            out["hostkey_alias"] = route.hostkey_alias
        if route.options:
            out["options"] = list(route.options)
    return out


def save(cfg: EgressConfig, path=None) -> str:
    """Атомарная запись конфига с правами 0o600."""
    data = {"schema_version": SCHEMA_VERSION, "default": cfg.default,
            "routes": {name: route_as_dict(route)
                       for name, route in cfg.routes.items()}}
    target = path or config_path()
    store.atomic_write_json(target, data)
    return target


def ssh_argv(route: Route, connect_timeout: float = 15.0) -> list:
    """argv для ssh-hop: BatchMode, StrictHostKeyChecking=yes, ключ и known_hosts.

    Никакого StrictHostKeyChecking=no: проверка host key обязательна.
    """
    if route.kind != "ssh_hop":
        raise EgressConfigError(
            f"маршрут {route.name!r} не является ssh_hop", code="egress_invalid")
    if not route.key or not route.known_hosts:
        raise EgressConfigError(
            f"маршрут {route.name!r}: не заданы key/known_hosts",
            code="egress_not_configured")
    argv = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", f"ConnectTimeout={int(connect_timeout)}",
            "-i", route.key,
            "-o", f"UserKnownHostsFile={route.known_hosts}"]
    if route.hostkey_alias:
        argv += ["-o", f"HostKeyAlias={route.hostkey_alias}"]
    for option in route.options:
        argv += ["-o", option]
    if route.port:
        argv += ["-p", str(route.port)]
    argv.append(route.host)
    return argv


def _redact_paths(text: str) -> str:
    """Срезает абсолютные пути и ~/-пути из сообщений об ошибках."""
    return _PATH_TOKEN_RE.sub("[path]", str(text or ""))


def test_route(route: Route, timeout: float = 5.0) -> dict:
    """Проверка доступности маршрутия (только по явному запросу владельца).

    direct — без сети; socks5/http_proxy — TCP-подключение к прокси;
    ssh_hop — `ssh … true` с BatchMode и проверкой host key. Ошибки не
    раскрывают пути к ключам.
    """
    started = time.monotonic()
    out = {"name": route.name, "kind": route.kind}
    try:
        if route.kind == DIRECT:
            out.update(ok=True, note="прямой выход — проверка не требуется")
        elif route.kind in ("socks5", "http_proxy"):
            with socket.create_connection((route.host, route.port),
                                          timeout=timeout):
                pass
            out.update(ok=True, note=f"{route.kind} {route.host}:{route.port} доступен")
        elif route.kind == "ssh_hop":
            argv = ssh_argv(route, connect_timeout=timeout) + ["true"]
            proc = subprocess.run(argv, capture_output=True, text=True,
                                  timeout=timeout + 15)
            if proc.returncode == 0:
                out.update(ok=True, note=f"ssh-hop {route.name} доступен")
            else:
                err = proc.stderr or ""
                lines = [line for line in err.splitlines() if line.strip()]
                detail = _redact_paths(lines[-1]) if lines else f"ssh rc={proc.returncode}"
                if "HOST IDENTIFICATION" in err or "host identification" in err:
                    out.update(ok=False, note="ssh-hop недоступен: host key сервера "
                                              "изменился (known_hosts устарел)")
                elif "Permission denied" in err:
                    out.update(ok=False, note="ssh-hop недоступен: ключ не принят "
                                              "(Permission denied)")
                else:
                    out.update(ok=False, note=f"ssh-hop {route.name} недоступен: {detail}")
        else:
            out.update(ok=False, note=f"неизвестный вид маршрута {route.kind}")
    except subprocess.TimeoutExpired:
        out.update(ok=False, note="таймаут подключения")
    except (OSError, ValueError, EgressConfigError) as exc:
        out.update(ok=False, note=_redact_paths(
            f"{route.kind} недоступен: {exc.__class__.__name__}"))
    out["duration_ms"] = int(round((time.monotonic() - started) * 1000))
    return out


def audit_selection(route: Route, tool=None, target=None, source="cli",
                    extra=None) -> None:
    """Зафиксировать выбранный egress в аудите: effective.egress."""
    try:
        import audit_sink
        event = {"event": "egress", "source": source,
                 "tool": tool or "egress_config", "target": target,
                 "decision": "allow", "code": "egress_selected",
                 "reason": f"выбран маршрут {route.name} ({route.kind})",
                 "effective": {"egress": route.name, "kind": route.kind}}
        if extra:
            event.update(extra)
        audit_sink.record_event(event)
    except Exception:
        pass
