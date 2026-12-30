# -*- coding: utf-8 -*-
"""Единый PDP «Картечи» (этап 1): можно ли выполнять действие над целью.

Все пути (GUI, MCP stdio, HTTP-bridge, CLI, планировщик, Onion) спрашивают
решение здесь. Порядок вычисления:
  1. cloud metadata — запрет всегда (metadata_denied);
  2. режим/инструмент (mode_unknown, mode_passive, exploit_forbidden_bb);
  3. свои активы (own_asset_no_override / consent_expired);
  4. приватные сети (private_no_consent / consent_expired);
  4а. публичное имя, резолвящееся в приватный/loopback IP (DNS rebinding):
      bb/passive — resolves_private; own/combat — consent-запись на IP/CIDR
      или доменная запись с consent и allow_private_dns=true;
  5. публичные цели: bb — scope/exclude (out_of_scope); own/combat — запись
     с consent.given (not_in_own_targets); passive — разрешено;
  6. onion: только own/combat + запись zone=onion с consent; bb — отказ;
  7. истёкшая запись не действует (consent_expired);
  8. флаги эксплуатации в bb запрещены (exploit_forbidden_bb).

DNS-pin (этап 2): при resolve=True имя разрешается ОДИН раз на запрос
(net_policy.resolve_pinned / PinCache), PDP проверяет каждый полученный IP,
пустой ответ/ошибка — dns_error (fail-closed). Подключение выполняется к
chosen без повторного резолва (net_executor — этап 3).
"""
from __future__ import annotations

import dataclasses
import ipaddress

import audit_sink
import net_policy
import self_guard
import targets_store

MODES = ("passive", "bb", "own", "combat")
COMPAT_MODE = "compat"


def compat_context(source: str = "compat") -> "Context":
    """Явный hazard-контекст совместимости для legacy-гейтов этапа 1.

    Действуют только безусловные запреты (metadata/свои активы/private/
    loopback); режимы, скоуп и согласие не проверяются. Используется
    self_guard.check_args(ctx=None) и гейтами shotgun/onion/scheduler,
    пока они не переведены на полный PDP (этапы 3/8/9).
    """
    return Context(mode=COMPAT_MODE, source=source)

PASSIVE_TOOLS = frozenset({
    "cve_intel", "cve_lookup", "exploit_match", "recon_internetdb",
    "recon_oas", "recon_sourcemaps", "recon_subdomains", "recon_wayback",
    "recon_assets", "window_detect", "scan_report", "build_report",
    "scope_status", "schedule_list", "schedule_results",
})

EXPLOIT_TOOLS = frozenset({"onion_exploit", "sim_defender", "steal_capture"})
_EXPLOIT_WORDS = frozenset({"exploit", "attack", "strike"})


@dataclasses.dataclass(frozen=True)
class Context:
    mode: str
    profile: dict | None = None
    project_id: str | None = None
    license: dict | None = None
    source: str = "gui"
    tenant: str | None = None


@dataclasses.dataclass(frozen=True)
class Decision:
    allow: bool
    code: str
    reason: str
    decision_id: str
    target: str | None
    zone: str | None
    effective: dict


@dataclasses.dataclass(frozen=True)
class TargetClass:
    raw: str
    host: str
    zone: str
    cls: str
    is_metadata: bool
    is_our_asset: bool
    is_onion: bool
    resolved_ips: tuple = ()
    resolve_error: bool = False
    resolves_private: bool = False          # публичное имя → приватный IP
    pinned: object = None                   # net_policy.ResolvedTarget


def _canon_ip(ip):
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def _pinned_get(pinned, host, resolver=None):
    """Закреплённый резолв из контекста запроса: PinCache, словарь или новый pin."""
    if isinstance(pinned, net_policy.PinCache):
        return pinned.resolve(host)
    if isinstance(pinned, dict):
        key = (net_policy.normalize_host(host), None)
        if key not in pinned:
            pinned[key] = net_policy.resolve_pinned(host, resolver=resolver)
        return pinned[key]
    return net_policy.resolve_pinned(host, resolver=resolver)


def _zone_for(host, cls, resolved_ips):
    if host.endswith(".onion"):
        return "onion"
    if cls in ("metadata", "private", "loopback"):
        return "private"
    for ip in self_guard._ip_candidates(host):
        if self_guard._is_private_ip(ip):
            return "private"
    for ip in resolved_ips or ():
        if self_guard._is_private_ip(ip):
            return "private"
    return "public"


def classify_target(value, resolve=False, resolver=None, pinned=None) -> TargetClass:
    """Классифицирует цель: зона, класс, metadata/our/onion, resolved IP (DNS-pin).

    resolve=True: имя разрешается один раз (pinned — PinCache/словарь контекста
    запроса), проверяется каждый адрес; ошибка/пустой ответ — resolve_error.
    """
    raw = "" if value is None else str(value).strip()
    if not raw:
        return TargetClass(raw=raw, host="", zone="public", cls="public",
                           is_metadata=False, is_our_asset=False,
                           is_onion=False, resolved_ips=())
    host = self_guard._extract_host(raw)
    cls = self_guard.classify(raw)
    resolved = []
    resolve_error = False
    pinned_target = None
    is_ip_literal = bool(self_guard._ip_candidates(host))
    if (resolve and host and cls not in ("metadata", "our_asset")
            and not is_ip_literal and not host.endswith(".onion")):
        try:
            pinned_target = _pinned_get(pinned, host, resolver)
            verdict = net_policy.evaluate(pinned_target.addrs)
            resolved = [ipaddress.ip_address(item) for item in verdict.addrs]
            if verdict.metadata:
                cls = "metadata"
            elif verdict.our:
                cls = "our_asset"
            elif verdict.has_private:
                cls = "loopback" if (verdict.loopback and not verdict.private) \
                    else "private"
        except Exception:
            resolved = []
            resolve_error = True
        if not resolved:
            resolve_error = True
    zone = _zone_for(host, cls, resolved)
    is_onion = host.endswith(".onion")
    resolves_private = bool(
        resolve and resolved and not resolve_error and not is_ip_literal
        and not is_onion and cls in ("private", "loopback")
        and self_guard.classify(host) == "public")
    return TargetClass(
        raw=raw,
        host=host,
        zone=zone,
        cls=cls,
        is_metadata=(cls == "metadata" or self_guard._is_metadata_host(host)),
        is_our_asset=(cls == "our_asset"),
        is_onion=is_onion,
        resolved_ips=tuple(resolved),
        resolve_error=resolve_error,
        resolves_private=resolves_private,
        pinned=pinned_target,
    )


def default_context(source: str = "gui") -> Context:
    """Контекст из engagement.json; ошибка чтения — mode=unknown (fail-closed)."""
    try:
        import engagement
        cur = engagement.current()
    except Exception:
        return Context(mode="unknown", source=source)
    mode = str(cur.get("mode") or "unknown")
    profile = None
    if mode == "bb" and cur.get("profile_path"):
        try:
            import engagement
            profile = engagement.load_profile(cur["profile_path"])
        except Exception:
            profile = None
    return Context(mode=mode, profile=profile, source=source)


def _effective(ctx: Context) -> dict:
    profile = ctx.profile if isinstance(ctx.profile, dict) else None
    pace = None
    headers = {}
    if ctx.mode == "bb" and profile:
        if profile.get("pace"):
            try:
                pace = (float(profile["pace"][0]), float(profile["pace"][1]))
            except (TypeError, IndexError, ValueError):
                pace = None
        headers = dict(profile.get("headers") or {})
    if ctx.mode in ("own", "combat"):
        exploit_allowed = True
    elif ctx.mode == "bb":
        exploit_allowed = bool((profile or {}).get("exploit_allowed") is True)
    else:
        exploit_allowed = False
    return {
        "mode": ctx.mode,
        "pace": pace,
        "headers": headers,
        "tls_verify": True,
        "exploit_allowed": exploit_allowed,
        "max_rps": (profile or {}).get("max_rps") if ctx.mode == "bb" else None,
    }


def _targets_from_args(args):
    out = []
    for value in self_guard.iter_target_values(args if isinstance(args, dict) else {}):
        text = str(value).strip()
        if text and text not in out:
            out.append(text)
    return out


def _subscriber_compat(ctx: Context) -> bool:
    """Переходная совместимость подписчиков MCP HTTP (этапы 1 -> 3/9).

    Профиль тарифа (mcp/profiles/*.json) содержит tools_allowed, но не
    scope_domains; пока скоуп подписчика не подключён (этапы 3/9), для
    публичных/onion-целей scope-проверка отложена, а hazard-запреты
    (metadata/private/свои активы) PDP продолжает применять.
    """
    return (ctx.source == "mcp_http" and ctx.license is not None
            and isinstance(ctx.profile, dict)
            and bool(ctx.profile.get("tools_allowed"))
            and not ctx.profile.get("scope_domains"))


def _is_exploit_request(tool: str, args: dict) -> bool:
    if str(tool) in EXPLOIT_TOOLS:
        return True
    if not isinstance(args, dict):
        return False
    if args.get("exploit") is True or args.get("attack") is True:
        return True
    for key in ("mode", "action"):
        val = args.get(key)
        if isinstance(val, str) and val.strip().lower() in _EXPLOIT_WORDS:
            return True
    return False


def _has_consent(entry) -> bool:
    consent = entry.get("consent")
    return isinstance(consent, dict) and consent.get("given") is True


def _lab_tls_insecure(entry) -> bool:
    """tls_verify=false допустим только для явной записи purpose=lab."""
    return (entry.get("purpose") == "lab" and entry.get("tls_insecure") is True
            and _has_consent(entry))


def _private_dns_allowed(entry) -> bool:
    """Доменная запись с consent и явным allow_private_dns=true (по умолчанию нет)."""
    return (entry.get("kind") in ("domain", "url")
            and entry.get("allow_private_dns") is True and _has_consent(entry))


def decide(tool: str, args: dict, ctx: Context | None = None, *,
           resolve: bool = False, resolver=None, audit: bool = True,
           pinned=None) -> Decision:
    """Главное решение PDP для инструмента и его аргументов.

    pinned — PinCache/словарь контекста запроса: один резолв на запрос,
    повторного DNS-запроса при проверке той же цели нет (DNS-pin).
    """
    if ctx is None:
        ctx = default_context("gui")
    if not isinstance(args, dict):
        args = {}
    tool_name = str(tool or "unknown")
    decision_id = audit_sink.new_id()
    effective = _effective(ctx)
    targets = _targets_from_args(args)
    first_target = None
    first_zone = None
    tls_insecure_ok = True   # tls_verify=False только если все цели — lab с tls_insecure

    def finish(allow, code, reason, target=None, zone=None):
        decision = Decision(
            allow=bool(allow), code=code, reason=reason,
            decision_id=decision_id, target=target, zone=zone,
            effective=effective)
        if audit:
            try:
                audit_sink.record_decision(
                    decision, ctx, tool_name, audit_sink.arg_keys(args),
                    ok=None)
            except Exception:
                pass
        return decision

    # Классифицируем все цели; metadata — безусловный запрет.
    classes = []
    for raw in targets:
        try:
            tc = classify_target(raw, resolve=resolve, resolver=resolver,
                                 pinned=pinned)
        except Exception as exc:  # noqa: BLE001
            return finish(False, "target_error",
                          f"цель не классифицируется (fail-closed): {exc}",
                          target=None, zone=None)
        classes.append(tc)
        if first_target is None:
            first_target = tc.host or tc.raw
            first_zone = tc.zone

    for tc in classes:
        if tc.is_metadata:
            return finish(False, "metadata_denied",
                          "запрещено: служебный адрес облачных метаданных",
                          target=tc.host or tc.raw, zone="private")

    # Режим совместимости: только безусловные hazard-запреты (этап 1).
    if ctx.mode == COMPAT_MODE:
        for tc in classes:
            host = tc.host or tc.raw
            if tc.is_our_asset:
                return finish(False, "own_asset_no_override",
                              "запрещено: цель относится к защищаемой "
                              f"инфраструктуре ({host})",
                              target=host, zone=tc.zone)
            if tc.zone == "private":
                return finish(False, "private_no_consent",
                              "запрещено: приватный/внутренний диапазон — "
                              f"сканирование внутренних сетей запрещено ({host})",
                              target=host, zone="private")
        return finish(True, "ok",
                      "цели в аргументах не найдены или все внешние",
                      target=first_target, zone=first_zone)

    # Режим и инструмент.
    if ctx.mode not in MODES:
        return finish(False, "mode_unknown",
                      f"режим неизвестен ({ctx.mode!r}) — отказ (fail-closed)",
                      target=first_target, zone=first_zone)
    if ctx.mode == "passive" and tool_name not in PASSIVE_TOOLS:
        return finish(False, "mode_passive",
                      f"режим passive: инструмент {tool_name} запрещён "
                      "(только пассивные источники)",
                      target=first_target, zone=first_zone)
    if ctx.mode == "bb" and _is_exploit_request(tool_name, args):
        allowed_exploit = (isinstance(ctx.profile, dict)
                           and ctx.profile.get("exploit_allowed") is True)
        if not allowed_exploit:
            return finish(False, "exploit_forbidden_bb",
                          "bb-режим: эксплуатация запрещена профилем программы",
                          target=first_target, zone=first_zone)

    # DNS-pin: если резолв запрошен, но не дал адресов — отказ (fail-closed).
    for tc in classes:
        if tc.resolve_error:
            host = tc.host or tc.raw
            return finish(False, "dns_error",
                          f"не удалось определить IP цели (fail-closed): {host}",
                          target=host, zone=tc.zone)

    # Целевые проверки.
    if classes:
        try:
            all_entries = targets_store.list_entries(include_expired=True)
        except Exception as exc:  # noqa: BLE001
            return finish(False, "store_error",
                          f"хранилище целей недоступно (fail-closed): {exc}",
                          target=first_target, zone=first_zone)
        import time as _time
        now = _time.time()
        for tc in classes:
            host = tc.host or tc.raw
            entries = [e for e in all_entries
                       if _entry_matches(e, tc)]
            active = [e for e in entries
                      if not targets_store.is_expired(e, now)]
            expired = [e for e in entries
                       if targets_store.is_expired(e, now)]
            # tls_verify=false — только когда КАЖДАЯ цель покрыта действующей
            # записью purpose=lab с явным tls_insecure=true (режим own/combat).
            if not any(_lab_tls_insecure(e) for e in active):
                tls_insecure_ok = False

            # 3. Свои активы.
            if tc.is_our_asset:
                if ctx.mode in ("own", "combat"):
                    ok_entries = [
                        e for e in active
                        if (e.get("owner_override") is True
                            or e.get("purpose") == "own_asset")
                        and _has_consent(e)]
                    if ok_entries:
                        continue
                    if expired and not active:
                        return finish(False, "consent_expired",
                                      f"срок действия записи цели истёк: {host}",
                                      target=host, zone=tc.zone)
                return finish(False, "own_asset_no_override",
                              "запрещено: цель относится к защищаемым активам "
                              "(нужен owner_override/purpose=own_asset и "
                              f"согласие в режиме own/combat): {host}",
                              target=host, zone=tc.zone)

            # 6. Onion (не наш).
            if tc.is_onion:
                compat = _subscriber_compat(ctx)
                if ctx.mode == "bb" and not compat:
                    return finish(False, "onion_forbidden",
                                  "bb-режим не сканирует onion-адреса",
                                  target=host, zone="onion")
                if ctx.mode == "passive":
                    return finish(False, "mode_passive",
                                  "режим passive: onion недоступен",
                                  target=host, zone="onion")
                if compat:
                    continue
                ok_entries = [e for e in active
                              if e.get("zone") == "onion" and _has_consent(e)]
                if ok_entries:
                    continue
                if expired and not active:
                    return finish(False, "consent_expired",
                                  f"срок действия записи onion истёк: {host}",
                                  target=host, zone="onion")
                return finish(False, "onion_no_consent",
                              "onion-цель требует записи zone=onion с "
                              "согласием (consent.given=true)",
                              target=host, zone="onion")

            # 4. Приватные сети / loopback / metadata-сеть.
            if tc.zone == "private":
                # 4а. Публичное имя → приватный/loopback IP (DNS rebinding):
                # в bb/passive — всегда отказ; не подключаться к «случайным» IP.
                if tc.resolves_private and ctx.mode in ("bb", "passive"):
                    return finish(False, "resolves_private",
                                  "публичное имя резолвится в приватный или "
                                  f"внутренний адрес (запрещено в {ctx.mode}): "
                                  f"{host} → {', '.join(str(i) for i in tc.resolved_ips)}",
                                  target=host, zone="private")
                if ctx.mode in ("own", "combat"):
                    ok_entries = [e for e in active
                                  if e.get("zone") == "private"
                                  and _has_consent(e)]
                    if not ok_entries and tc.resolves_private:
                        # домен с согласием и явным allow_private_dns=true
                        ok_entries = [e for e in active
                                      if _private_dns_allowed(e)]
                    if ok_entries:
                        continue
                    if expired and not active:
                        return finish(False, "consent_expired",
                                      f"срок действия записи цели истёк: {host}",
                                      target=host, zone="private")
                    if tc.resolves_private:
                        return finish(False, "resolves_private",
                                      "публичное имя резолвится в приватный "
                                      "адрес: нужна consent-запись на этот IP/"
                                      "CIDR либо доменная запись с "
                                      f"allow_private_dns=true: {host}",
                                      target=host, zone="private")
                return finish(False, "private_no_consent",
                              "запрещено: приватный/внутренний адрес без "
                              f"действующей записи с согласием: {host}",
                              target=host, zone="private")

            # 5. Публичные цели.
            if ctx.mode == "passive":
                continue
            if _subscriber_compat(ctx):
                continue
            if ctx.mode == "bb":
                profile = ctx.profile if isinstance(ctx.profile, dict) else None
                if not profile or not profile.get("scope_domains"):
                    return finish(False, "out_of_scope",
                                  "bb-режим требует профиль программы со "
                                  "scope_domains",
                                  target=host, zone=tc.zone)
                domains = profile.get("scope_domains") or []
                excludes = profile.get("exclude_domains") or []
                if not _in_scope(host, domains):
                    return finish(False, "out_of_scope",
                                  f"цель вне скоупа программы: {host}",
                                  target=host, zone=tc.zone)
                if excludes and _excluded(host, excludes):
                    return finish(False, "out_of_scope",
                                  f"цель исключена профилем программы: {host}",
                                  target=host, zone=tc.zone)
                continue
            # own / combat: нужна запись с consent.given=true.
            ok_entries = [e for e in active if _has_consent(e)]
            if ok_entries:
                continue
            if expired and not active:
                return finish(False, "consent_expired",
                              f"срок действия записи цели истёк: {host}",
                              target=host, zone=tc.zone)
            return finish(False, "not_in_own_targets",
                          f"цель не подтверждена записью с согласием: {host}",
                          target=host, zone=tc.zone)

    if ctx.mode in ("own", "combat") and classes and tls_insecure_ok:
        effective["tls_verify"] = False
    return finish(True, "ok", "разрешено", target=first_target,
                  zone=first_zone)


def _in_scope(host, domains) -> bool:
    candidate = str(host or "").strip().lower().rstrip(".")
    if not candidate:
        return False
    for dom in domains or []:
        dom = str(dom).strip().lower().rstrip(".")
        if dom.startswith("*."):
            apex = dom[2:]
            if candidate == apex or candidate.endswith("." + apex):
                return True
        elif candidate == dom:
            return True
    return False


def _excluded(host, excludes) -> bool:
    """Исключение профиля: точный домен покрывает и его поддомены (fail-closed)."""
    candidate = str(host or "").strip().lower().rstrip(".")
    if not candidate:
        return False
    for dom in excludes or []:
        dom = str(dom).strip().lower().rstrip(".")
        if not dom:
            continue
        if dom.startswith("*."):
            apex = dom[2:]
            if candidate == apex or candidate.endswith("." + apex):
                return True
        elif candidate == dom or candidate.endswith("." + dom):
            return True
    return False


def _entry_matches(entry, tc: TargetClass) -> bool:
    """Совпадает ли запись с классифицированной целью (без учёта срока)."""
    kind = entry.get("kind")
    value = str(entry.get("value") or "")
    host = tc.host or ""
    if tc.is_onion and kind == "onion":
        return host.lower().rstrip(".") == value.lower().rstrip(".")
    # IP-кандидаты цели + resolved IP (DNS-pin).
    cands = []
    for ip in list(self_guard._ip_candidates(host)) + list(tc.resolved_ips):
        canonical = _canon_ip(ip)
        if canonical not in cands:
            cands.append(canonical)
    if kind == "cidr" and cands:
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False
        return any(net.version == c.version and c in net for c in cands)
    if kind == "ip" and cands:
        try:
            target = _canon_ip(ipaddress.ip_address(value.strip("[]")))
        except ValueError:
            return False
        return any(c == target for c in cands)
    if kind in ("domain", "url") and host and not tc.is_onion:
        pattern = value.strip().lower().rstrip(".")
        candidate = host.lower().rstrip(".")
        if pattern.startswith("*."):
            apex = pattern[2:]
            return candidate == apex or candidate.endswith("." + apex)
        if candidate == pattern:
            return True
        # Свои активы (этап 2): дочерние поддомены наследуют разрешение
        # родительской записи с purpose=own_asset + owner_override + consent.
        return (entry.get("purpose") == "own_asset"
                and entry.get("owner_override") is True
                and _has_consent(entry)
                and candidate.endswith("." + pattern))
    if kind == "url" and host.startswith("http"):
        return _in_scope(self_guard._extract_host(host), [value])
    return False


def hazard_decide(args, tool=None, resolve=False, audit_fn=None):
    """Совместимый hazard-режим через decide(compat) (без режимов/скоупа).

    Оставлен как тонкая обёртка для старых вызовов; решение принимает
    только decide() с явным Context(mode="compat").
    """
    if not isinstance(args, dict):
        return True, "аргументы не словарь — нечего проверять"
    try:
        decision = decide(tool or "hazard", args, compat_context(),
                          resolve=resolve, audit=False)
    except Exception as exc:  # noqa: BLE001
        return False, f"PDP недоступен (fail-closed): {exc}"
    if decision.allow:
        return True, ""
    if tool and audit_fn is not None:
        try:
            audit_fn(tool, decision.target or "", decision.reason)
        except Exception:
            pass
    return False, decision.reason or decision.code
