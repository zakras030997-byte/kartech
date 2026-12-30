#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""kartech_cli.py — локальный CLI «Картечи» (этап 2 спецификации).

Тонкая обёртка над targets_store / egress_config / audit_sink. Работает с
тем же хранилищем, что GUI и MCP (KARTECH_HOME → иначе Application Support).

  python3 kartech_cli.py targets list [--zone Z] [--purpose P] [--all] [--json]
  python3 kartech_cli.py targets add <значение> --purpose lab|own_asset|client|other|bb
                                  [--kind cidr|ip|domain|url|onion] [--zone Z]
                                  [--note ТЕКСТ] [--expires YYYY-MM-DD]
                                  --consent [--ref ОСНОВАНИЕ] [--by КТО]
                                  [--owner-override] [--allow-private-dns]
                                  [--tls-insecure]
  python3 kartech_cli.py targets consent <id|значение> --ref ОСНОВАНИЕ
                                  [--expires YYYY-MM-DD] [--by КТО]
  python3 kartech_cli.py targets expires <id|значение> --expires YYYY-MM-DD | --clear
  python3 kartech_cli.py targets remove <id|значение>
  python3 kartech_cli.py egress list [--json]
  python3 kartech_cli.py egress test [ИМЯ] [--timeout С]

Правила:
- без --consent приватные/onion-цели и purpose lab/own_asset/client не
  добавляются (ошибка с подсказкой);
- --owner-override доступен только здесь (локальный CLI/GUI); в MCP/HTTP-bridge
  аргументы целей не принимаются;
- metadata-адреса и 0.0.0.0/0, ::/0 не добавляются никогда;
- каждое изменение согласия пишется в аудит (consent_changed);
- для приватных сетей без срока выводится предупреждение.

Коды возврата: 0 — успех; 1 — ошибка/отказ; 2 — использование (argparse).
Только стандартная библиотека. Сообщения — по-русски.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import targets_store  # noqa: E402
import egress_config  # noqa: E402

PURPOSES = targets_store.PURPOSES
ZONES = targets_store.ZONES
KINDS = targets_store.KINDS
SOURCE = "cli"


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(
        timespec="seconds").replace("+00:00", "Z")


def _warn(text: str) -> None:
    print(f"предупреждение: {text}", file=sys.stderr)


def _table(rows, headers) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = min(max(widths[i], len(str(cell))), 40)
    line = "  ".join(h.ljust(widths[i]) if i == 0 else h.ljust(widths[i])
                     for i, h in enumerate(headers))
    out = [line, "  ".join("-" * w for w in widths)]
    for row in rows:
        cells = []
        for i, cell in enumerate(row):
            text = str(cell)
            if len(text) > widths[i]:
                text = text[:widths[i] - 1] + "…"
            cells.append(text.ljust(widths[i]))
        out.append("  ".join(cells).rstrip())
    return "\n".join(out)


def _consent_label(entry) -> str:
    consent = entry.get("consent") or {}
    if consent.get("given"):
        by = consent.get("by") or "?"
        return f"да ({by})"
    return "нет" + (" [legacy]" if entry.get("legacy") else "")


def _expiry_label(entry) -> str:
    expires = entry.get("expires")
    if not expires:
        return "—"
    return str(expires) + (" [истёкло]" if targets_store.is_expired(entry) else "")


def _resolve_entry(key):
    """Запись по id или значению (без сети); None, если не найдена."""
    key = str(key or "").strip()
    if not key:
        return None
    entry = targets_store.get_entry(key)
    if entry is not None:
        return entry
    for item in targets_store.list_entries(include_expired=True):
        if item.get("value") == key or item.get("id") == key:
            return item
    try:
        kind, value = targets_store.normalize_target(None, key)
    except targets_store.TargetStoreError:
        return None
    for item in targets_store.list_entries(include_expired=True):
        if item.get("value") == value:
            return item
    return None


# ── targets ─────────────────────────────────────────────────────────────────

def cmd_targets_list(args) -> int:
    zone = args.zone if args.zone != "all" else None
    purpose = args.purpose if args.purpose != "all" else None
    entries = targets_store.list_entries(zone=zone, purpose=purpose,
                                         include_expired=args.all)
    if args.json:
        print(json.dumps(entries, ensure_ascii=False, indent=1))
        return 0
    if not entries:
        print("записей нет")
        return 0
    rows = [(e["id"], e["value"], e["zone"], e["purpose"], _consent_label(e),
             _expiry_label(e), "да" if e.get("owner_override") else "",
             e.get("note") or "") for e in entries]
    print(_table(rows, ("ID", "ЗНАЧЕНИЕ", "ЗОНА", "НАЗНАЧЕНИЕ", "СОГЛАСИЕ",
                        "СРОК", "OVERRIDE", "ЗАМЕТКА")))
    print(f"\nвсего: {len(entries)}")
    return 0


def cmd_targets_add(args) -> int:
    consent = None
    if args.consent:
        consent = {"given": True, "by": args.by or "owner", "at": _now_iso(),
                   "ref": (args.ref or "").strip() or None}
        if not consent["ref"]:
            _warn("согласие без основания (--ref): укажите решение/договор, "
                  "иначе запись будет невозможно аудировать")
    try:
        entry, created = targets_store.add_entry(
            kind=args.kind, value=args.value, zone=args.zone,
            purpose=args.purpose, consent=consent,
            owner_override=args.owner_override, expires=args.expires,
            note=args.note or "", source=SOURCE,
            allow_private_dns=args.allow_private_dns,
            tls_insecure=args.tls_insecure)
    except targets_store.TargetStoreError as exc:
        hint = ""
        if "согласие" in str(exc):
            hint = ("\nподсказка: добавьте --consent --ref <решение/договор> "
                    "или выберите --purpose other")
        print(f"ошибка: {exc}{hint}", file=sys.stderr)
        return 1
    if not created:
        print(f"уже существует: {entry['id']} {entry['value']} "
              f"({entry['zone']}/{entry['purpose']})")
        return 0
    warning = targets_store.check_dangerous(
        entry["kind"], entry["value"], entry["zone"], entry["purpose"],
        entry["owner_override"], entry["legacy"])
    if warning:
        _warn(warning + " — событие записано в аудит")
    if entry["zone"] in ("private", "onion") and not entry["expires"]:
        _warn("для приватной сети/луковой цели рекомендуется указать срок "
              "(--expires YYYY-MM-DD)")
    if entry["purpose"] in targets_store.CONSENT_PURPOSES and not consent:
        _warn("назначение требует согласия, но consent не задан")
    print(f"добавлено: {entry['id']} {entry['value']} {entry['zone']}/"
          f"{entry['purpose']} consent={'да' if (entry['consent'] or {}).get('given') else 'нет'}"
          f" expires={entry['expires'] or '—'}")
    return 0


def cmd_targets_consent(args) -> int:
    if not (args.ref or "").strip():
        print("ошибка: для подтверждения согласия нужно основание --ref "
              "<решение/договор>", file=sys.stderr)
        return 1
    entry = _resolve_entry(args.target)
    if entry is None:
        print(f"ошибка: запись не найдена: {args.target}", file=sys.stderr)
        return 1
    try:
        updated = targets_store.consent_entry(
            entry["id"], by=args.by or "owner", ref=args.ref.strip(),
            expires=args.expires, source=SOURCE)
    except targets_store.TargetStoreError as exc:
        print(f"ошибка: {exc}", file=sys.stderr)
        return 1
    print(f"согласие подтверждено: {updated['id']} {updated['value']} "
          f"by={updated['consent'].get('by')} ref={updated['consent'].get('ref')} "
          f"expires={updated['expires'] or '—'}")
    if updated["zone"] in ("private", "onion") and not updated["expires"]:
        _warn("рекомендуется указать срок действия (--expires YYYY-MM-DD)")
    return 0


def cmd_targets_expires(args) -> int:
    entry = _resolve_entry(args.target)
    if entry is None:
        print(f"ошибка: запись не найдена: {args.target}", file=sys.stderr)
        return 1
    expires = None if args.clear else args.expires
    if expires is None and not args.clear:
        print("ошибка: укажите --expires YYYY-MM-DD или --clear",
              file=sys.stderr)
        return 1
    try:
        updated = targets_store.update_entry_expiry(entry["id"], expires,
                                                    source=SOURCE)
    except targets_store.TargetStoreError as exc:
        print(f"ошибка: {exc}", file=sys.stderr)
        return 1
    print(f"срок обновлён: {updated['id']} {updated['value']} "
          f"expires={updated['expires'] or '—'}")
    return 0


def cmd_targets_remove(args) -> int:
    try:
        remaining, removed = targets_store.remove_entry(args.target,
                                                        source=SOURCE)
    except targets_store.TargetStoreError as exc:
        print(f"ошибка: {exc}", file=sys.stderr)
        return 1
    if not removed:
        print(f"не найдено: {args.target}", file=sys.stderr)
        return 1
    print(f"удалено: {args.target} (осталось {len(remaining)})")
    return 0


# ── egress ──────────────────────────────────────────────────────────────────

def cmd_egress_list(args) -> int:
    try:
        cfg = egress_config.load()
    except egress_config.EgressConfigError as exc:
        print(f"ошибка: {exc}", file=sys.stderr)
        return 1
    rows = []
    if cfg.default == egress_config.DIRECT:
        rows.append(("default", "direct", "—", "—", "—", "—", "—",
                     "" if cfg.loaded else "файл egress.json отсутствует"))
    else:
        route = cfg.routes[cfg.default]
        d = route.describe()
        rows.append(("default", d["kind"], d.get("host"), d.get("port"),
                     d.get("key", "—"), d.get("known_hosts", "—"),
                     d.get("hostkey_alias") or "—", ""))
    for name in sorted(cfg.routes):
        d = cfg.routes[name].describe()
        rows.append((name, d["kind"], d.get("host"), d.get("port"),
                     d.get("key", "—"), d.get("known_hosts", "—"),
                     d.get("hostkey_alias") or "—",
                     " ".join(d.get("options") or [])))
    if args.json:
        print(json.dumps({
            "path": cfg.path, "loaded": cfg.loaded, "default": cfg.default,
            "routes": {name: cfg.routes[name].describe() for name in
                       sorted(cfg.routes)}}, ensure_ascii=False, indent=1))
        return 0
    print(f"конфиг: {cfg.path}"
          + ("" if cfg.loaded else " (файл отсутствует — всё через direct)"))
    print(_table(rows, ("МАРШРУТ", "ВИД", "ХОСТ", "ПОРТ", "КЛЮЧ",
                        "KNOWN_HOSTS", "ALIAS", "ОПЦИИ")))
    return 0


def cmd_egress_test(args) -> int:
    try:
        route = egress_config.select(args.name)
    except egress_config.EgressConfigError as exc:
        print(f"ошибка: {exc}", file=sys.stderr)
        return 1
    result = egress_config.test_route(route, timeout=args.timeout)
    egress_config.audit_selection(route, tool="egress_test", source=SOURCE,
                                  extra={"ok": result["ok"],
                                         "reason": result["note"]})
    print(json.dumps(result, ensure_ascii=False, indent=1))
    return 0 if result["ok"] else 1


# ── main ────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="kartech_cli.py",
        description="Локальный CLI «Картечи»: цели/согласия и явный egress.")
    sub = ap.add_subparsers(dest="command", required=True)

    t = sub.add_parser("targets", help="реестр целей и согласий (targets.json)")
    tsub = t.add_subparsers(dest="action", required=True)

    lst = tsub.add_parser("list", help="список целей")
    lst.add_argument("--zone", default="all", choices=("all",) + ZONES)
    lst.add_argument("--purpose", default="all", choices=("all",) + PURPOSES)
    lst.add_argument("--all", action="store_true",
                     help="показать и истёкшие записи")
    lst.add_argument("--json", action="store_true", help="вывод в JSON")
    lst.set_defaults(func=cmd_targets_list)

    add = tsub.add_parser("add", help="добавить цель")
    add.add_argument("value", help="CIDR/IP/домен/URL/onion")
    add.add_argument("--kind", default=None, choices=KINDS,
                     help="вид цели (по умолчанию определяется автоматически)")
    add.add_argument("--purpose", default="other", choices=PURPOSES)
    add.add_argument("--zone", default=None, choices=ZONES,
                     help="зона (вычисляется автоматически; занизить нельзя)")
    add.add_argument("--note", default="", help="заметка без секретов")
    add.add_argument("--expires", default=None,
                     help="срок действия, YYYY-MM-DD или ISO-дата")
    add.add_argument("--consent", action="store_true",
                     help="подтверждаю: это мой актив или есть письменное "
                          "разрешение")
    add.add_argument("--ref", default=None,
                     help="основание: решение/договор (не секрет)")
    add.add_argument("--by", default="owner", help="кто подтвердил")
    add.add_argument("--owner-override", action="store_true",
                     help="явное разрешение владельца на свои домены/IP/onion "
                          "и публичные сети (только локально)")
    add.add_argument("--allow-private-dns", action="store_true",
                     help="домену разрешено резолвиться в приватный IP "
                          "(только режим own/combat)")
    add.add_argument("--tls-insecure", action="store_true",
                     help="не проверять TLS для локального стенда "
                          "(только purpose=lab, только own)")
    add.set_defaults(func=cmd_targets_add)

    con = tsub.add_parser("consent", help="подтвердить согласие по записи")
    con.add_argument("target", help="id или значение записи")
    con.add_argument("--ref", required=False, default=None,
                     help="основание: решение/договор")
    con.add_argument("--expires", default=None,
                     help="новый срок действия (необяз.)")
    con.add_argument("--by", default="owner")
    con.set_defaults(func=cmd_targets_consent)

    exp = tsub.add_parser("expires", help="изменить/снять срок действия")
    exp.add_argument("target", help="id или значение записи")
    exp.add_argument("--expires", default=None)
    exp.add_argument("--clear", action="store_true", help="снять срок")
    exp.set_defaults(func=cmd_targets_expires)

    rm = tsub.add_parser("remove", help="удалить запись")
    rm.add_argument("target", help="id или значение записи")
    rm.set_defaults(func=cmd_targets_remove)

    e = sub.add_parser("egress", help="явный сетевой выход (egress.json)")
    esub = e.add_subparsers(dest="action", required=True)
    el = esub.add_parser("list", help="маршруты и маршрут по умолчанию")
    el.add_argument("--json", action="store_true")
    el.set_defaults(func=cmd_egress_list)
    et = esub.add_parser("test", help="проверить доступность маршрута")
    et.add_argument("name", nargs="?", default=None,
                    help="имя маршрута (по умолчанию — из конфига)")
    et.add_argument("--timeout", type=float, default=5.0)
    et.set_defaults(func=cmd_egress_test)
    return ap


def main(argv=None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        return int(args.func(args))
    except targets_store.TargetStoreError as exc:
        print(f"ошибка: {exc}", file=sys.stderr)
        return 1
    except egress_config.EgressConfigError as exc:
        print(f"ошибка: {exc}", file=sys.stderr)
        return 1
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main())
