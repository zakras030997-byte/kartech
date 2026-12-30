#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Инвентаризация инструментов «Картечи» (этап 0 спецификации).

Собирает в одном отчёте все места, где зарегистрированы инструменты:
core.TOOLS_REG, mcp_server (TOOLS_SPEC/_ARG_WHITELIST/_PRIVATE_TOOLS/_net),
tiers, mcp/profiles/*.json, mcp_http_bridge (net_tools), shotgun_manifest,
onion_probe. Ничего не изменяет и не делает сетевых вызовов.

Usage:
  python3 scripts/inventory_tools.py --out docs/reports/Stage-00-tools.json \
      --md docs/reports/Stage-00-tools.md
  python3 scripts/inventory_tools.py --check
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

PROFILES_DIR = os.path.join(ROOT, "mcp", "profiles")
MANIFEST_PATH = os.path.join(ROOT, "shotgun_manifest.json")
ONION_TOOLS = ("onion_scan", "onion_exploit")


def _load_net_set(path: str, var_names: tuple[str, ...]) -> set[str]:
    """Достаёт набор строк из локального присваивания (напр. _net = {...})."""
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=path)
    found: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id in var_names:
                if isinstance(node.value, (ast.Set, ast.List, ast.Tuple)):
                    for elt in node.value.elts:
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                            found.add(elt.value)
    return found


def collect() -> dict:
    import core  # noqa: PLC0415
    import mcp_server  # noqa: PLC0415
    import tiers  # noqa: PLC0415

    core_tools = set(core.TOOLS_REG)
    mcp_tools = {t["name"] for t in mcp_server.TOOLS_SPEC if isinstance(t, dict) and t.get("name")}
    mcp_schemas = {t["name"]: t for t in mcp_server.TOOLS_SPEC if isinstance(t, dict) and t.get("name")}
    arg_whitelist = set(mcp_server._ARG_WHITELIST)
    private = set(mcp_server._PRIVATE_TOOLS)
    mcp_net = _load_net_set(os.path.join(ROOT, "mcp_server.py"), ("_net",))
    bridge_net = _load_net_set(os.path.join(ROOT, "mcp_http_bridge.py"), ("net_tools",))

    tier_feature: dict[str, list[str]] = {}
    for t in tiers.TIER_ORDER:
        for f in sorted(tiers.features_for(t)):
            tier_feature.setdefault(f, []).append(t)

    profiles: dict[str, list[str]] = {}
    for name in sorted(os.listdir(PROFILES_DIR)):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(PROFILES_DIR, name), encoding="utf-8") as fh:
            data = json.load(fh)
        profiles[name[:-5]] = sorted(data.get("tools_allowed") or [])

    profile_of: dict[str, list[str]] = {}
    for prof, tools in profiles.items():
        for t in tools:
            profile_of.setdefault(t, []).append(prof)

    manifest: dict = {"rev": None, "modules": []}
    if os.path.exists(MANIFEST_PATH):
        with open(MANIFEST_PATH, encoding="utf-8") as fh:
            raw = json.load(fh)
        manifest = {
            "rev": raw.get("rev"),
            "date": raw.get("date"),
            "modules": [
                {"id": m.get("id"), "cve": m.get("cve"), "services": m.get("services") or []}
                for m in raw.get("modules") or []
            ],
        }
    manifest_cves: dict[str, list[str]] = {}
    for m in manifest["modules"]:
        manifest_cves.setdefault(str(m.get("id")), []).append(str(m.get("cve")))

    names = sorted(
        core_tools | mcp_tools | arg_whitelist | private | set(tier_feature)
        | set(profile_of) | mcp_net | bridge_net | set(ONION_TOOLS)
    )
    tools: list[dict] = []
    for name in names:
        reg: list[str] = []
        if name in core_tools:
            reg.append("core.TOOLS_REG")
        if name in mcp_tools:
            reg.append("mcp_server.TOOLS_SPEC")
        if name in arg_whitelist:
            reg.append("mcp_server._ARG_WHITELIST")
        if name in private:
            reg.append("mcp_server._PRIVATE_TOOLS")
        if name in mcp_net:
            reg.append("mcp_server._net")
        if name in bridge_net:
            reg.append("mcp_http_bridge.net_tools")
        if name in tier_feature:
            reg.append("tiers.features_for")
        if name in profile_of:
            reg.append("mcp/profiles:" + ",".join(profile_of[name]))
        if name in ONION_TOOLS:
            reg.append("onion_probe.cli")
        schema = mcp_schemas.get(name) or {}
        props = schema.get("inputSchema", {}).get("properties", {}) if isinstance(schema, dict) else {}
        notes: list[str] = []
        if name in core_tools and name not in mcp_tools:
            notes.append("нет в MCP TOOLS_SPEC")
        if name in mcp_tools and name not in core_tools:
            notes.append("нет в core.TOOLS_REG")
        if name in tier_feature and name not in mcp_tools:
            notes.append("есть в tiers, нет в MCP TOOLS_SPEC")
        if name in arg_whitelist and name not in mcp_tools:
            notes.append("есть в _ARG_WHITELIST, нет в TOOLS_SPEC")
        if "approve" in props:
            notes.append("поддерживает approve")
        tools.append({
            "name": name,
            "registered_in": reg,
            "core": name in core_tools,
            "mcp_stdio": name in mcp_tools,
            "arg_whitelist": name in arg_whitelist,
            "private": name in private,
            "network": (name in mcp_net) or (name in bridge_net) or (name in ONION_TOOLS),
            "tiers": tier_feature.get(name, []),
            "profiles": profile_of.get(name, []),
            "approve_supported": "approve" in props,
            "notes": notes,
        })

    return {
        "schema": 1,
        "tools": tools,
        "profiles": profiles,
        "tiers": {t: sorted(tiers.features_for(t)) for t in tiers.TIER_ORDER},
        "mcp_net": sorted(mcp_net),
        "bridge_net": sorted(bridge_net),
        "private_tools": sorted(private),
        "onion_probe": list(ONION_TOOLS),
        "shotgun_manifest": manifest,
        "counts": {
            "tools": len(tools),
            "core": len(core_tools),
            "mcp_stdio": len(mcp_tools),
            "private": len(private),
            "profiles": {k: len(v) for k, v in profiles.items()},
        },
    }


def render_markdown(data: dict) -> str:
    lines = [
        "# Инвентаризация инструментов «Картечи» (этап 0)",
        "",
        "Сгенерировано `scripts/inventory_tools.py`. Не редактировать вручную.",
        "",
        "## Сводка",
        "",
        f"- Всего имён инструментов: {data['counts']['tools']}",
        f"- `core.TOOLS_REG`: {data['counts']['core']}",
        f"- `mcp_server.TOOLS_SPEC`: {data['counts']['mcp_stdio']}",
        f"- `_PRIVATE_TOOLS`: {data['counts']['private']}",
        "- Профили: " + ", ".join(f"`{k}` — {v}" for k, v in data["counts"]["profiles"].items()),
        f"- `mcp_server._net`: {', '.join(data['mcp_net'])}",
        f"- `mcp_http_bridge.net_tools`: {', '.join(data['bridge_net'])}",
        "",
        "## Профили",
        "",
        "| Профиль | Инструменты |",
        "|---|---|",
    ]
    for prof, tools in data["profiles"].items():
        lines.append(f"| {prof} | {', '.join(tools)} |")
    lines += [
        "",
        "## Инструменты",
        "",
        "| Инструмент | core | MCP stdio | whitelist | private | network | approve | Тарифы | Профили | Примечания |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    yn = lambda b: "да" if b else ""  # noqa: E731
    for t in data["tools"]:
        lines.append(
            "| `{name}` | {c} | {m} | {w} | {p} | {n} | {a} | {tiers} | {profs} | {notes} |".format(
                name=t["name"], c=yn(t["core"]), m=yn(t["mcp_stdio"]),
                w=yn(t["arg_whitelist"]), p=yn(t["private"]), n=yn(t["network"]),
                a=yn(t["approve_supported"]), tiers=", ".join(t["tiers"]),
                profs=", ".join(t["profiles"]), notes="; ".join(t["notes"]),
            )
        )
    lines += [
        "",
        "## Манифест shotgun",
        "",
        f"Ревизия: {data['shotgun_manifest'].get('rev')} от {data['shotgun_manifest'].get('date')}",
        "",
        "| Модуль | CVE | Сервисы |",
        "|---|---|---|",
    ]
    for m in data["shotgun_manifest"]["modules"]:
        lines.append(f"| {m['id']} | {m['cve']} | {', '.join(m['services'])} |")
    lines.append("")
    return "\n".join(lines)


def check(data: dict) -> list[str]:
    problems: list[str] = []
    names = {t["name"] for t in data["tools"]}
    for prof, tools in data["profiles"].items():
        for t in tools:
            if t not in names:
                problems.append(f"профиль {prof}: неизвестный инструмент {t}")
    for t in data["tools"]:
        if t["mcp_stdio"] and not t["core"] and not t["name"].startswith("c2_"):
            # c2_* в core тоже есть; остальное — сигнал расхождения
            problems.append(f"{t['name']}: есть в MCP TOOLS_SPEC, нет в core.TOOLS_REG")
        if t["name"] in data["mcp_net"] and not t["mcp_stdio"]:
            problems.append(f"{t['name']}: есть в _net, нет в TOOLS_SPEC")
    return sorted(set(problems))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Инвентаризация инструментов Картечи")
    ap.add_argument("--out", default=None, help="JSON-файл результата")
    ap.add_argument("--md", default=None, help="Markdown-таблица")
    ap.add_argument("--check", action="store_true",
                    help="проверить согласованность и выйти (ненулевой код при расхождениях)")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)
    data = collect()
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
    if args.md:
        os.makedirs(os.path.dirname(os.path.abspath(args.md)), exist_ok=True)
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(render_markdown(data))
    if args.check:
        problems = check(data)
        if problems:
            for p in problems:
                print("DRIFT:", p, file=sys.stderr)
            return 1
        if not args.quiet:
            print(f"OK: {data['counts']['tools']} инструментов, расхождений нет")
        return 0
    if not args.quiet and not args.out and not args.md:
        print(render_markdown(data))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
