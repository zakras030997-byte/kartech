# -*- coding: utf-8 -*-
"""Совместимый фасад старого allowlist «Картечи» над targets_store (этап 1).

Хранилище — <store>/targets.json (KARTECH_HOME или Application Support).
Записи вида cidr/ip показываются и добавляются так же, как раньше:
    entries()/load_entries() -> [{"cidr", "note", "added"}]
    cidrs() -> ["x.x.x.x/32", ...]
    add_entry(cidr, note="") -> (entries, created)
    remove_entry(cidr) -> (entries, removed)
STORE_DIR/STORE_PATH/LOCK_PATH оставлены как справочные атрибуты.
"""
from __future__ import annotations

import datetime

import store
import targets_store

KZ_IP = targets_store.KZ_IP
AllowlistError = targets_store.TargetStoreError
validate_cidr = targets_store.validate_cidr

_PATHS = store.paths()
STORE_DIR = _PATHS.root
STORE_PATH = _PATHS.targets
LOCK_PATH = STORE_PATH + ".lock"


def _now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(
        timespec="seconds").replace("+00:00", "Z")


def _to_compat(entry):
    kind = entry.get("kind")
    if kind == "ip":
        try:
            cidr = validate_cidr(entry.get("value"))
        except targets_store.TargetStoreError:
            return None
    elif kind == "cidr":
        try:
            cidr = validate_cidr(entry.get("value"))
        except targets_store.TargetStoreError:
            return None
    else:
        return None
    return {"cidr": cidr, "note": entry.get("note") or "",
            "added": float(entry.get("added") or 0)}


def load_entries():
    out, seen = [], set()
    for entry in targets_store.list_entries(include_expired=True):
        item = _to_compat(entry)
        if item is None or item["cidr"] in seen:
            continue
        seen.add(item["cidr"])
        out.append(item)
    return out


def entries():
    return load_entries()


def cidrs():
    return [item["cidr"] for item in load_entries()]


def _compat_consent(cidr):
    if targets_store.classify(cidr) == "private":
        return {"given": True, "by": "owner", "at": _now_iso(),
                "ref": "allowlist_store"}
    return None


def add_entry(cidr, note=""):
    """Добавить CIDR/IP. Дубликат с новой note обновляет note."""
    canonical = validate_cidr(cidr)
    entry, created = targets_store.add_entry(
        kind="cidr", value=canonical, zone=None, purpose="other",
        consent=_compat_consent(canonical), note=note or "", source="gui")
    if not created and str(note or "").strip():
        targets_store.update_entry_note(entry["id"], str(note).strip())
    return load_entries(), created


def remove_entry(cidr):
    canonical = validate_cidr(cidr)
    removed = False
    for entry in targets_store.list_entries(include_expired=True):
        if entry.get("kind") not in ("cidr", "ip"):
            continue
        try:
            if validate_cidr(entry.get("value")) != canonical:
                continue
        except targets_store.TargetStoreError:
            continue
        _rest, was_removed = targets_store.remove_entry(entry["id"], source="gui")
        removed = removed or was_removed
    return load_entries(), removed


def save_entries(items):
    """Совместимость: привести CIDR/IP-записи к списку items."""
    wanted, order = {}, []
    for item in items:
        if isinstance(item, str):
            item = {"cidr": item}
        canonical = validate_cidr(item.get("cidr") or "")
        if canonical not in wanted:
            wanted[canonical] = item
            order.append(canonical)
    current = {}
    for entry in targets_store.list_entries(include_expired=True):
        if entry.get("kind") in ("cidr", "ip"):
            try:
                canonical = validate_cidr(entry.get("value"))
            except targets_store.TargetStoreError:
                continue
            current[canonical] = entry
    for canonical, entry in current.items():
        if canonical not in wanted:
            targets_store.remove_entry(entry["id"])
    for canonical in order:
        item = wanted[canonical]
        entry, created = targets_store.add_entry(
            kind="cidr", value=canonical, zone=None, purpose="other",
            consent=_compat_consent(canonical), note=item.get("note") or "",
            source="gui")
        if not created and str(item.get("note") or "").strip():
            targets_store.update_entry_note(entry["id"],
                                            str(item.get("note")).strip())
