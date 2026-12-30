# -*- coding: utf-8 -*-
"""Единое хранилище состояния «Картечи» (этап 1).

Каталог состояния определяется функцией store_dir():
    os.environ["KARTECH_HOME"] (если задан и не пуст)
    иначе ~/Library/Application Support/Kartech

Все новые и изменённые модули берут пути только отсюда. Каталог создаётся
с правами 0o700, файлы — 0o600. Запись JSON атомарная: временный файл в
том же каталоге -> fsync -> os.replace.
"""
from __future__ import annotations

import contextlib
import datetime
import fcntl
import json
import os
import tempfile

SCHEMA_VERSION = 1
_DEFAULT_DIR = "~/Library/Application Support/Kartech"


def _now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(
        timespec="seconds").replace("+00:00", "Z")


def store_dir(create: bool = True) -> str:
    """Каталог состояния: KARTECH_HOME или Application Support/Kartech."""
    override = os.environ.get("KARTECH_HOME")
    if override and override.strip():
        root = os.path.expanduser(override.strip())
    else:
        root = os.path.expanduser(_DEFAULT_DIR)
    if create:
        os.makedirs(root, mode=0o700, exist_ok=True)
        try:
            os.chmod(root, 0o700)
        except OSError:
            pass
    return root


class StorePaths:
    """Набор путей хранилища (датакласс-совместимый, без внешних зависимостей)."""

    __slots__ = ("root", "targets", "engagement", "engagement_lock",
                 "engagement_audit", "audit_dir", "decisions", "projects_dir",
                 "legacy_dir", "store_version", "onion_allow", "profiles_dir")

    def __init__(self, root: str):
        self.root = root
        self.targets = os.path.join(root, "targets.json")
        self.engagement = os.path.join(root, "engagement.json")
        self.engagement_lock = self.engagement + ".lock"
        self.engagement_audit = os.path.join(root, "engagement_audit.jsonl")
        self.audit_dir = os.path.join(root, "audit")
        self.decisions = os.path.join(self.audit_dir, "decisions.jsonl")
        self.projects_dir = os.path.join(root, "projects")
        self.legacy_dir = os.path.join(root, "legacy")
        self.store_version = os.path.join(root, "store.json")
        self.onion_allow = os.path.join(root, "onion_allow.txt")
        self.profiles_dir = os.path.join(root, "profiles")

    def as_dict(self):
        return {name: getattr(self, name) for name in self.__slots__}

    def __repr__(self):
        return f"StorePaths(root={self.root!r})"

    def __eq__(self, other):
        return isinstance(other, StorePaths) and self.as_dict() == other.as_dict()


def paths() -> StorePaths:
    """Пути хранилища (создаёт корневой каталог при необходимости)."""
    return StorePaths(store_dir(create=True))


def _ensure_parent(path: str):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass


def atomic_write_json(path: str, obj) -> None:
    """Атомарная запись JSON: временный файл рядом -> fsync -> replace, 0o600."""
    _ensure_parent(path)
    parent = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = None
            json.dump(obj, handle, ensure_ascii=False, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    finally:
        if fd is not None:
            os.close(fd)
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass


@contextlib.contextmanager
def file_lock(path: str, exclusive: bool = False):
    """Файловая блокировка flock (shared/exclusive)."""
    _ensure_parent(path)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def ensure_version(migrated_from=None):
    """Создаёт/обновляет store.json (schema_version 1). Идемпотентно."""
    p = paths()
    with file_lock(p.store_version + ".lock", exclusive=True):
        data = None
        try:
            with open(p.store_version, encoding="utf-8") as handle:
                raw = json.load(handle)
            if isinstance(raw, dict):
                data = raw
        except (OSError, ValueError):
            data = None
        if data is None:
            data = {"schema_version": SCHEMA_VERSION,
                    "created_at": _now_iso(), "migrated_from": []}
        else:
            data.setdefault("schema_version", SCHEMA_VERSION)
            data.setdefault("created_at", _now_iso())
            if not isinstance(data.get("migrated_from"), list):
                data["migrated_from"] = []
        changed = False
        if migrated_from:
            sources = ([migrated_from] if isinstance(migrated_from, str)
                       else list(migrated_from))
            for src in sources:
                src = str(src)
                if src not in data["migrated_from"]:
                    data["migrated_from"].append(src)
                    changed = True
        if changed or not os.path.exists(p.store_version):
            atomic_write_json(p.store_version, data)
        return data


def check():
    """Быстрая самопроверка хранилища (без исключений)."""
    p = paths()
    ok = os.path.isdir(p.root) and os.access(p.root, os.W_OK)
    return {"ok": ok, "root": p.root}
