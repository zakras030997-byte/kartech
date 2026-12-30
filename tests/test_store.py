# -*- coding: utf-8 -*-
"""Тесты единого хранилища store.py (этап 1)."""
import json
import os
import shutil
import stat
import tempfile
import threading
import unittest

import store


class StoreTests(unittest.TestCase):
    def setUp(self):
        self._home = os.environ.get("KARTECH_HOME")
        self._tmp = tempfile.mkdtemp(prefix="kartech-store-")
        os.environ["KARTECH_HOME"] = self._tmp

    def tearDown(self):
        if self._home is None:
            os.environ.pop("KARTECH_HOME", None)
        else:
            os.environ["KARTECH_HOME"] = self._home
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_kartech_home_overrides_store_dir(self):
        self.assertEqual(store.store_dir(), self._tmp)
        self.assertEqual(store.store_dir(), self._tmp)

    def test_store_dir_mode_0700(self):
        sub = os.path.join(self._tmp, "newhome")
        os.environ["KARTECH_HOME"] = sub
        created = store.store_dir()
        self.assertEqual(created, sub)
        self.assertEqual(stat.S_IMODE(os.stat(sub).st_mode), 0o700)

    def test_paths_layout(self):
        p = store.paths()
        self.assertEqual(p.root, self._tmp)
        self.assertEqual(p.targets, os.path.join(self._tmp, "targets.json"))
        self.assertEqual(p.engagement,
                         os.path.join(self._tmp, "engagement.json"))
        self.assertEqual(p.engagement_lock, p.engagement + ".lock")
        self.assertEqual(p.engagement_audit,
                         os.path.join(self._tmp, "engagement_audit.jsonl"))
        self.assertEqual(p.audit_dir, os.path.join(self._tmp, "audit"))
        self.assertEqual(p.decisions,
                         os.path.join(self._tmp, "audit", "decisions.jsonl"))
        self.assertEqual(p.projects_dir, os.path.join(self._tmp, "projects"))
        self.assertEqual(p.legacy_dir, os.path.join(self._tmp, "legacy"))
        self.assertEqual(p.store_version,
                         os.path.join(self._tmp, "store.json"))
        self.assertEqual(p.onion_allow,
                         os.path.join(self._tmp, "onion_allow.txt"))
        self.assertEqual(p.profiles_dir, os.path.join(self._tmp, "profiles"))

    def test_atomic_write_json_mode_and_content(self):
        path = os.path.join(self._tmp, "sub", "data.json")
        store.atomic_write_json(path, {"a": 1, "б": "текст"})
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with open(path, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), {"a": 1, "б": "текст"})
        store.atomic_write_json(path, {"a": 2})
        with open(path, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), {"a": 2})
        leftovers = [n for n in os.listdir(os.path.dirname(path))
                     if n.startswith(".tmp-")]
        self.assertEqual(leftovers, [])

    def test_file_lock_exclusive_order(self):
        lock_path = os.path.join(self._tmp, "x.lock")
        order = []
        started = threading.Event()

        def worker():
            with store.file_lock(lock_path, exclusive=True):
                order.append("worker-in")
                started.set()
                import time
                time.sleep(0.15)
                order.append("worker-out")

        t = threading.Thread(target=worker)
        t.start()
        started.wait(2)
        with store.file_lock(lock_path, exclusive=True):
            order.append("main-in")
        t.join()
        self.assertEqual(order, ["worker-in", "worker-out", "main-in"])
        self.assertEqual(stat.S_IMODE(os.stat(lock_path).st_mode), 0o600)

    def test_file_lock_creates_parents(self):
        lock_path = os.path.join(self._tmp, "a", "b", "x.lock")
        with store.file_lock(lock_path):
            self.assertTrue(os.path.exists(lock_path))
        with store.file_lock(lock_path, exclusive=True):
            pass

    def test_ensure_version_creates_and_is_idempotent(self):
        data = store.ensure_version()
        self.assertEqual(data["schema_version"], 1)
        self.assertIn("created_at", data)
        self.assertEqual(data["migrated_from"], [])
        path = store.paths().store_version
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        data2 = store.ensure_version(migrated_from=["a"])
        data3 = store.ensure_version(migrated_from=["a", "b"])
        self.assertEqual(data2["migrated_from"], ["a"])
        self.assertEqual(data3["migrated_from"], ["a", "b"])
        data4 = store.ensure_version(migrated_from=["b"])
        self.assertEqual(data4["migrated_from"], ["a", "b"])
        with open(path, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["migrated_from"], ["a", "b"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
