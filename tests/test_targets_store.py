# -*- coding: utf-8 -*-
"""Тесты реестра целей targets_store.py (этап 1)."""
import contextlib
import json
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

import allowlist_store
import store
import targets_store as ts

CONSENT = {"given": True, "by": "owner", "at": "2026-12-18T10:00:00Z",
           "ref": "test"}
ONION3 = "a" * 56 + ".onion"
ONION2 = "b" * 16 + ".onion"


class TargetsStoreTests(unittest.TestCase):
    def setUp(self):
        self._home = os.environ.get("KARTECH_HOME")
        self._tmp = tempfile.mkdtemp(prefix="kartech-targets-")
        os.environ["KARTECH_HOME"] = self._tmp
        self._patches = []

    def tearDown(self):
        for p in self._patches:
            p.stop()
        if self._home is None:
            os.environ.pop("KARTECH_HOME", None)
        else:
            os.environ["KARTECH_HOME"] = self._home
        shutil.rmtree(self._tmp, ignore_errors=True)

    # ── нормализация ─────────────────────────────────────────────────────────
    def test_validate_cidr_strict_and_kz(self):
        self.assertEqual(ts.validate_cidr("8.8.8.8"), "8.8.8.8/32")
        self.assertEqual(ts.validate_cidr("2001:db8::1"),
                         "2001:db8::1/128")
        self.assertEqual(ts.validate_cidr("::ffff:8.8.8.8"),
                         "8.8.8.8/32")
        with self.assertRaises(ts.TargetStoreError):
            ts.validate_cidr("10.0.0.1/24")
        with self.assertRaises(ts.TargetStoreError):
            ts.validate_cidr("192.0.2.111/32")
        with self.assertRaises(ts.TargetStoreError):
            ts.validate_cidr("192.0.2.0/24")
        with self.assertRaises(ts.TargetStoreError):
            ts.validate_cidr("::ffff:192.0.2.111")
        with self.assertRaises(ts.TargetStoreError):
            ts.validate_cidr("")

    def test_normalize_domains_onion_url(self):
        self.assertEqual(ts.normalize_target("domain", "Example.COM.")[1],
                         "example.com")
        self.assertEqual(ts.normalize_target("domain",
                                             "*.Sub.Example.org")[1],
                         "*.sub.example.org")
        self.assertEqual(ts.normalize_target("domain", "пример.рф")[1],
                         "xn--e1afmkfd.xn--p1ai")
        with self.assertRaises(ts.TargetStoreError):
            ts.normalize_target("domain", "bad_dom.com")
        self.assertEqual(ts.normalize_target("onion", ONION3)[1], ONION3)
        with self.assertRaises(ts.TargetStoreError):
            ts.normalize_target("onion", ONION2)
        self.assertEqual(ts.normalize_target("onion", ONION2, legacy=True)[1],
                         ONION2)
        with self.assertRaises(ts.TargetStoreError):
            ts.normalize_target("onion", "short.onion")
        self.assertEqual(
            ts.normalize_target("url", "https://Example.com/path?q=1")[1],
            "example.com")
        self.assertEqual(ts.normalize_target("url", "http://8.8.8.8/x")[1],
                         "8.8.8.8")
        with self.assertRaises(ts.TargetStoreError):
            ts.normalize_target("url", "ftp://example.com/file")

    def test_classify_zones(self):
        for value in ("10.0.0.1", "192.168.1.5", "127.0.0.1", "::1",
                      "100.64.0.1", "100.100.100.200", "169.254.169.254",
                      "fd00:ec2::254", "10.0.0.0/8", "198.18.0.1"):
            self.assertEqual(ts.classify(value), "private", value)
        self.assertEqual(ts.classify("8.8.8.8"), "public")
        self.assertEqual(ts.classify("93.184.216.0/24"), "public")
        self.assertEqual(ts.classify(ONION3), "onion")
        self.assertEqual(ts.classify("https://" + ONION3 + "/x"), "onion")
        self.assertEqual(ts.classify("example.com"), "public")
        self.assertEqual(ts.classify("acme.com"), "public")

    # ── добавление/удаление/дубликаты ────────────────────────────────────────
    def test_add_public_and_duplicate(self):
        entry, created = ts.add_entry("ip", "8.8.8.8", note="dns")
        self.assertTrue(created)
        self.assertTrue(entry["id"].startswith("tgt_"))
        self.assertEqual(entry["kind"], "ip")
        self.assertEqual(entry["zone"], "public")
        self.assertEqual(entry["purpose"], "other")
        self.assertFalse(entry["consent"]["given"])
        self.assertFalse(entry["legacy"])
        again, created2 = ts.add_entry("ip", "8.8.8.8", note="other")
        self.assertFalse(created2)
        self.assertEqual(again["id"], entry["id"])
        self.assertEqual(len(ts.list_entries()), 1)

    def test_list_filters_and_remove(self):
        e1, _ = ts.add_entry("domain", "example.com", note="one")
        e2, _ = ts.add_entry("cidr", "93.184.216.0/24", note="two")
        self.assertEqual(len(ts.list_entries()), 2)
        self.assertEqual(len(ts.list_entries(zone="public")), 2)
        self.assertEqual(len(ts.list_entries(purpose="other")), 2)
        self.assertEqual(len(ts.list_entries(purpose="client")), 0)
        remaining, removed = ts.remove_entry(e1["id"])
        self.assertTrue(removed)
        self.assertEqual([e["id"] for e in remaining], [e2["id"]])
        _rem, removed2 = ts.remove_entry("93.184.216.0/24")
        self.assertTrue(removed2)
        _rem, removed3 = ts.remove_entry("93.184.216.0/24")
        self.assertFalse(removed3)

    def test_update_note(self):
        e, _ = ts.add_entry("domain", "example.com", note="old")
        updated = ts.update_entry_note(e["id"], "new note")
        self.assertEqual(updated["note"], "new note")
        self.assertEqual(ts.list_entries()[0]["note"], "new note")
        with self.assertRaises(ts.TargetStoreError):
            ts.update_entry_note("tgt_missing", "x")

    # ── consent / зона / секреты / срок ──────────────────────────────────────
    def test_private_requires_consent_and_zone_not_downgraded(self):
        with self.assertRaises(ts.TargetStoreError):
            ts.add_entry("cidr", "10.1.0.0/16", note="lab")
        with self.assertRaises(ts.TargetStoreError):
            ts.add_entry("cidr", "10.1.0.0/16", zone="public",
                         consent=CONSENT)
        entry, created = ts.add_entry("cidr", "10.1.0.0/16", purpose="lab",
                                      consent=CONSENT, note="стенд")
        self.assertTrue(created)
        self.assertEqual(entry["zone"], "private")
        self.assertTrue(entry["consent"]["given"])
        with self.assertRaises(ts.TargetStoreError):
            ts.add_entry("domain", "example.com", purpose="client")
        with self.assertRaises(ts.TargetStoreError):
            ts.add_entry("domain", "acme.com", purpose="own_asset",
                         owner_override=True)
        own, created = ts.add_entry(
            "domain", "acme.com", purpose="own_asset",
            owner_override=True, consent=CONSENT)
        self.assertTrue(created)
        self.assertEqual(own["zone"], "public")
        with self.assertRaises(ts.TargetStoreError):
            ts.add_entry("onion", ONION3)

    def test_secrets_in_note_and_tags(self):
        for bad in ("Bearer abcdef", "password=hunter2", "token=abc",
                    "-----BEGIN PRIVATE KEY-----"):
            with self.assertRaises(ts.TargetStoreError, msg=bad):
                ts.add_entry("domain", "example.com", note=bad)
        entry, _ = ts.add_entry("domain", "example.com",
                                note="x " + "A" * 48 + " y")
        self.assertIn("[MASKED]", entry["note"])
        self.assertNotIn("A" * 40, entry["note"])
        with self.assertRaises(ts.TargetStoreError):
            ts.add_entry("domain", "example.org", tags=["secret=top"])

    def test_expires_date_only_and_filtering(self):
        entry, _ = ts.add_entry("domain", "example.com",
                                expires="2030-01-02")
        self.assertEqual(entry["expires"], "2030-01-02T23:59:59Z")
        self.assertFalse(ts.is_expired(entry, now=time.time()))
        old, _ = ts.add_entry("domain", "example.org", expires="2020-01-01")
        self.assertTrue(ts.is_expired(old, now=time.time()))
        values = [e["value"] for e in ts.list_entries()]
        self.assertNotIn("example.org", values)
        values_all = [e["value"] for e in ts.list_entries(include_expired=True)]
        self.assertIn("example.org", values_all)
        self.assertEqual(ts.find_matches("example.org"), [])
        self.assertEqual(len(ts.find_matches("example.org",
                                             include_expired=True)), 1)
        with self.assertRaises(ts.TargetStoreError):
            ts.add_entry("domain", "example.net", expires="not-a-date")

    # ── поиск совпадений ─────────────────────────────────────────────────────
    def test_find_matches(self):
        ts.add_entry("cidr", "93.184.216.0/24")
        ts.add_entry("ip", "8.8.8.8")
        ts.add_entry("ip", "2001:4860:4860::8888")
        ts.add_entry("domain", "example.com")
        ts.add_entry("domain", "*.example.org")
        ts.add_entry("onion", ONION3, consent=CONSENT)
        self.assertEqual(len(ts.find_matches("93.184.216.10")), 1)
        self.assertEqual(len(ts.find_matches("8.8.8.8")), 1)
        self.assertEqual(len(ts.find_matches("2001:4860:4860::8888")), 1)
        self.assertEqual(len(ts.find_matches("example.com")), 1)
        self.assertEqual(len(ts.find_matches("sub.example.com")), 0)
        self.assertEqual(len(ts.find_matches("example.org")), 1)
        self.assertEqual(len(ts.find_matches("api.example.org")), 1)
        self.assertEqual(len(ts.find_matches("deep.api.example.org")), 1)
        self.assertEqual(len(ts.find_matches("notexample.org")), 0)
        self.assertEqual(len(ts.find_matches(ONION3)), 1)
        self.assertEqual(len(ts.find_matches("https://example.com/x")), 1)
        matched = ts.find_matches("node1.lab.local", ips=["8.8.8.8"])
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0]["value"], "8.8.8.8")

    # ── миграция legacy ──────────────────────────────────────────────────────
    def test_migrate_legacy_idempotent_and_preserves_sources(self):
        paths = store.paths()
        old_allow = [
            {"cidr": "192.0.2.114/32", "note": "тестовая атака",
             "added": 100.0},
            {"cidr": "82.146.38.164/32", "note": "заказ", "added": 101.0},
        ]
        with open(os.path.join(paths.root, "allowlist.json"), "w",
                  encoding="utf-8") as fh:
            json.dump(old_allow, fh, ensure_ascii=False)
        with open(paths.onion_allow, "w", encoding="utf-8") as fh:
            fh.write("# comment\nzarub.io\n5.252.32.48\n")
        fake_root = os.path.join(self._tmp, "repo")
        os.makedirs(fake_root)
        with open(os.path.join(fake_root, "allowlist.json"), "w",
                  encoding="utf-8") as fh:
            json.dump([{"cidr": "213.133.102.118/32", "note": "root"}], fh)
        with open(os.path.join(fake_root, "onion_allow.txt"), "w",
                  encoding="utf-8") as fh:
            fh.write("ignored.example.com\n")
        self._patches.append(mock.patch.object(ts, "ROOT", fake_root))
        self._patches[-1].start()
        report = ts.migrate_legacy()
        self.assertEqual(report.imported, 5)
        self.assertEqual(report.errors, [])
        entries = ts.list_entries()
        self.assertEqual(len(entries), 5)
        self.assertTrue(all(e["legacy"] for e in entries))
        self.assertTrue(all(e["consent"]["given"] is False for e in entries))
        self.assertTrue(all(e["purpose"] == "other" for e in entries))
        by_value = {e["value"]: e for e in entries}
        self.assertEqual(by_value["192.0.2.114/32"]["note"],
                         "тестовая атака")
        self.assertIn("zarub.io", by_value)
        self.assertIn("5.252.32.48", by_value)
        # оригиналы на месте и не изменены, копии в legacy/
        self.assertTrue(os.path.exists(os.path.join(paths.root,
                                                    "allowlist.json")))
        self.assertTrue(os.path.exists(paths.onion_allow))
        legacy_files = os.listdir(paths.legacy_dir)
        self.assertIn("allowlist.json", legacy_files)
        self.assertIn("onion_allow.txt", legacy_files)
        self.assertIn("root-allowlist.json", legacy_files)
        version = json.load(open(paths.store_version, encoding="utf-8"))
        self.assertEqual(version["schema_version"], 1)
        self.assertTrue(version["migrated_from"])
        # повторная миграция идемпотентна
        report2 = ts.migrate_legacy()
        self.assertEqual(report2.imported, 0)
        self.assertGreater(report2.skipped, 0)
        self.assertEqual(len(ts.list_entries()), 5)

    def test_auto_migration_on_first_access(self):
        paths = store.paths()
        with open(os.path.join(paths.root, "allowlist.json"), "w",
                  encoding="utf-8") as fh:
            json.dump([{"cidr": "192.0.2.112/32", "note": "auto"}], fh)
        entries = ts.list_entries()
        self.assertEqual(len(entries), 1)
        self.assertTrue(entries[0]["legacy"])
        self.assertTrue(os.path.exists(paths.targets))
        data = json.load(open(paths.targets, encoding="utf-8"))
        self.assertEqual(data["schema_version"], 2)

    def test_read_path_never_writes_under_shared_lock(self):
        # targets.json отсутствует, есть legacy allowlist: авто-миграция
        # должна писать только под эксклюзивной блокировкой.
        root = store.store_dir()
        with open(os.path.join(root, "allowlist.json"), "w",
                  encoding="utf-8") as handle:
            json.dump([{"cidr": "8.8.8.8/32", "note": "x"}], handle)
        state = {"exclusive": None, "wrote_under_shared": False}
        orig_lock = store.file_lock
        orig_save = ts._save_unlocked

        @contextlib.contextmanager
        def spy_lock(path, exclusive=False):
            prev = state["exclusive"]
            state["exclusive"] = bool(exclusive)
            try:
                with orig_lock(path, exclusive=exclusive):
                    yield
            finally:
                state["exclusive"] = prev

        def spy_save(data):
            if state["exclusive"] is not True:
                state["wrote_under_shared"] = True
            return orig_save(data)

        with mock.patch.object(store, "file_lock", side_effect=spy_lock), \
                mock.patch.object(ts, "_save_unlocked", side_effect=spy_save):
            entries = ts.list_entries()
        self.assertFalse(state["wrote_under_shared"])
        self.assertEqual([e["value"] for e in entries], ["8.8.8.8/32"])
        self.assertTrue(os.path.exists(store.paths().targets))

    def test_mapped_ipv6_url_and_zone_cases(self):
        ts.add_entry("cidr", "10.1.0.0/16", purpose="lab",
                     consent=CONSENT)
        matches = ts.find_matches("::ffff:10.1.2.3")
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["value"], "10.1.0.0/16")
        entry, created = ts.add_entry("url", "https://Example.com/path?q=1",
                                      consent=CONSENT)
        self.assertTrue(created)
        self.assertEqual(entry["value"], "example.com")
        self.assertEqual([e["id"] for e in ts.find_matches(
            "https://example.com/other")], [entry["id"]])
        # KZ нельзя добавить как цель (в т.ч. покрывающей сетью)
        with self.assertRaises(ts.TargetStoreError):
            ts.add_entry("ip", "192.0.2.111", consent=CONSENT)
        self.assertEqual(ts.classify("192.0.2.111"), "public")

    def test_corrupted_targets_json_fails_closed(self):
        paths = store.paths()
        with open(paths.targets, "w", encoding="utf-8") as fh:
            fh.write("{broken")
        with self.assertRaises(ts.TargetStoreError):
            ts.list_entries()
        with self.assertRaises(ts.TargetStoreError):
            ts.add_entry("domain", "example.com")

    # ── фасад allowlist_store ────────────────────────────────────────────────
    def test_allowlist_facade(self):
        entries, created = allowlist_store.add_entry("8.8.8.8", "dns")
        self.assertTrue(created)
        self.assertEqual(entries, [{"cidr": "8.8.8.8/32", "note": "dns",
                                    "added": entries[0]["added"]}])
        self.assertEqual(allowlist_store.cidrs(), ["8.8.8.8/32"])
        entries2, created2 = allowlist_store.add_entry("8.8.8.8/32", "new")
        self.assertFalse(created2)
        self.assertEqual(entries2[0]["note"], "new")
        # приватный адрес из GUI старого allowlist тоже добавляется
        entries3, created3 = allowlist_store.add_entry("127.0.0.1", "ws")
        self.assertTrue(created3)
        self.assertIn("127.0.0.1/32", allowlist_store.cidrs())
        remaining, removed = allowlist_store.remove_entry("8.8.8.8")
        self.assertTrue(removed)
        self.assertEqual([e["cidr"] for e in remaining],
                         ["127.0.0.1/32"])
        # kind=ip из targets_store тоже виден в совместимом представлении
        ts.add_entry("ip", "1.1.1.1", note="cf")
        self.assertIn("1.1.1.1/32", allowlist_store.cidrs())


if __name__ == "__main__":
    unittest.main(verbosity=2)
