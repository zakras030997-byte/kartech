# -*- coding: utf-8 -*-
"""Тесты расширения engagement.py (этап 1): режимы, поля профиля, хранилище."""
import json
import os
import shutil
import tempfile
import unittest

import engagement
import store


class EngagementExtTests(unittest.TestCase):
    def setUp(self):
        self._home = os.environ.get("KARTECH_HOME")
        self._tmp = tempfile.mkdtemp(prefix="kartech-eng-ext-")
        os.environ["KARTECH_HOME"] = self._tmp
        self.profile_path = os.path.join(self._tmp, "prog.json")
        with open(self.profile_path, "w", encoding="utf-8") as fh:
            json.dump({"program": "Test", "scope_domains": ["example.org"],
                       "pace": [1, 2]}, fh)

    def tearDown(self):
        if self._home is None:
            os.environ.pop("KARTECH_HOME", None)
        else:
            os.environ["KARTECH_HOME"] = self._home
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_profile_keeps_known_fields(self):
        raw = {
            "plan": "bb", "program": "P",
            "scope_domains": ["Example.com", "*.example.org"],
            "exclude_domains": ["admin.example.com"],
            "scope_note": "заметка", "rules": "одно правило",
            "pace": [1, 3], "max_rps": 5,
            "headers": {"User-Agent": "ua"},
            "exploit_allowed": True, "notes": "заметки",
            "unknown_field": "SECRET_VALUE",
        }
        with self.assertLogs("engagement", level="INFO") as logs:
            profile = engagement.validate_profile(raw, source="test")
        self.assertEqual(profile["plan"], "bb")
        self.assertEqual(profile["scope_domains"],
                         ["example.com", "*.example.org"])
        self.assertEqual(profile["exclude_domains"], ["admin.example.com"])
        self.assertEqual(profile["scope_note"], "заметка")
        self.assertEqual(profile["rules"], ["одно правило"])
        self.assertEqual(profile["pace"], (1.0, 3.0))
        self.assertEqual(profile["max_rps"], 5)
        self.assertEqual(profile["headers"], {"User-Agent": "ua"})
        self.assertIs(profile["exploit_allowed"], True)
        self.assertEqual(profile["notes"], "заметки")
        self.assertNotIn("unknown_field", profile)
        joined = "\n".join(logs.output)
        self.assertIn("unknown_field", joined)
        self.assertNotIn("SECRET_VALUE", joined)

    def test_profile_defaults(self):
        profile = engagement.validate_profile({"scope_domains": ["x.com"]})
        self.assertEqual(profile["exclude_domains"], [])
        self.assertFalse(profile["exploit_allowed"])
        self.assertEqual(profile["rules"], [])
        self.assertNotIn("max_rps", profile)

    def test_profile_validation_errors(self):
        bad_profiles = [
            {"scope_domains": ["x.com"], "exclude_domains": "bad"},
            {"scope_domains": ["x.com"], "exclude_domains": ["bad domain"]},
            {"scope_domains": ["x.com"], "max_rps": 0},
            {"scope_domains": ["x.com"], "max_rps": -1},
            {"scope_domains": ["x.com"], "max_rps": 1001},
            {"scope_domains": ["x.com"], "max_rps": True},
            {"scope_domains": ["x.com"], "max_rps": "5"},
            {"scope_domains": ["x.com"], "exploit_allowed": "true"},
            {"scope_domains": ["x.com"], "exploit_allowed": 1},
        ]
        for raw in bad_profiles:
            with self.assertRaises(engagement.EngagementError, msg=repr(raw)):
                engagement.validate_profile(raw)

    def test_modes_roundtrip_and_store_paths(self):
        self.assertEqual(engagement.current(),
                         {"mode": "combat", "profile": None,
                          "profile_path": None})
        for mode in ("passive", "own", "combat"):
            engagement.save(mode)
            self.assertEqual(engagement.current(),
                             {"mode": mode, "profile": None,
                              "profile_path": None})
            self.assertTrue(os.path.exists(
                os.path.join(self._tmp, "engagement.json")))
        engagement.save("bb", "prog", self.profile_path)
        cur = engagement.current()
        self.assertEqual(cur["mode"], "bb")
        self.assertEqual(cur["profile"], "prog")
        self.assertEqual(cur["profile_path"],
                         os.path.abspath(self.profile_path))
        with self.assertRaises(engagement.EngagementError):
            engagement.save("turbo")
        with self.assertRaises(engagement.EngagementError):
            engagement.save("bb", "prog", None)

    def test_corrupted_engagement_unknown(self):
        with open(store.paths().engagement, "w", encoding="utf-8") as fh:
            fh.write("{broken")
        self.assertEqual(engagement.current()["mode"], "unknown")

    def test_audit_writes_old_file_and_audit_sink(self):
        engagement.save("own")
        old = os.path.join(self._tmp, "engagement_audit.jsonl")
        self.assertTrue(os.path.exists(old))
        with open(old, encoding="utf-8") as fh:
            events = [json.loads(line) for line in fh if line.strip()]
        self.assertTrue(any(e.get("event") == "mode_change"
                            and e.get("mode") == "own" for e in events))
        decisions = store.paths().decisions
        self.assertTrue(os.path.exists(decisions))
        with open(decisions, encoding="utf-8") as fh:
            rows = [json.loads(line) for line in fh if line.strip()]
        self.assertTrue(any(r.get("mode") == "own" for r in rows))

    def test_constraints_label_exploit_allowed(self):
        profile = engagement.validate_profile({
            "scope_domains": ["x.com"], "exploit_allowed": True})
        self.assertIn("exploit разрешён", engagement.constraints_label(profile))
        default = engagement.validate_profile({"scope_domains": ["x.com"]})
        self.assertIn("выключены", engagement.constraints_label(default))


if __name__ == "__main__":
    unittest.main(verbosity=2)
