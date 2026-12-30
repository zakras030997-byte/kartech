# -*- coding: utf-8 -*-
"""Тесты единого аудита audit_sink.py: redaction, поля, ротация."""
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

import audit_sink as a
import store


class AuditSinkTests(unittest.TestCase):
    def setUp(self):
        self._home = os.environ.get("KARTECH_HOME")
        self._tmp = tempfile.mkdtemp(prefix="kartech-audit-")
        os.environ["KARTECH_HOME"] = self._tmp

    def tearDown(self):
        if self._home is None:
            os.environ.pop("KARTECH_HOME", None)
        else:
            os.environ["KARTECH_HOME"] = self._home
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _rows(self):
        path = store.paths().decisions
        with open(path, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def test_new_id_unique(self):
        ids = {a.new_id() for _ in range(100)}
        self.assertEqual(len(ids), 100)
        self.assertTrue(all(len(i) == 32 for i in ids))

    def test_redact_secret_keys_and_headers(self):
        data = {
            "target": "example.com",
            "password": "p1",
            "nested": {"API_KEY": "k1", "Token": "t1", "ok": "v"},
            "headers": {"Authorization": "Bearer abc",
                        "Cookie": "sid=1", "User-Agent": "ua"},
            "note": "Authorization=xyz Bearer abc123 password=hunter2",
            "url": "https://user:pass@example.com/path?token=SECRET",
        }
        clean = a.redact(data)
        self.assertEqual(clean["password"], "[REDACTED]")
        self.assertEqual(clean["nested"]["API_KEY"], "[REDACTED]")
        self.assertEqual(clean["nested"]["Token"], "[REDACTED]")
        self.assertEqual(clean["nested"]["ok"], "v")
        self.assertEqual(clean["headers"]["Authorization"], "[REDACTED]")
        self.assertEqual(clean["headers"]["Cookie"], "[REDACTED]")
        self.assertEqual(clean["headers"]["User-Agent"], "[REDACTED]")
        text = json.dumps(clean, ensure_ascii=False)
        for secret in ("p1", "k1", "t1", "abc123", "hunter2", "SECRET",
                       "user:pass"):
            self.assertNotIn(secret, text, secret)
        self.assertIn("[REDACTED]", text)
        self.assertIn("example.com/path", clean["url"])

    def test_redact_truncates_long_strings(self):
        clean = a.redact("x" * 1000)
        self.assertLessEqual(len(clean), 300)
        self.assertTrue(clean.endswith("..."))

    def test_sanitize_target(self):
        self.assertEqual(
            a.sanitize_target("https://user:pass@example.com:8443/p?q=1"),
            "example.com")
        onion = "a" * 56 + ".onion"
        self.assertEqual(a.sanitize_target(onion), onion)
        self.assertEqual(a.sanitize_target({"host": "https://1.2.3.4/x"}),
                         "1.2.3.4")
        self.assertIsNone(a.sanitize_target(None))

    def test_arg_keys_only_names(self):
        self.assertEqual(a.arg_keys({"token": "x", "target": "t", "a": 1}),
                         ["a", "target", "token"])
        self.assertEqual(a.arg_keys(None), [])

    def test_record_decision_and_action_fields(self):
        ctx = mock.Mock(mode="bb", source="mcp_stdio", project_id="p1",
                        profile={"program": "Test"}, tenant="t")
        decision = mock.Mock(allow=False, code="out_of_scope",
                             reason="нет scope: password=hunter2",
                             decision_id=a.new_id(),
                             target="https://u:p@ex.com/x?q=1", zone="public")
        rec = a.record_decision(decision, ctx, "vuln_scan",
                                ["target", "token"])
        self.assertEqual(rec["decision"], "deny")
        self.assertEqual(rec["code"], "out_of_scope")
        self.assertEqual(rec["target"], "ex.com")
        self.assertEqual(rec["source"], "mcp_stdio")
        self.assertEqual(rec["mode"], "bb")
        self.assertEqual(rec["profile"], "Test")
        self.assertEqual(rec["tenant"], "t")
        self.assertEqual(rec["project_id"], "p1")
        self.assertEqual(rec["decision_id"], decision.decision_id)
        self.assertNotIn("hunter2", rec["reason"])
        row = self._rows()[-1]
        for key in ("ts", "decision_id", "source", "tool", "project_id",
                    "mode", "profile", "tenant", "target", "zone",
                    "decision", "code", "reason", "arg_keys", "ok",
                    "duration_ms", "schema_version"):
            self.assertIn(key, row)
        rec2 = a.record_action("vuln_scan", ctx, "example.com", False,
                               duration_ms=12.5,
                               error="Bearer abcdef token=t0p token=zzz")
        self.assertEqual(rec2["duration_ms"], 12.5)
        self.assertFalse(rec2["ok"])
        self.assertNotIn("abcdef", rec2["reason"])
        self.assertNotIn("zzz", rec2["reason"])
        rec3 = a.record_denial("vuln_scan", "10.0.0.1", "private",
                               source="self_guard")
        self.assertEqual(rec3["decision"], "deny")
        rec4 = a.record_event({"event": "mode_change", "mode": "own",
                               "cookie": "secret-cookie"})
        self.assertEqual(rec4["mode"], "own")
        self.assertEqual(rec4["cookie"], "[REDACTED]")
        path = store.paths().decisions
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_rotation_keeps_history(self):
        with mock.patch.object(a, "ROTATE_BYTES", 600):
            ids = []
            for i in range(8):
                rec = a.record_action("tool", None, "example.com", True,
                                      duration_ms=i, error="x" * 120)
                ids.append(rec["decision_id"])
        path = store.paths().decisions
        rotated = path + ".1"
        self.assertTrue(os.path.exists(rotated))
        directory = os.path.dirname(path)
        all_ids = set()
        for name in os.listdir(directory):
            if name == "decisions.jsonl" or name.startswith("decisions.jsonl."):
                with open(os.path.join(directory, name),
                          encoding="utf-8") as fh:
                    for line in fh:
                        if line.strip():
                            all_ids.add(json.loads(line)["decision_id"])
        self.assertEqual(all_ids, set(ids))


if __name__ == "__main__":
    unittest.main(verbosity=2)
