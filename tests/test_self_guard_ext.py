# -*- coding: utf-8 -*-
"""Регрессионные тесты этапа 1 по находкам независимого ревью
и этапа 2 (metadata всегда deny, новые служебные диапазоны, DNS-pin)."""
import json
import os
import shutil
import tempfile
import importlib.util
import unittest
from unittest import mock

import core
import net_policy
import policy_engine as pe
import self_guard
import store
import targets_store as ts


class Stage1ReviewRegressionTests(unittest.TestCase):
    def setUp(self):
        self._home = os.environ.get("KARTECH_HOME")
        self._tmp = tempfile.mkdtemp(prefix="kartech-guard-ext-")
        os.environ["KARTECH_HOME"] = self._tmp

    def tearDown(self):
        if self._home is None:
            os.environ.pop("KARTECH_HOME", None)
        else:
            os.environ["KARTECH_HOME"] = self._home
        shutil.rmtree(self._tmp, ignore_errors=True)

    # ── находка 1: target_ip и другие целевые поля ───────────────────────────
    def test_target_ip_checked_by_self_guard_and_pdp(self):
        if importlib.util.find_spec("shotgun_frame") is None:   # открытая сборка
            self.skipTest("CVE-check framework is not included in this build")
        for args in ({"target_ip": "127.0.0.1"},
                     {"target_ip": "169.254.169.254"},
                     {"target_ip": "acme.com"},
                     {"hostname": "127.0.0.1"}):
            ok, why = self_guard.check_args(args, tool="stalking_deploy")
            self.assertFalse(ok, args)
            self.assertTrue(why)
        for mode in ("own", "combat"):
            d = pe.decide("stalking_deploy",
                          {"target_ip": "127.0.0.1", "campaign": "c"},
                          pe.Context(mode=mode))
            self.assertFalse(d.allow, mode)
        d = pe.decide("stalking_deploy", {"target_ip": "169.254.169.254"},
                      pe.Context(mode="combat"))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "metadata_denied")

    # ── находка 2: check_args(ctx=None) делегирует в decide(compat) ──────────
    def test_check_args_delegates_to_pdp_compat_and_fail_closed(self):
        if importlib.util.find_spec("shotgun_frame") is None:   # открытая сборка
            self.skipTest("CVE-check framework is not included in this build")
        with mock.patch.object(pe, "decide", wraps=pe.decide) as spy:
            ok, _why = self_guard.check_args({"target": "example.com"},
                                             tool="regress_ok")
            self.assertTrue(ok)
            self.assertTrue(spy.called)
            ctx = spy.call_args.args[2]
            self.assertEqual(ctx.mode, pe.COMPAT_MODE)
        with mock.patch.object(pe, "decide",
                               side_effect=RuntimeError("boom")):
            ok, why = self_guard.check_args({"target": "example.com"},
                                            tool="regress_fail")
            self.assertFalse(ok)
            self.assertIn("fail-closed", why)
            ok2, why2 = self_guard.check_target("example.com")
            self.assertFalse(ok2)
            self.assertIn("fail-closed", why2)

    # ── находка 3: гейты shotgun/onion вызывают PDP ──────────────────────────
    def test_shotgun_and_onion_gates_use_pdp(self):
        if importlib.util.find_spec("shotgun_frame") is None:   # открытая сборка
            self.skipTest("CVE-check framework is not included in this build")
        import shotgun_frame as sf
        from onion_probe.core import check_onion
        with mock.patch.object(pe, "decide", wraps=pe.decide) as spy:
            ok, _note, allow = sf.target_guard({"host": "127.0.0.1"},
                                               ["127.0.0.1/32"])
            self.assertTrue(ok)
            self.assertTrue(allow)
            self.assertTrue(spy.called)
        our_ip = self_guard.POLICY["our_ips"][0]
        ok, _note, allow = sf.target_guard(
            {"host": our_ip}, [our_ip + ("/128" if ":" in our_ip else "/32")])
        self.assertFalse(ok)
        self.assertFalse(allow)
        ok, _note, _allow = sf.target_guard({"host": "169.254.169.254"},
                                            ["169.254.169.254/32"])
        self.assertFalse(ok)
        our_onion = self_guard.POLICY["our_onions"][0]
        with self.assertRaises(PermissionError):
            check_onion(our_onion, socks=("127.0.0.1", 1),
                        allowed={our_onion})

    # ── находка 5: redaction журнала запретов self_guard ─────────────────────
    def test_audit_denial_redacts_secrets(self):
        self_guard.audit_denial(
            "regress_redact",
            "https://user:secretpass@example.com/x?token=SECRET123",
            "Authorization: Bearer SECRETXYZ")
        journal = os.path.join(self_guard.ROOT, ".artefacts",
                               "self_guard_denials.jsonl")
        with open(journal, encoding="utf-8") as handle:
            last = handle.read().splitlines()[-1]
        self.assertNotIn("SECRET123", last)
        self.assertNotIn("SECRETXYZ", last)
        self.assertNotIn("secretpass", last)
        with open(store.paths().decisions, encoding="utf-8") as handle:
            rows = [json.loads(line) for line in handle if line.strip()]
        raw = json.dumps(rows)
        self.assertNotIn("SECRET123", raw)
        self.assertNotIn("SECRETXYZ", raw)
        self.assertNotIn("secretpass", raw)

    # ── находка 6: duration_ms и record_action в core/mcp ────────────────────
    def test_core_run_tool_records_action_duration_and_target_ip(self):
        res = core.run_tool("nope", {"target_ip": "example.com"})
        self.assertFalse(res["ok"])
        with open(store.paths().decisions, encoding="utf-8") as handle:
            rows = [json.loads(line) for line in handle if line.strip()]
        event_rows = [r for r in rows if r.get("event") == "core_call"]
        action_rows = [r for r in rows if "event" not in r
                       and r.get("tool") == "nope"]
        self.assertTrue(event_rows)
        self.assertTrue(action_rows)
        for row in event_rows + action_rows:
            self.assertIsInstance(row.get("duration_ms"), int, row)
        self.assertEqual(action_rows[-1]["ok"], False)
        self.assertEqual(action_rows[-1]["target"], "example.com")

    def test_mcp_call_tool_records_action_duration(self):
        import mcp_server
        res = mcp_server.call_tool("nope", {})
        self.assertIn("unknown", res["content"][0]["text"])
        with open(store.paths().decisions, encoding="utf-8") as handle:
            rows = [json.loads(line) for line in handle if line.strip()]
        action_rows = [r for r in rows if r.get("source") == "mcp_stdio"
                       and r.get("tool") == "nope" and "event" not in r]
        self.assertTrue(action_rows)
        self.assertIsInstance(action_rows[-1].get("duration_ms"), int)
        self.assertFalse(action_rows[-1]["ok"])


class Stage2SelfGuardRegressionTests(unittest.TestCase):
    """Регрессии этапа 2: metadata всегда deny; новые служебные диапазоны."""

    def setUp(self):
        self._home = os.environ.get("KARTECH_HOME")
        self._tmp = tempfile.mkdtemp(prefix="kartech-guard2-")
        os.environ["KARTECH_HOME"] = self._tmp

    def tearDown(self):
        if self._home is None:
            os.environ.pop("KARTECH_HOME", None)
        else:
            os.environ["KARTECH_HOME"] = self._home
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _inject(self, entry):
        entries = [dict(e) for e in ts.list_entries(include_expired=True)]
        entries.append(entry)
        store.atomic_write_json(store.paths().targets,
                                {"schema_version": 2, "entries": entries})

    def test_metadata_always_denied_even_with_consent_record(self):
        import targets_store as ts
        consent = {"given": True, "by": "owner", "at": "2026-12-18T10:00:00Z",
                   "ref": "decision"}
        base = {"kind": "cidr", "zone": "private", "purpose": "own_asset",
                "consent": consent, "owner_override": True, "expires": None,
                "note": "", "added": 1.0, "tags": [], "legacy": False}
        for index, value in enumerate(("169.254.169.254/32", "fd00:ec2::254/128",
                                       "100.100.100.200/32",
                                       "::ffff:169.254.169.254/128")):
            self._inject(dict(base, id=f"tgt_meta_{index}", value=value))
        targets = ["169.254.169.254", "http://169.254.169.254/latest/",
                   "fd00:ec2::254", "100.100.100.200", "::ffff:169.254.169.254",
                   "metadata.google.internal", "metadata",
                   "0xA9FEA9FE", "2852039166", "0251.0376.0251.0376"]
        for target in targets:
            self.assertEqual(self_guard.classify(target), "metadata", target)
            ok, why = self_guard.check_args({"target": target}, tool="regress2")
            self.assertFalse(ok, target)
            self.assertTrue(why)
            ok, _why = self_guard.check_target(target)
            self.assertFalse(ok, target)
            for mode in ("passive", "bb", "own", "combat"):
                tool = "cve_lookup" if mode == "passive" else "vuln_scan"
                d = pe.decide(tool, {"target": target}, pe.Context(mode=mode))
                self.assertFalse(d.allow, (target, mode))
                self.assertEqual(d.code, "metadata_denied", (target, mode))
        # через резолвер — тоже
        resolver = lambda _h: ["::ffff:169.254.169.254"]  # noqa: E731
        d = pe.decide("vuln_scan", {"target": "public.example.com"},
                      pe.Context(mode="own"), resolve=True, resolver=resolver)
        self.assertEqual((d.allow, d.code), (False, "metadata_denied"))

    def test_new_service_ranges_are_private_and_denied(self):
        private = ["::ffff:127.0.0.1", "::ffff:10.0.0.1", "fe80::1", "fc00::1",
                  "fd00::1", "100.64.0.1", "100.100.100.199", "198.18.0.1",
                  "198.19.255.255", "224.0.0.1", "239.255.255.250",
                  "240.0.0.1", "ff02::1", "fec0::1", "0.0.0.0", "::"]
        for value in private:
            with self.subTest(value=value):
                self.assertIn(self_guard.classify(value), ("private", "loopback"))
                self.assertTrue(self_guard.is_private(value))
                ok, _why = self_guard.check_args({"target": value}, tool="regress2")
                self.assertFalse(ok)
                d = pe.decide("vuln_scan", {"target": value}, pe.Context(mode="bb"))
                self.assertFalse(d.allow)
        public = ["8.8.8.8", "203.0.113.5", "198.51.100.7", "192.0.2.1",
                  "2001:db8::1", "2001:4860:4860::8888", "::ffff:8.8.8.8"]
        for value in public:
            with self.subTest(value=value):
                self.assertEqual(self_guard.classify(value), "public")
                self.assertFalse(self_guard.is_private(value))
                ok, _why = self_guard.check_args({"target": value}, tool="regress2")
                self.assertTrue(ok, value)

    def test_check_args_resolve_uses_net_policy_pin(self):
        with mock.patch.object(net_policy, "resolve_pinned",
                               return_value=net_policy.ResolvedTarget(
                                   host="rebind.example.org", is_ip=False,
                                   addrs=("127.0.0.1",), chosen="127.0.0.1",
                                   family=2)) as spy:
            ok, why = self_guard.check_args({"target": "rebind.example.org"},
                                            tool="regress2", resolve=True)
        self.assertFalse(ok)
        self.assertTrue(spy.called)
        self.assertEqual(spy.call_args.args[0], "rebind.example.org")
        # без resolve=True резолва нет — прежнее поведение compat
        with mock.patch.object(net_policy, "resolve_pinned",
                               side_effect=AssertionError("не должен вызываться")):
            ok, _why = self_guard.check_args({"target": "rebind.example.org"})
        self.assertTrue(ok)
        # DNS fail-closed в полном контексте
        d = pe.decide("vuln_scan", {"target": "nx.example.com"},
                      pe.Context(mode="bb", profile={"scope_domains": ["*"]}),
                      resolve=True, resolver=lambda _h: [])
        self.assertEqual((d.allow, d.code), (False, "dns_error"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
