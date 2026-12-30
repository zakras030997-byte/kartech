# -*- coding: utf-8 -*-
"""Тесты единого PDP policy_engine.py: матрица решений этапа 1."""
import json
import os
import shutil
import tempfile
import unittest

import policy_engine as pe
import self_guard
import store
import targets_store as ts

CONSENT = {"given": True, "by": "owner", "at": "2026-12-18T10:00:00Z",
           "ref": "test"}
OUR_ONION = self_guard.POLICY["our_onions"][0]
OUR_IP = "192.0.2.113"


def ctx(mode, profile=None, source="gui", license=None, tenant=None):
    return pe.Context(mode=mode, profile=profile, source=source,
                      license=license, tenant=tenant)


def bb_profile(**extra):
    data = {"program": "Test", "scope_domains": ["example.com",
                                                 "*.example.org",
                                                 "inner.example.org"],
            "exclude_domains": ["admin.example.org"],
            "pace": (2.0, 5.0),
            "headers": {"User-Agent": "bugbounty-Test"}}
    data.update(extra)
    return data


class PolicyMatrixTests(unittest.TestCase):
    def setUp(self):
        self._home = os.environ.get("KARTECH_HOME")
        self._tmp = tempfile.mkdtemp(prefix="kartech-policy-")
        os.environ["KARTECH_HOME"] = self._tmp

    def tearDown(self):
        if self._home is None:
            os.environ.pop("KARTECH_HOME", None)
        else:
            os.environ["KARTECH_HOME"] = self._home
        shutil.rmtree(self._tmp, ignore_errors=True)

    # ── 1. metadata всегда deny ──────────────────────────────────────────────
    def test_metadata_denied_all_modes(self):
        targets = ["169.254.169.254", "fd00:ec2::254", "100.100.100.200",
                   "metadata.google.internal", "metadata",
                   "instance-data.ec2.internal"]
        profiles = {"bb": bb_profile(), "own": None, "combat": None,
                    "passive": None}
        for target in targets:
            for mode, profile in profiles.items():
                d = pe.decide("vuln_scan", {"target": target},
                              ctx(mode, profile))
                self.assertFalse(d.allow, (target, mode))
                self.assertEqual(d.code, "metadata_denied", (target, mode))
        # даже с записью override в combat. Этап 2: metadata нельзя добавить
        # через store (metadata_denied), поэтому запись инжектится напрямую,
        # чтобы доказать запрет PDP при наличии такой записи.
        paths = store.paths()
        entries = [dict(e) for e in ts.list_entries(include_expired=True)]
        entries.append({
            "id": "tgt_meta_override", "kind": "cidr", "value": "169.254.169.254/32",
            "zone": "private", "purpose": "own_asset", "consent": dict(CONSENT),
            "owner_override": True, "expires": None, "note": "", "added": 1.0,
            "tags": [], "legacy": False})
        store.atomic_write_json(paths.targets,
                                {"schema_version": 2, "entries": entries})
        with self.assertRaises(ts.TargetStoreError):
            ts.add_entry("cidr", "169.254.169.254/32", purpose="own_asset",
                         owner_override=True, consent=CONSENT)
        d = pe.decide("vuln_scan", {"target": "169.254.169.254"},
                      ctx("combat"))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "metadata_denied")

    # ── 2. приватные сети ────────────────────────────────────────────────────
    def test_private_without_consent_denied(self):
        for mode in ("own", "combat"):
            d = pe.decide("vuln_scan", {"target": "10.1.2.3"}, ctx(mode))
            self.assertFalse(d.allow, mode)
            self.assertEqual(d.code, "private_no_consent", mode)

    def test_private_entry_without_consent_denied(self):
        paths = store.paths()
        entry = {
            "id": "tgt_legacy_private", "kind": "cidr",
            "value": "10.9.0.0/16", "zone": "private", "purpose": "other",
            "consent": {"given": False, "by": None, "at": None, "ref": None},
            "owner_override": False, "expires": None, "note": "legacy",
            "added": 1.0, "tags": [], "legacy": True,
        }
        store.atomic_write_json(paths.targets, {
            "schema_version": 2, "entries": [entry]})
        d = pe.decide("vuln_scan", {"target": "10.9.1.1"}, ctx("combat"))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "private_no_consent")

    def test_private_with_consent_own_and_combat_allow_bb_deny(self):
        ts.add_entry("cidr", "10.1.0.0/16", purpose="lab",
                     consent=CONSENT, note="стенд")
        for mode in ("own", "combat"):
            d = pe.decide("vuln_scan", {"target": "10.1.2.3"}, ctx(mode))
            self.assertTrue(d.allow, (mode, d))
            self.assertEqual(d.code, "ok")
        d = pe.decide("vuln_scan", {"target": "10.1.2.3"},
                      ctx("bb", bb_profile()))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "private_no_consent")
        d = pe.decide("cve_lookup", {"target": "10.1.2.3"}, ctx("passive"))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "private_no_consent")

    def test_private_expired_entry_denied(self):
        ts.add_entry("cidr", "10.2.0.0/16", purpose="lab",
                     consent=CONSENT, expires="2020-01-01")
        d = pe.decide("vuln_scan", {"target": "10.2.3.4"}, ctx("own"))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "consent_expired")

    # ── 3. свои активы ───────────────────────────────────────────────────────
    def test_our_ip_domain_onion_override_rules(self):
        d = pe.decide("vuln_scan", {"target": OUR_IP}, ctx("own"))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "own_asset_no_override")
        # запись с owner_override + consent
        ts.add_entry("cidr", OUR_IP, purpose="other", owner_override=True,
                     consent=CONSENT)
        ts.add_entry("domain", "acme.com", purpose="own_asset",
                     owner_override=True, consent=CONSENT)
        ts.add_entry("onion", OUR_ONION, purpose="own_asset",
                     owner_override=True, consent=CONSENT)
        for mode in ("own", "combat"):
            for target in (OUR_IP, "acme.com", OUR_ONION):
                d = pe.decide("vuln_scan", {"target": target}, ctx(mode))
                self.assertTrue(d.allow, (mode, target, d.code, d.reason))
        # bb — даже в scope own-активы запрещены
        profile = bb_profile()
        profile["scope_domains"] = ["acme.com", "*.example.org"]
        for target in (OUR_IP, "acme.com", OUR_ONION):
            d = pe.decide("vuln_scan", {"target": target},
                          ctx("bb", profile))
            self.assertFalse(d.allow, target)
            self.assertEqual(d.code, "own_asset_no_override", target)
        d = pe.decide("cve_lookup", {"target": "acme.com"}, ctx("passive"))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "own_asset_no_override")

    def test_our_asset_only_purpose_without_consent_denied(self):
        paths = store.paths()
        entry = {
            "id": "tgt_our_noconsent", "kind": "domain",
            "value": "acme.com", "zone": "public", "purpose": "own_asset",
            "consent": {"given": False, "by": None, "at": None, "ref": None},
            "owner_override": True, "expires": None, "note": "",
            "added": 1.0, "tags": [], "legacy": False,
        }
        store.atomic_write_json(paths.targets, {
            "schema_version": 2, "entries": [entry]})
        d = pe.decide("vuln_scan", {"target": "acme.com"}, ctx("combat"))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "own_asset_no_override")

    # ── 4. bb scope ──────────────────────────────────────────────────────────
    def test_bb_scope_matrix(self):
        profile = bb_profile()
        allow_cases = ["example.com", "api.example.org",
                       "deep.api.example.org", "example.org",
                       "https://example.com/path?q=1"]
        deny_cases = ["evil.com", "notexample.com", "admin.example.org",
                      "x.admin.example.org", "example.com.evil.org",
                      "example.org.evil.com"]
        for target in allow_cases:
            d = pe.decide("vuln_scan", {"target": target}, ctx("bb", profile))
            self.assertTrue(d.allow, (target, d.code, d.reason))
        for target in deny_cases:
            d = pe.decide("vuln_scan", {"target": target}, ctx("bb", profile))
            self.assertFalse(d.allow, target)
            self.assertEqual(d.code, "out_of_scope", target)

    def test_bb_without_profile_denied(self):
        d = pe.decide("vuln_scan", {"target": "example.com"}, ctx("bb", None))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "out_of_scope")

    def test_bb_dns_resolve_to_loopback_denied(self):
        calls = []

        def resolver(host):
            calls.append(host)
            return ["127.0.0.1"]

        d = pe.decide("vuln_scan", {"target": "inner.example.org"},
                      ctx("bb", bb_profile()), resolve=True,
                      resolver=resolver)
        self.assertFalse(d.allow)
        # этап 2: публичное имя → приватный IP = resolves_private
        self.assertEqual(d.code, "resolves_private")
        self.assertEqual(calls, ["inner.example.org"])

    def test_dns_resolution_failure_fail_closed(self):
        def broken(_host):
            raise RuntimeError("resolver down")

        for resolver in (lambda _h: [], broken):
            d = pe.decide("vuln_scan", {"target": "inner.example.org"},
                          ctx("bb", bb_profile()), resolve=True,
                          resolver=resolver)
            self.assertFalse(d.allow)
            self.assertEqual(d.code, "dns_error")
        ts.add_entry("ip", "93.184.216.34", consent=CONSENT)
        d = pe.decide("vuln_scan", {"target": "93.184.216.34"}, ctx("own"),
                      resolve=True, resolver=lambda _h: [])
        self.assertTrue(d.allow, (d.code, d.reason))
        # compat сохраняет прежнее поведение: неразрешённое имя не отказ
        d = pe.decide("vuln_scan", {"target": "example.com"},
                      pe.compat_context(), resolve=True,
                      resolver=lambda _h: [])
        self.assertTrue(d.allow)

    def test_expired_plus_active_without_consent(self):
        ts.add_entry("cidr", "10.3.0.0/16", purpose="other",
                     expires="2020-01-01", legacy=True)
        ts.add_entry("cidr", "10.3.0.0/16", purpose="lab", legacy=True)
        d = pe.decide("vuln_scan", {"target": "10.3.1.1"}, ctx("combat"))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "private_no_consent")
        # истёкшая + активная с согласием — разрешена
        ts.add_entry("cidr", "10.4.0.0/16", purpose="other",
                     expires="2020-01-01", legacy=True)
        ts.add_entry("cidr", "10.4.0.0/16", purpose="lab", consent=CONSENT)
        d = pe.decide("vuln_scan", {"target": "10.4.1.1"}, ctx("combat"))
        self.assertTrue(d.allow, (d.code, d.reason))

    def test_url_record_and_mapped_ipv6_consent(self):
        ts.add_entry("url", "https://Example.com/path?x=1", consent=CONSENT)
        d = pe.decide("vuln_scan", {"target": "https://example.com/a"},
                      ctx("own"))
        self.assertTrue(d.allow, (d.code, d.reason))
        ts.add_entry("cidr", "10.5.0.0/16", purpose="lab", consent=CONSENT)
        d = pe.decide("vuln_scan", {"target": "::ffff:10.5.1.2"},
                      ctx("combat"))
        self.assertTrue(d.allow, (d.code, d.reason))

    def test_bb_effective_fields_and_unique_ids(self):
        d1 = pe.decide("vuln_scan", {"target": "example.com"},
                       ctx("bb", bb_profile()))
        d2 = pe.decide("vuln_scan", {"target": "example.com"},
                       ctx("bb", bb_profile()))
        self.assertNotEqual(d1.decision_id, d2.decision_id)
        self.assertEqual(len(d1.decision_id), 32)
        self.assertEqual(d1.effective["mode"], "bb")
        self.assertEqual(d1.effective["pace"], (2.0, 5.0))
        self.assertEqual(d1.effective["headers"],
                         {"User-Agent": "bugbounty-Test"})
        self.assertTrue(d1.effective["tls_verify"])
        self.assertFalse(d1.effective["exploit_allowed"])
        d_combat = pe.decide("vuln_scan", {}, ctx("combat"))
        self.assertTrue(d_combat.effective["exploit_allowed"])
        self.assertEqual(d_combat.effective["headers"], {})

    # ── 5. passive ───────────────────────────────────────────────────────────
    def test_passive_matrix(self):
        for tool in ("vuln_scan", "shotgun_check", "probe_http", "onion_scan"):
            d = pe.decide(tool, {}, ctx("passive"))
            self.assertFalse(d.allow, tool)
            self.assertEqual(d.code, "mode_passive", tool)
        d = pe.decide("cve_lookup", {}, ctx("passive"))
        self.assertTrue(d.allow)
        d = pe.decide("recon_wayback",
                      {"target": "https://example.com/x"}, ctx("passive"))
        self.assertTrue(d.allow, (d.code, d.reason))
        d = pe.decide("exploit_match", {"target": "8.8.8.8"}, ctx("passive"))
        self.assertTrue(d.allow)

    # ── 6. onion ─────────────────────────────────────────────────────────────
    def test_external_onion_matrix(self):
        onion = "b" * 56 + ".onion"
        d = pe.decide("onion_scan", {"target": onion},
                      ctx("bb", bb_profile()))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "onion_forbidden")
        d = pe.decide("onion_scan", {"target": onion}, ctx("passive"))
        self.assertFalse(d.allow)
        d = pe.decide("onion_scan", {"target": onion}, ctx("own"))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "onion_no_consent")
        ts.add_entry("onion", onion, purpose="own_asset", consent=CONSENT)
        for mode in ("own", "combat"):
            d = pe.decide("onion_scan", {"target": onion}, ctx(mode))
            self.assertTrue(d.allow, (mode, d.code, d.reason))

    # ── 7. own/combat публичные цели и истечение ─────────────────────────────
    def test_own_public_requires_record_and_expiry(self):
        d = pe.decide("vuln_scan", {"target": "example.com"}, ctx("own"))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "not_in_own_targets")
        ts.add_entry("domain", "example.com", purpose="other",
                     consent=CONSENT)
        d = pe.decide("vuln_scan", {"target": "example.com"}, ctx("own"))
        self.assertTrue(d.allow, (d.code, d.reason))
        d = pe.decide("vuln_scan", {"target": "www.example.com"}, ctx("own"))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "not_in_own_targets")
        ts.add_entry("domain", "expired.example.net", purpose="other",
                     consent=CONSENT, expires="2020-01-01")
        d = pe.decide("vuln_scan", {"target": "expired.example.net"},
                      ctx("own"))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "consent_expired")

    # ── 8. exploit в bb и неизвестный режим ──────────────────────────────────
    def test_exploit_forbidden_in_bb_unless_profile_allows(self):
        profile = bb_profile()
        for tool, args in (("onion_exploit", {}),
                           ("sim_defender", {}),
                           ("steal_capture", {}),
                           ("shotgun_check",
                            {"target": "example.com", "exploit": True}),
                           ("shotgun_check",
                            {"target": "example.com", "attack": True}),
                           ("shotgun_check",
                            {"target": "example.com",
                             "mode": "exploit"})):
            d = pe.decide(tool, args, ctx("bb", profile))
            self.assertFalse(d.allow, (tool, args))
            self.assertEqual(d.code, "exploit_forbidden_bb", (tool, args))
        allow_prof = bb_profile(exploit_allowed=True)
        d = pe.decide("shotgun_check", {"target": "example.com"},
                      ctx("bb", allow_prof))
        self.assertTrue(d.allow, (d.code, d.reason))

    def test_unknown_mode_and_bad_target_fail_closed(self):
        d = pe.decide("vuln_scan", {"target": "example.com"},
                      ctx("unknown"))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "mode_unknown")
        paths = store.paths()
        store.atomic_write_json(paths.targets, {"schema_version": 2,
                                                "entries": "broken"})
        d = pe.decide("vuln_scan", {"target": "example.com"},
                      ctx("combat"))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "store_error")

    # ── 9. подписчики MCP HTTP: переходная совместимость ─────────────────────
    def test_subscriber_compat_hazard_preserved(self):
        lic = {"license_id": "kt-x", "plan": "combat"}
        prof = {"tools_allowed": ["shotgun_check"]}
        c = ctx("combat", prof, source="mcp_http", license=lic,
                tenant="kt-x")
        d = pe.decide("shotgun_check", {"target": "203.0.113.5"}, c)
        self.assertTrue(d.allow, (d.code, d.reason))
        d = pe.decide("shotgun_check", {"target": "10.0.0.5"}, c)
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "private_no_consent")
        d = pe.decide("shotgun_check", {"target": OUR_IP}, c)
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "own_asset_no_override")
        d = pe.decide("shotgun_check", {"target": "169.254.169.254"}, c)
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "metadata_denied")
        # bb-профиль подписчика без scope_domains: public пока разрешён
        c_bb = ctx("bb", {"tools_allowed": ["shotgun_check"]},
                   source="mcp_http", license={"license_id": "kt-b"})
        d = pe.decide("shotgun_check", {"target": "203.0.113.5"}, c_bb)
        self.assertTrue(d.allow, (d.code, d.reason))
        # вне mcp_http совместимость не действует
        d = pe.decide("vuln_scan", {"target": "203.0.113.5"},
                      ctx("bb", {"tools_allowed": ["vuln_scan"]}))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "out_of_scope")

    # ── 10. аудит решений ────────────────────────────────────────────────────
    def test_decisions_audited_and_redacted(self):
        pe.decide("recon_wayback",
                  {"target": "https://example.com/path?token=SECRET123",
                   "api_key": "TOPSECRET"},
                  ctx("passive", source="cli"))
        pe.decide("vuln_scan", {"target": "10.0.0.1"}, ctx("own"))
        path = store.paths().decisions
        self.assertTrue(os.path.exists(path))
        raw = open(path, encoding="utf-8").read()
        self.assertNotIn("SECRET123", raw)
        self.assertNotIn("TOPSECRET", raw)
        rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
        self.assertEqual(len(rows), 2)
        required = {"ts", "decision_id", "source", "tool", "project_id",
                    "mode", "profile", "tenant", "target", "zone",
                    "decision", "code", "reason", "arg_keys", "ok",
                    "duration_ms", "schema_version"}
        for row in rows:
            self.assertTrue(required.issubset(row.keys()), row.keys())
        allow_row = [r for r in rows if r["decision"] == "allow"][0]
        self.assertEqual(allow_row["target"], "example.com")
        self.assertEqual(allow_row["args"] if "args" in allow_row else
                         allow_row["arg_keys"],
                         ["api_key", "target"])
        deny_row = [r for r in rows if r["decision"] == "deny"][0]
        self.assertEqual(deny_row["code"], "private_no_consent")
        self.assertEqual(deny_row["zone"], "private")


if __name__ == "__main__":
    unittest.main(verbosity=2)
