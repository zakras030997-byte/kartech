# -*- coding: utf-8 -*-
"""Тесты этапа 2: поток согласия (kartech_cli targets …, targets_store, PDP).

Сценарии спецификации 2.5: приватная цель без --consent → ошибка; с consent →
запись; подтверждение legacy-записи; отказ для metadata; запрет 0.0.0.0/0;
--owner-override только локально; истечение срока; события согласия в аудите.
Плюс 2.4: локальный стенд 127.0.0.1/32 с purpose=lab и consent легален в own.
"""
import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

import kartech_cli
import policy_engine as pe
import store
import targets_store as ts

CONSENT = {"given": True, "by": "owner", "at": "2026-12-18T10:00:00Z",
           "ref": "decision-2026-12-18"}
ONION3 = "c" * 56 + ".onion"


def ctx(mode, profile=None, source="gui"):
    return pe.Context(mode=mode, profile=profile, source=source)


def _decisions():
    path = store.paths().decisions
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def _consent_events():
    return [r for r in _decisions()
            if r.get("tool") == "targets_store"
            and r.get("code") == "consent_changed"]


class IsolatedHome(unittest.TestCase):
    def setUp(self):
        self._home = os.environ.get("KARTECH_HOME")
        self._tmp = tempfile.mkdtemp(prefix="kartech-consent-")
        os.environ["KARTECH_HOME"] = self._tmp

    def tearDown(self):
        if self._home is None:
            os.environ.pop("KARTECH_HOME", None)
        else:
            os.environ["KARTECH_HOME"] = self._home
        shutil.rmtree(self._tmp, ignore_errors=True)

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = kartech_cli.main(list(argv))
        return rc, out.getvalue(), err.getvalue()


class ConsentStoreTests(IsolatedHome):
    # ── 2.1: согласие обязательно для private/onion/lab/own_asset/client ────
    def test_private_requires_consent(self):
        with self.assertRaises(ts.TargetStoreError):
            ts.add_entry("cidr", "127.0.0.1/32", purpose="lab")
        with self.assertRaises(ts.TargetStoreError):
            ts.add_entry("cidr", "10.1.0.0/16", purpose="lab")
        with self.assertRaises(ts.TargetStoreError):
            ts.add_entry("onion", ONION3)
        with self.assertRaises(ts.TargetStoreError):
            ts.add_entry("domain", "acme.com", purpose="own_asset",
                         owner_override=True)
        with self.assertRaises(ts.TargetStoreError):
            ts.add_entry("domain", "client.example.net", purpose="client")
        entry, created = ts.add_entry("cidr", "127.0.0.1/32", purpose="lab",
                                      consent=CONSENT, note="локальный стенд")
        self.assertTrue(created)
        self.assertEqual(entry["zone"], "private")
        self.assertTrue(entry["consent"]["given"])
        self.assertEqual(entry["consent"]["ref"], "decision-2026-12-18")

    def test_metadata_cannot_be_added(self):
        for value in ("169.254.169.254", "169.254.169.254/32",
                      "::ffff:169.254.169.254", "fd00:ec2::254",
                      "100.100.100.200", "metadata.google.internal",
                      "http://169.254.169.254/latest/meta-data/"):
            with self.assertRaises(ts.TargetStoreError, msg=value) as caught:
                ts.add_entry(None, value, purpose="own_asset", consent=CONSENT,
                             owner_override=True)
            self.assertIn("metadata_denied", str(caught.exception), value)
        self.assertEqual(ts.list_entries(include_expired=True), [])

    def test_default_route_and_all_networks_forbidden(self):
        for value in ("0.0.0.0/0", "::/0"):
            with self.assertRaises(ts.TargetStoreError, msg=value) as caught:
                ts.add_entry("cidr", value, purpose="own_asset", consent=CONSENT,
                             owner_override=True)
            self.assertIn("0.0.0.0/0", str(caught.exception), value)
        # покрывающая mapped-сеть отклоняется (KZ-правило срабатывает раньше)
        with self.assertRaises(ts.TargetStoreError):
            ts.add_entry("cidr", "::ffff:0:0/96", purpose="own_asset",
                         consent=CONSENT, owner_override=True)

    def test_public_network_needs_owner_override(self):
        # публичная СЕТЬ с lab/own_asset/client без override — отказ
        for purpose in ("lab", "own_asset", "client"):
            with self.assertRaises(ts.TargetStoreError, msg=purpose):
                ts.add_entry("cidr", "203.0.113.0/24", purpose=purpose,
                             consent=CONSENT)
        # одиночный адрес и purpose other/bb — как раньше
        entry, created = ts.add_entry("ip", "203.0.113.7", purpose="client",
                                      consent=CONSENT)
        self.assertTrue(created)
        entry, created = ts.add_entry("cidr", "203.0.113.0/24", purpose="other")
        self.assertTrue(created)
        # с override — разрешено, с предупреждением
        warning = ts.check_dangerous("cidr", "198.51.100.0/24", "public",
                                     "client", True, False)
        self.assertIn("public_network_override", warning)
        self.assertIsNone(ts.check_dangerous("cidr", "10.1.0.0/16", "private",
                                             "lab", False, False))

    def test_consent_entry_creates_new_revision_and_keeps_history(self):
        legacy, _ = ts.add_entry("cidr", "10.9.0.0/16", legacy=True)
        self.assertFalse(legacy["consent"]["given"])
        self.assertTrue(legacy["legacy"])
        updated = ts.consent_entry(legacy["id"], ref="paper-1",
                                   expires="2030-01-01")
        self.assertTrue(updated["consent"]["given"])
        self.assertEqual(updated["consent"]["ref"], "paper-1")
        self.assertEqual(updated["expires"], "2030-01-01T23:59:59Z")
        self.assertNotIn("consent_history", updated)  # первой ревизии не было
        again = ts.consent_entry(legacy["id"], by="cto", ref="paper-2")
        self.assertEqual(again["consent"]["ref"], "paper-2")
        self.assertEqual(again["consent_history"][-1]["ref"], "paper-1")
        self.assertEqual(again["expires"], "2030-01-01T23:59:59Z")
        # PDP: до подтверждения запись не давала прав, теперь даёт
        d = pe.decide("vuln_scan", {"target": "10.9.1.1"}, ctx("own"))
        self.assertTrue(d.allow, (d.code, d.reason))
        with self.assertRaises(ts.TargetStoreError):
            ts.consent_entry("tgt_missing", ref="x")
        with self.assertRaises(ts.TargetStoreError):
            ts.consent_entry(legacy["id"], consent={"given": False})

    def test_expiry_change_and_removal_audited(self):
        entry, _ = ts.add_entry("cidr", "10.2.0.0/16", purpose="lab",
                                consent=CONSENT)
        updated = ts.update_entry_expiry(entry["id"], "2030-06-01")
        self.assertEqual(updated["expires"], "2030-06-01T23:59:59Z")
        cleared = ts.update_entry_expiry(entry["id"], None)
        self.assertIsNone(cleared["expires"])
        with self.assertRaises(ts.TargetStoreError):
            ts.update_entry_expiry(entry["id"], "not-a-date")
        remaining, removed = ts.remove_entry("10.2.0.0/16")
        self.assertTrue(removed)
        self.assertEqual(remaining, [])
        _rest, removed2 = ts.remove_entry("10.2.0.0/16")
        self.assertFalse(removed2)
        actions = [(r["action"], r["value"]) for r in _consent_events()]
        self.assertEqual(actions, [("add", "10.2.0.0/16"),
                                   ("expires", "10.2.0.0/16"),
                                   ("expires", "10.2.0.0/16"),
                                   ("remove", "10.2.0.0/16")])
        remove_row = _consent_events()[-1]
        self.assertEqual(remove_row["decision"], "allow")
        self.assertEqual(remove_row["source"], "cli")

    def test_consent_events_have_no_secrets(self):
        entry, _ = ts.add_entry("cidr", "10.3.0.0/16", purpose="lab",
                                consent={"given": True, "by": "owner",
                                         "at": "2026-12-18T10:00:00Z",
                                         "ref": "dogovor-777 token=SECRET123"},
                                note="стенд")
        events = _consent_events()
        self.assertEqual(len(events), 1)
        row = events[0]
        for key in ("ts", "decision_id", "source", "tool", "decision", "code",
                    "arg_keys", "target", "zone", "schema_version"):
            self.assertIn(key, row)
        self.assertEqual(row["tool"], "targets_store")
        self.assertEqual(row["decision"], "allow")
        self.assertEqual(row["code"], "consent_changed")
        self.assertEqual(row["entry_id"], entry["id"])
        self.assertIn("ref", row["arg_keys"])
        raw = json.dumps(_decisions(), ensure_ascii=False)
        self.assertNotIn("SECRET123", raw)
        self.assertNotIn("стенд", raw)          # note в аудит не пишется
        # секрет в ref маскируется audit_sink.redact
        self.assertIn("[REDACTED]", row["ref"])
        # секрет в note вообще не даёт добавить запись
        with self.assertRaises(ts.TargetStoreError):
            ts.add_entry("cidr", "10.4.0.0/16", purpose="lab", consent=CONSENT,
                         note="password=hunter2")
        self.assertEqual(len(_consent_events()), 1)

    def test_gui_facade_audits_with_source_gui(self):
        import allowlist_store
        allowlist_store.add_entry("10.5.0.0/16", "ws")
        rows = _consent_events()
        self.assertEqual([r["source"] for r in rows], ["gui"])
        self.assertTrue(rows[0]["consent_given"])   # приватный из GUI — с consent


class ConsentPdpTests(IsolatedHome):
    # ── 2.4: локальный стенд как первоклассный сценарий ─────────────────────
    def test_lab_loopback_allowed_only_with_consent_in_own(self):
        for mode in ("own", "combat", "bb"):
            d = pe.decide("vuln_scan", {"target": "127.0.0.1"}, ctx(mode))
            self.assertFalse(d.allow, mode)
            self.assertEqual(d.code, "private_no_consent", mode)
        ts.add_entry("cidr", "127.0.0.1/32", purpose="lab", consent=CONSENT)
        for mode in ("own", "combat"):
            d = pe.decide("vuln_scan", {"target": "127.0.0.1"}, ctx(mode))
            self.assertTrue(d.allow, (mode, d.code, d.reason))
            self.assertTrue(d.effective["tls_verify"])   # без tls_insecure
        d = pe.decide("vuln_scan", {"target": "http://127.0.0.1:8080/"}, ctx("own"))
        self.assertTrue(d.allow, (d.code, d.reason))
        profile = {"program": "P", "scope_domains": ["example.com"]}
        d = pe.decide("vuln_scan", {"target": "127.0.0.1"},
                      ctx("bb", profile))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "private_no_consent")
        d = pe.decide("cve_lookup", {"target": "127.0.0.1"}, ctx("passive"))
        self.assertFalse(d.allow)
        # ::1/128 — то же самое
        ts.add_entry("cidr", "::1/128", purpose="lab", consent=CONSENT)
        d = pe.decide("vuln_scan", {"target": "[::1]:443"}, ctx("own"))
        self.assertTrue(d.allow, (d.code, d.reason))

    def test_lab_tls_insecure_flag(self):
        ts.add_entry("cidr", "127.0.0.1/32", purpose="lab", consent=CONSENT,
                     tls_insecure=True)
        d = pe.decide("probe_http", {"target": "127.0.0.1"}, ctx("own"))
        self.assertTrue(d.allow)
        self.assertFalse(d.effective["tls_verify"])
        # bb — всегда проверка TLS
        d = pe.decide("probe_http", {"target": "127.0.0.1"},
                      ctx("bb", {"scope_domains": ["*"]}))
        self.assertFalse(d.allow)
        self.assertTrue(d.effective["tls_verify"])
        # вторая цель без lab-записи отменяет послабление
        ts.add_entry("ip", "203.0.113.7", consent=CONSENT)
        d = pe.decide("probe_http", {"target": "127.0.0.1",
                                     "probe_url": "https://203.0.113.7/"},
                      ctx("own"))
        self.assertTrue(d.allow, (d.code, d.reason))
        self.assertTrue(d.effective["tls_verify"])
        with self.assertRaises(ts.TargetStoreError):
            ts.add_entry("cidr", "10.7.0.0/16", purpose="client",
                         consent=CONSENT, tls_insecure=True)

    def test_expired_consent_gives_no_rights(self):
        ts.add_entry("cidr", "127.0.0.1/32", purpose="lab", consent=CONSENT,
                     expires="2020-01-01")
        d = pe.decide("vuln_scan", {"target": "127.0.0.1"}, ctx("own"))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "consent_expired")
        ts.consent_entry(ts.list_entries(include_expired=True)[0]["id"],
                         ref="renewed", expires="2030-01-01")
        d = pe.decide("vuln_scan", {"target": "127.0.0.1"}, ctx("own"))
        self.assertTrue(d.allow, (d.code, d.reason))

    def test_own_domain_override_rules_and_subdomain_inheritance(self):
        # свои домены запрещены по умолчанию во всех режимах (passive —
        # пассивным инструментом, сетевые там запрещены самим режимом)
        for mode in ("passive", "bb", "own", "combat"):
            d = pe.decide("cve_lookup", {"target": "acme.com"}, ctx(mode))
            self.assertFalse(d.allow, mode)
            self.assertEqual(d.code, "own_asset_no_override", mode)
        # только owner_override + consent, только own/combat
        ts.add_entry("domain", "acme.com", purpose="own_asset",
                     owner_override=True, consent=CONSENT)
        for mode in ("own", "combat"):
            for target in ("acme.com", "kz.acme.com",
                           "https://api.acme.com/x"):
                d = pe.decide("vuln_scan", {"target": target}, ctx(mode))
                self.assertTrue(d.allow, (mode, target, d.code, d.reason))
        profile = {"program": "P", "scope_domains": ["acme.com"]}
        d = pe.decide("vuln_scan", {"target": "kz.acme.com"},
                      ctx("bb", profile))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "own_asset_no_override")
        d = pe.decide("cve_lookup", {"target": "acme.com"}, ctx("passive"))
        self.assertFalse(d.allow)
        # поддомен не наследует от обычной (не own_asset) записи
        ts.add_entry("domain", "client.example.net", purpose="client",
                     consent=CONSENT)
        d = pe.decide("vuln_scan", {"target": "www.client.example.net"}, ctx("own"))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "not_in_own_targets")

    def test_owner_override_in_tool_args_is_ignored(self):
        # owner_override/consent в аргументах инструмента (например, от MCP
        # клиента) ни на что не влияют — только запись в targets.json
        for args in ({"target": "acme.com", "owner_override": True},
                     {"target": "acme.com", "owner_override": True,
                      "consent": {"given": True}},
                     {"target": "10.1.2.3", "owner_override": True}):
            d = pe.decide("vuln_scan", args, ctx("own"))
            self.assertFalse(d.allow, args)
        d = pe.decide("vuln_scan", {"target": "acme.com", "owner_override": True},
                      ctx("bb", {"scope_domains": ["acme.com"]}))
        self.assertFalse(d.allow)

    def test_owner_override_not_reachable_via_mcp_whitelist(self):
        import mcp_server
        for tool, allowed in mcp_server._ARG_WHITELIST.items():
            for key in ("owner_override", "consent", "allow_private_dns",
                        "tls_insecure", "ssh_hop", "egress"):
                self.assertNotIn(key, allowed, (tool, key))
        self.assertNotIn("targets_add", mcp_server.TOOLS_SPEC)


class ConsentCliTests(IsolatedHome):
    def test_cli_add_requires_consent_flag(self):
        rc, out, err = self.cli("targets", "add", "10.1.0.0/16", "--purpose", "lab")
        self.assertEqual(rc, 1)
        self.assertIn("согласие", err)
        self.assertIn("--consent", err)
        rc, out, err = self.cli("targets", "add", ONION3)
        self.assertEqual(rc, 1)
        rc, out, err = self.cli("targets", "add", "acme.com", "--purpose",
                                "own_asset", "--owner-override")
        self.assertEqual(rc, 1)
        self.assertEqual(ts.list_entries(include_expired=True), [])
        self.assertEqual(_consent_events(), [])

    def test_cli_add_with_consent_lists_and_removes(self):
        rc, out, err = self.cli("targets", "add", "127.0.0.1/32", "--purpose",
                                "lab", "--consent", "--ref", "decision-1",
                                "--note", "локальный стенд")
        self.assertEqual(rc, 0, err)
        self.assertIn("добавлено", out)
        self.assertIn("рекомендуется указать срок", err)
        rc, out, _err = self.cli("targets", "list")
        self.assertEqual(rc, 0)
        self.assertIn("127.0.0.1/32", out)
        self.assertIn("lab", out)
        self.assertIn("да (owner)", out)
        rc, out, _err = self.cli("targets", "list", "--json")
        data = json.loads(out)
        self.assertEqual(data[0]["value"], "127.0.0.1/32")
        rc, out, _err = self.cli("targets", "list", "--purpose", "client")
        self.assertEqual(rc, 0)
        self.assertIn("записей нет", out)
        # дубликат не создаётся
        rc, out, _err = self.cli("targets", "add", "127.0.0.1/32", "--purpose",
                                 "lab", "--consent")
        self.assertEqual(rc, 0)
        self.assertIn("уже существует", out)
        self.assertEqual(len(ts.list_entries()), 1)
        rc, out, _err = self.cli("targets", "remove", "127.0.0.1/32")
        self.assertEqual(rc, 0)
        self.assertIn("удалено", out)
        rc, out, err = self.cli("targets", "remove", "127.0.0.1/32")
        self.assertEqual(rc, 1)
        self.assertIn("не найдено", err)

    def test_cli_refuses_metadata_and_default_route(self):
        for value in ("169.254.169.254", "0.0.0.0/0", "::/0"):
            rc, _out, err = self.cli("targets", "add", value, "--consent",
                                     "--ref", "x", "--owner-override")
            self.assertEqual(rc, 1, value)
            self.assertTrue(err.strip(), value)
        self.assertEqual(ts.list_entries(include_expired=True), [])

    def test_cli_public_network_requires_override_and_warns(self):
        rc, _out, err = self.cli("targets", "add", "203.0.113.0/24", "--purpose",
                                 "client", "--consent", "--ref", "c1")
        self.assertEqual(rc, 1)
        self.assertIn("owner_override", err)
        rc, out, err = self.cli("targets", "add", "203.0.113.0/24", "--purpose",
                                "client", "--consent", "--ref", "c1",
                                "--owner-override")
        self.assertEqual(rc, 0)
        self.assertIn("public_network_override", err)
        warning_rows = [r for r in _consent_events() if r.get("warning")]
        self.assertEqual(len(warning_rows), 1)
        self.assertTrue(warning_rows[0]["owner_override"])
        self.assertEqual(warning_rows[0]["value"], "203.0.113.0/24")

    def test_cli_consent_legacy_and_expiry(self):
        legacy, _ = ts.add_entry("cidr", "10.9.0.0/16", legacy=True)
        rc, out, _err = self.cli("targets", "list")
        self.assertEqual(rc, 0)
        self.assertIn("нет [legacy]", out)
        rc, _out, err = self.cli("targets", "consent", legacy["id"])
        self.assertEqual(rc, 1)
        self.assertIn("--ref", err)
        rc, out, _err = self.cli("targets", "consent", "10.9.0.0/16", "--ref",
                                 "paper-3", "--expires", "2030-01-01")
        self.assertEqual(rc, 0, _err)
        self.assertIn("согласие подтверждено", out)
        d = pe.decide("vuln_scan", {"target": "10.9.1.1"}, ctx("own"))
        self.assertTrue(d.allow, (d.code, d.reason))
        rc, out, _err = self.cli("targets", "list")
        self.assertIn("2030-01-01T23:59:59Z", out)
        rc, out, _err = self.cli("targets", "expires", legacy["id"],
                                 "--expires", "2020-01-01")
        self.assertEqual(rc, 0)
        rc, out, _err = self.cli("targets", "list")
        self.assertNotIn("10.9.0.0", out)        # истёкшая скрыта
        rc, out, _err = self.cli("targets", "list", "--all")
        self.assertIn("истёкло", out)
        d = pe.decide("vuln_scan", {"target": "10.9.1.1"}, ctx("own"))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "consent_expired")
        # запись legacy создана через API add_entry (аудитируется как add);
        # затем подтверждение и смена срока
        actions = [r["action"] for r in _consent_events()]
        self.assertEqual(actions, ["add", "consent+expires", "expires"])

    def test_cli_add_expires_in_past_marks_expired(self):
        rc, out, _err = self.cli("targets", "add", "10.6.0.0/16", "--purpose",
                                 "lab", "--consent", "--ref", "old",
                                 "--expires", "2020-01-01")
        self.assertEqual(rc, 0)
        self.assertIn("2020-01-01", out)
        self.assertEqual(ts.list_entries(), [])
        d = pe.decide("vuln_scan", {"target": "10.6.1.1"}, ctx("own"))
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "consent_expired")

    def test_cli_allow_private_dns_flag(self):
        rc, _out, err = self.cli("targets", "add", "intra.example.org",
                                 "--purpose", "own_asset", "--consent",
                                 "--ref", "d", "--owner-override",
                                 "--allow-private-dns")
        self.assertEqual(rc, 0, err)
        entry = ts.list_entries()[0]
        self.assertTrue(entry["allow_private_dns"])
        d = pe.decide("vuln_scan", {"target": "intra.example.org"}, ctx("own"),
                      resolve=True, resolver=lambda _h: ["10.0.0.5"])
        self.assertTrue(d.allow, (d.code, d.reason))


if __name__ == "__main__":
    unittest.main(verbosity=2)
