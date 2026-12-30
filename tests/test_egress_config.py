# -*- coding: utf-8 -*-
"""Тесты этапа 2: явный egress (egress_config.py, core.t_vuln_scan, CLI).

Сценарии спецификации 2.5: значения по умолчанию (direct), отсутствие файла
не ломает; неизвестный маршрут → ошибка; в t_vuln_scan нет жёсткого waw
(статическая проверка). Сеть не используется (socks5 — только localhost).
"""
import contextlib
import inspect
import io
import json
import os
import shutil
import socket
import stat
import tempfile
import unittest
from unittest import mock

import core
import egress_config as ec
import kartech_cli
import store

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL_PATH = os.path.join(ROOT, "tools", "recon_vuln_scan.py")

GOOD = {
    "schema_version": 1, "default": "direct",
    "routes": {
        "waw": {"kind": "ssh_hop", "host": "root@203.0.113.9", "port": 22,
                "key": "~/.ssh/lab_test_key",
                "known_hosts": "~/.ssh/lab_test_known_hosts",
                "hostkey_alias": "fleet-TEST",
                "options": ["BindInterface=en0", "GlobalKnownHostsFile=/dev/null"]},
        "tor": {"kind": "socks5", "host": "127.0.0.1", "port": 9050},
        "corp": {"kind": "http_proxy", "host": "proxy.internal", "port": 3128},
    },
}


def _write(path, data, mode=0o600):
    with open(path, "w", encoding="utf-8") as handle:
        if isinstance(data, str):
            handle.write(data)
        else:
            json.dump(data, handle)
    os.chmod(path, mode)


class IsolatedHome(unittest.TestCase):
    def setUp(self):
        self._home = os.environ.get("KARTECH_HOME")
        self._tmp = tempfile.mkdtemp(prefix="kartech-egress-")
        os.environ["KARTECH_HOME"] = self._tmp

    def tearDown(self):
        if self._home is None:
            os.environ.pop("KARTECH_HOME", None)
        else:
            os.environ["KARTECH_HOME"] = self._home
        shutil.rmtree(self._tmp, ignore_errors=True)

    @property
    def cfg_path(self):
        return os.path.join(self._tmp, "egress.json")


class EgressConfigTests(IsolatedHome):
    def test_missing_file_means_direct_and_does_not_break(self):
        self.assertFalse(os.path.exists(ec.config_path()))
        cfg = ec.load()
        self.assertFalse(cfg.loaded)
        self.assertEqual(cfg.default, "direct")
        self.assertEqual(cfg.routes, {})
        route = ec.select(None)
        self.assertTrue(route.is_direct)
        self.assertEqual(route.name, "direct")
        self.assertEqual(ec.select("direct").kind, "direct")

    def test_unknown_route_is_error_not_silent_direct(self):
        with self.assertRaises(ec.EgressConfigError) as caught:
            ec.select("waw")
        self.assertEqual(caught.exception.code, "egress_not_configured")
        self.assertIn("маршрут не настроен", str(caught.exception))
        _write(self.cfg_path, GOOD)
        with self.assertRaises(ec.EgressConfigError) as caught:
            ec.select("nope")
        self.assertEqual(caught.exception.code, "egress_not_configured")
        self.assertIn("tor", str(caught.exception))     # список доступных
        self.assertIn("waw", str(caught.exception))

    def test_load_validate_and_select_routes(self):
        _write(self.cfg_path, GOOD)
        cfg = ec.load()
        self.assertTrue(cfg.loaded)
        self.assertEqual(cfg.default, "direct")
        self.assertEqual(sorted(cfg.routes), ["corp", "tor", "waw"])
        waw = ec.select("waw")
        self.assertEqual(waw.kind, "ssh_hop")
        self.assertEqual(waw.host, "root@203.0.113.9")
        self.assertEqual(waw.port, 22)
        self.assertEqual(waw.key, os.path.expanduser("~/.ssh/lab_test_key"))
        self.assertEqual(waw.options, ("BindInterface=en0",
                                       "GlobalKnownHostsFile=/dev/null"))
        self.assertEqual(ec.select("tor").port, 9050)
        self.assertEqual(ec.select("corp").kind, "http_proxy")
        self.assertTrue(ec.select(None).is_direct)
        # default может указывать на именованный маршрут
        data = dict(GOOD, default="tor")
        _write(self.cfg_path, data)
        self.assertEqual(ec.select(None).name, "tor")
        self.assertEqual(ec.select("").name, "tor")

    def test_invalid_config_fails_closed(self):
        cases = [
            ("{broken", "не читается"),
            ({"default": "nope", "routes": {}}, "неизвестный маршрут"),
            ({"default": "direct", "routes": []}, "routes"),
            ({"default": "direct", "routes": {"a!": {"kind": "direct"}}}, "имя маршрута"),
            ({"default": "direct", "routes": {"a": {"kind": "tor"}}}, "вид маршрута"),
            ({"default": "direct", "routes": {"direct": {"kind": "direct"}}}, "зарезервировано"),
            ({"default": "direct", "routes": {"a": {"kind": "socks5", "host": "127.0.0.1"}}}, "port"),
            ({"default": "direct", "routes": {"a": {"kind": "socks5", "host": "127.0.0.1", "port": 70000}}}, "1..65535"),
            ({"default": "direct", "routes": {"a": {"kind": "socks5", "host": "user:pass@127.0.0.1", "port": 1}}}, "userinfo"),
            ({"default": "direct", "routes": {"a": {"kind": "http_proxy", "host": "http://127.0.0.1", "port": 1}}}, "схемы"),
            ({"default": "direct", "routes": {"a": {"kind": "socks5", "host": "127.0.0.1", "port": 1, "extra": 1}}}, "неизвестные поля"),
            ({"default": "direct", "routes": {"a": {"kind": "ssh_hop", "host": "root@203.0.113.9", "known_hosts": "kh"}}, }, "key"),
            ({"default": "direct", "routes": {"a": {"kind": "ssh_hop", "host": "root@203.0.113.9", "key": "k"}}}, "known_hosts"),
            ({"default": "direct", "routes": {"a": {"kind": "ssh_hop", "host": "root@203.0.113.9", "key": "k", "known_hosts": "kh",
                                                    "options": ["StrictHostKeyChecking=no"]}}}, "запрещена"),
            ({"default": "direct", "routes": {"a": {"kind": "ssh_hop", "host": "root@203.0.113.9", "key": "k", "known_hosts": "kh",
                                                    "options": ["UserKnownHostsFile=/dev/null"]}}}, "запрещена"),
            ({"default": "direct", "routes": {"a": {"kind": "ssh_hop", "host": "root@203.0.113.9", "key": "k", "known_hosts": "kh",
                                                    "options": ["bad option"]}}}, "опция"),
            ({"default": "direct", "routes": {"a": {"kind": "ssh_hop", "host": "u:s@203.0.113.9", "key": "k", "known_hosts": "kh"}}}, "user@host"),
            ({"default": "direct", "routes": {"a": {"kind": "ssh_hop", "host": "root@203.0.113.9", "key": "k", "known_hosts": "kh",
                                                    "bogus": 1}}}, "неизвестные поля"),
            ({"default": "direct", "routes": {}, "surprise": 1}, "неизвестные поля"),
        ]
        for data, needle in cases:
            with self.subTest(data=data):
                _write(self.cfg_path, data)
                with self.assertRaises(ec.EgressConfigError) as caught:
                    ec.load()
                self.assertIn(needle, str(caught.exception))
                # производные пути тоже fail-closed
                with self.assertRaises(ec.EgressConfigError):
                    ec.select(None)
        # IPv6-прокси допустим только валидный
        _write(self.cfg_path, {"default": "direct", "routes": {
            "v6": {"kind": "socks5", "host": "::1", "port": 9050}}})
        self.assertEqual(ec.select("v6").host, "::1")
        _write(self.cfg_path, {"default": "direct", "routes": {
            "bad6": {"kind": "socks5", "host": "fe80::1::", "port": 9050}}})
        with self.assertRaises(ec.EgressConfigError):
            ec.load()

    def test_ssh_argv_enforces_host_key_check(self):
        _write(self.cfg_path, GOOD)
        argv = ec.ssh_argv(ec.select("waw"))
        self.assertEqual(argv[0], "ssh")
        self.assertIn("BatchMode=yes", argv)
        self.assertIn("StrictHostKeyChecking=yes", argv)
        self.assertNotIn("StrictHostKeyChecking=no", " ".join(argv))
        self.assertIn("HostKeyAlias=fleet-TEST", argv)
        self.assertIn("BindInterface=en0", argv)
        self.assertEqual(argv[-3:], ["-p", "22", "root@203.0.113.9"])
        self.assertEqual(argv[argv.index("-i") + 1], os.path.expanduser("~/.ssh/lab_test_key"))
        self.assertIn("UserKnownHostsFile=" + os.path.expanduser("~/.ssh/lab_test_known_hosts"), argv)
        # порт по умолчанию — 22
        data = dict(GOOD, routes={"h": {"kind": "ssh_hop", "host": "203.0.113.9",
                                        "key": "k", "known_hosts": "kh"}})
        _write(self.cfg_path, data)
        argv = ec.ssh_argv(ec.select("h"))
        self.assertEqual(argv[-3:], ["-p", "22", "203.0.113.9"])
        self.assertNotIn("HostKeyAlias", " ".join(argv))
        with self.assertRaises(ec.EgressConfigError):
            ec.ssh_argv(ec.select("tor"))

    def test_save_writes_0600_and_roundtrips(self):
        cfg = ec.EgressConfig(default="tor", path=self.cfg_path, loaded=True,
                              routes={"tor": ec.Route("tor", "socks5", "127.0.0.1", 9050),
                                      "h": ec.Route("h", "ssh_hop", "root@203.0.113.9", 22,
                                                    "~/.ssh/k", "~/.ssh/kh", "fleet-X",
                                                    ("BatchMode=yes",))})
        ec.save(cfg)
        mode = stat.S_IMODE(os.stat(self.cfg_path).st_mode)
        self.assertEqual(mode, 0o600)
        again = ec.load()
        self.assertTrue(again.loaded)
        self.assertEqual(again.default, "tor")
        self.assertEqual(sorted(again.routes), ["h", "tor"])
        self.assertEqual(again.routes["h"].options, ("BatchMode=yes",))
        self.assertEqual(again.routes["tor"].port, 9050)
        # describe не раскрывает путь к ключу
        self.assertEqual(again.routes["h"].describe()["key"], "задан")

    def test_test_route_direct_and_local_socks(self):
        self.assertTrue(ec.test_route(ec.DIRECT_ROUTE)["ok"])
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        # backlog > 1: без accept() первое соединение остаётся в очереди слушателя, и
        # второй коннект при listen(1) macOS отказывает — флик теста
        server.listen(16)
        port = server.getsockname()[1]
        try:
            route = ec.Route("local", "socks5", "127.0.0.1", port)
            result = ec.test_route(route, timeout=2)
            self.assertTrue(result["ok"], result)
            self.assertIn("socks5", result["note"])
            self.assertIsInstance(result["duration_ms"], int)
        finally:
            server.close()
        # закрытый порт — отказ без исключения
        closed = ec.Route("closed", "http_proxy", "127.0.0.1", port)
        result = ec.test_route(closed, timeout=1)
        self.assertFalse(result["ok"])
        self.assertIn("недоступен", result["note"])

    def test_test_route_ssh_reports_failure_without_paths(self):
        # несуществующий ключ → ssh падает; в ответе нет абсолютных путей
        _write(self.cfg_path, {"default": "direct", "routes": {"x": {
            "kind": "ssh_hop", "host": "203.0.113.9", "port": 2222,
            "key": os.path.join(self._tmp, "missing_key"),
            "known_hosts": os.path.join(self._tmp, "missing_kh")}}})
        with mock.patch.object(ec.subprocess, "run", return_value=mock.Mock(
                returncode=255, stdout="", stderr=(
                    "Warning: Identity file /Users/someone/.ssh/missing_key not accessible.\n"
                    "ssh: connect to host 203.0.113.9 port 2222: Operation timed out\n"))):
            result = ec.test_route(ec.select("x"), timeout=1)
        self.assertFalse(result["ok"])
        self.assertNotIn("/Users/", result["note"])
        self.assertNotIn("missing_key", result["note"])
        with mock.patch.object(ec.subprocess, "run", return_value=mock.Mock(
                returncode=1, stdout="", stderr="Permission denied (publickey).\n")):
            result = ec.test_route(ec.select("x"), timeout=1)
        self.assertIn("Permission denied", result["note"])

    def test_audit_selection_records_effective_egress(self):
        ec.audit_selection(ec.DIRECT_ROUTE, tool="unit", target="203.0.113.5")
        with open(store.paths().decisions, encoding="utf-8") as handle:
            rows = [json.loads(line) for line in handle if line.strip()]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["event"], "egress")
        self.assertEqual(rows[0]["code"], "egress_selected")
        self.assertEqual(rows[0]["effective"], {"egress": "direct", "kind": "direct"})
        self.assertEqual(rows[0]["tool"], "unit")
        self.assertEqual(rows[0]["source"], "cli")


class VulnScanEgressTests(IsolatedHome):
    def run_scan(self, args):
        seen = {}

        def fake_py(script, argv, timeout=240):
            seen["argv"] = list(argv)
            return {"ok": True, "data": {}}

        with mock.patch.object(core, "_py", side_effect=fake_py), \
                mock.patch.object(core, "_cve_enrich", side_effect=lambda d, **k: d):
            with mock.patch.object(core.sys, "platform", "darwin"):
                res = core.t_vuln_scan(args)
        return res, seen.get("argv", [])

    def decisions(self):
        path = store.paths().decisions
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def test_no_implicit_hop_even_on_darwin(self):
        res, argv = self.run_scan({"target": "203.0.113.5"})
        self.assertTrue(res["ok"], res)
        self.assertNotIn("--ssh-hop", argv)
        self.assertEqual(argv, ["--target", "203.0.113.5", "--mode", "passive",
                                "--budget", str(core.SCAN_BUDGET)])
        self.assertEqual(res["data"]["path"], "direct")
        self.assertEqual(res["data"]["egress"], "direct")
        events = [r for r in self.decisions() if r.get("event") == "egress"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["effective"]["egress"], "direct")
        self.assertEqual(events[0]["tool"], "vuln_scan")
        # ssh_hop=False (планировщик) — принудительно direct
        res, argv = self.run_scan({"target": "203.0.113.5", "ssh_hop": False})
        self.assertNotIn("--ssh-hop", argv)
        self.assertEqual(res["data"]["path"], "direct")

    def test_requested_but_unconfigured_route_is_clear_error(self):
        for hop in ("waw", True):
            res, argv = self.run_scan({"target": "203.0.113.5", "ssh_hop": hop})
            self.assertFalse(res["ok"], hop)
            self.assertEqual(res["reason"], "egress_not_configured", hop)
            self.assertIn("маршрут не настроен", res["note"], hop)
        self.assertEqual(argv, [])   # инструмент не запускался
        _write(self.cfg_path, "{broken")
        res, _argv = self.run_scan({"target": "203.0.113.5"})
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "egress_invalid")
        self.assertIn("fail-closed", res["note"])

    def test_configured_ssh_hop_is_used_explicitly(self):
        _write(self.cfg_path, GOOD)
        res, argv = self.run_scan({"target": "203.0.113.5", "ssh_hop": "waw",
                                   "enrich": False})
        self.assertTrue(res["ok"], res)
        self.assertEqual(argv[-2:], ["--ssh-hop", "waw"])
        self.assertEqual(res["data"]["path"], "ssh-hop:waw")
        self.assertEqual(res["data"]["egress"], "waw")
        events = [r for r in self.decisions() if r.get("event") == "egress"]
        self.assertEqual(events[-1]["effective"], {"egress": "waw", "kind": "ssh_hop"})
        # default в конфиге тоже применяется без явного аргумента
        _write(self.cfg_path, dict(GOOD, default="waw"))
        res, argv = self.run_scan({"target": "203.0.113.5", "enrich": False})
        self.assertEqual(argv[-2:], ["--ssh-hop", "waw"])
        self.assertTrue(res["ok"])
        # socks5/http_proxy для vuln_scan — этап 3
        res, argv = self.run_scan({"target": "203.0.113.5", "ssh_hop": "tor"})
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "egress_unsupported")
        self.assertEqual(argv, [])

    def test_static_no_hardcoded_waw_in_vuln_scan(self):
        source = inspect.getsource(core.t_vuln_scan)
        for token in ("waw", "WAW", "sys.platform", "HostKeyAlias", "192.0.2.110",
                      "BindInterface", "waw_ed25519"):
            self.assertNotIn(token, source, token)
        # и в инструменте сканера захардкожанного хопа больше нет
        with open(TOOL_PATH, encoding="utf-8") as handle:
            tool_source = handle.read()
        for token in ("SSH_WAW", "waw_ed25519", "root@", "HostKeyAlias=",
                      "192.0.2.110", 'hop == "waw"', '"waw")'):
            self.assertNotIn(token, tool_source, token)


class ScannerToolEgressTests(IsolatedHome):
    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location("recon_vuln_scan_egress_test",
                                                      TOOL_PATH)
        cls.scan = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.scan)

    def test_unconfigured_hop_fails_before_network(self):
        with self.assertRaises(ec.EgressConfigError) as caught:
            self.scan.scan("203.0.113.5", "passive", "waw")
        self.assertIn("маршрут не настроен", str(caught.exception))
        with self.assertRaises(ec.EgressConfigError):
            self.scan._ssh_prefix("nope")

    def test_passive_stage_has_no_implicit_hop(self):
        S = self.scan
        fetch_calls = []
        with mock.patch("socket.getaddrinfo", return_value=[
                (None, None, None, "", ("203.0.113.7", 0))]), \
                mock.patch.object(S, "_internetdb_fetch",
                                  side_effect=lambda t, hop, timeout=15: (
                                      fetch_calls.append(hop) or (403, None, "отказ"))), \
                mock.patch.object(S, "_relay_fetch", return_value=(None, "relay: нет конфига")), \
                mock.patch.object(S, "resolve_ipv4", return_value=["203.0.113.7"]):
            out = S.stage_passive("lab.example")
            out_hop = S.stage_passive("lab.example", "waw")
        self.assertFalse(out["ok"])
        self.assertNotIn("WAW", out["note"])
        self.assertNotIn("waw", out["note"])
        self.assertFalse(out_hop["ok"])
        self.assertIn("через хоп waw", out_hop["note"])
        self.assertEqual(fetch_calls, [None, "waw"])   # хоп — только явный

    def test_configured_hop_builds_argv_from_config(self):
        _write(self.cfg_path, GOOD)
        prefix = self.scan._ssh_prefix("waw")
        self.assertIn("StrictHostKeyChecking=yes", prefix)
        self.assertEqual(prefix[-1], "root@203.0.113.9")
        with self.assertRaises(ec.EgressConfigError):
            self.scan._ssh_prefix("tor")          # socks5 — не ssh


class EgressCliTests(IsolatedHome):
    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = kartech_cli.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def test_list_without_config(self):
        rc, out, err = self.cli("egress", "list")
        self.assertEqual(rc, 0, err)
        self.assertIn("файл отсутствует", out)
        self.assertIn("direct", out)
        rc, out, _err = self.cli("egress", "list", "--json")
        data = json.loads(out)
        self.assertEqual((data["loaded"], data["default"], data["routes"]),
                         (False, "direct", {}))

    def test_list_and_test_with_config(self):
        _write(self.cfg_path, GOOD)
        rc, out, err = self.cli("egress", "list")
        self.assertEqual(rc, 0, err)
        self.assertIn("waw", out)
        self.assertIn("ssh_hop", out)
        self.assertNotIn(".ssh", out)                  # путь к ключу не печатается
        rc, out, _err = self.cli("egress", "list", "--json")
        data = json.loads(out)
        self.assertEqual(data["routes"]["waw"]["key"], "задан")
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        # backlog > 1: без accept() первое соединение остаётся в очереди слушателя, и
        # второй коннект при listen(1) macOS отказывает — флик теста
        server.listen(16)
        port = server.getsockname()[1]
        try:
            _write(self.cfg_path, {"default": "local", "routes": {"local": {
                "kind": "socks5", "host": "127.0.0.1", "port": port}}})
            rc, out, _err = self.cli("egress", "test")
            self.assertEqual(rc, 0, out)
            self.assertTrue(json.loads(out)["ok"])
            rc, out, _err = self.cli("egress", "test", "local", "--timeout", "2")
            self.assertEqual(rc, 0)
        finally:
            server.close()
        rc, _out, err = self.cli("egress", "test", "nope")
        self.assertEqual(rc, 1)
        self.assertIn("маршрут не настроен", err)
        _write(self.cfg_path, "{broken")
        rc, _out, err = self.cli("egress", "list")
        self.assertEqual(rc, 1)
        self.assertIn("fail-closed", err)

    def test_help_works(self):
        parser = kartech_cli.build_parser()
        self.assertEqual(parser.parse_args(["targets", "list"]).func,
                         kartech_cli.cmd_targets_list)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            with self.assertRaises(SystemExit) as caught:
                parser.parse_args(["--help"])
        self.assertEqual(caught.exception.code, 0)
        self.assertIn("targets", out.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
