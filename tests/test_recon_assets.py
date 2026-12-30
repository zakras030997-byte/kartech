# -*- coding: utf-8 -*-
"""Тесты recon_assets (сбор активов зон) и bb-гейта probe_http/m9/m10.

Полностью офлайн: urlopen, getaddrinfo и randint замоканы, engagement.current
подменяется на режим с профилем во временной папке. Сетевых запросов нет.
"""
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import core  # noqa: E402
import engagement  # noqa: E402


# --- данные для зоны example.com --------------------------------------------

CRTSH = [{"name_value": "*.example.com\nsub.example.com\nWWW.Example.com"},
         {"name_value": "dead.example.com"},
         {"name_value": "mx.example.com"},
         {"name_value": "evil-example.com"}]

# DNS: имя → список адресов (v4 и v6)
DNS = {
    "example.com": ["93.184.216.34"],
    "www.example.com": ["104.21.5.10"],
    "sub.example.com": ["93.184.215.14", "2606:2800::1"],
    "mx.example.com": ["150.1.2.3"],
    "dead.example.com": ["203.0.113.99"],
    # wildcard-проба (randint замокан на 1) — тот же адрес, что у dead
    "kt-wildcard-000001.example.com": ["203.0.113.99"],
}

RIPE_PREFIX = {
    "93.184.216.34": {"prefix": "93.184.216.0/24", "asns": ["13238"],
                      "holder": ""},          # пустой holder → as-overview
    # реальный формат RIPEstat: asns — список объектов {asn, holder}
    "104.21.5.10": {"prefix": "104.21.0.0/16",
                    "asns": [{"asn": 13335,
                              "holder": "CLOUDFLARENET, Cloudflare, Inc."}]},
    "93.184.215.14": {"prefix": "93.184.0.0/16", "asns": ["200000"],
                      "holder": "EdgeCenter"},
    "150.1.2.3": {"prefix": "150.1.0.0/16", "asns": ["64512"],
                  "holder": "Foo Telecom Ltd"},
}

WILDCARD_IP = "203.0.113.99"


def fake_urlopen(req, timeout=None):
    url = getattr(req, "full_url", str(req))
    if url.startswith("https://crt.sh/"):
        return io.BytesIO(json.dumps(CRTSH).encode())
    if "prefix-overview" in url:
        ip = url.rsplit("=", 1)[1]
        return io.BytesIO(json.dumps(
            {"data": RIPE_PREFIX[ip]}).encode())
    if "as-overview" in url:
        return io.BytesIO(json.dumps(
            {"data": {"holder": "Yandex LLC"}}).encode())
    if url.startswith("https://api.hackertarget.com/"):
        return io.BytesIO(b"a.example.com,1.2.3.4\nb.example.com,5.6.7.8\n")
    if url.startswith("https://rapiddns.io/"):
        return io.BytesIO(b"<td><a>r1.example.com</a></td>"
                          b"<td><a>r2.example.com</a></td>")
    if "certspotter" in url:
        return io.BytesIO(b"[]")
    raise OSError("unexpected url in offline test: " + url)


def fake_getaddrinfo(host, port, *args, **kwargs):
    ips = DNS.get(host)
    if ips is None:
        raise socket.gaierror(8, "nodomain")
    out = []
    for ip in ips:
        if ":" in ip:
            out.append((socket.AF_INET6, socket.SOCK_STREAM, 6, "",
                        (ip, 0, 0, 0)))
        else:
            out.append((socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)))
    return out


def run_assets(**overrides):
    """Вызов t_recon_assets с моками сети и DNS; отчёт — во временную папку."""
    args = {"zones": ["example.com"], "out": overrides.pop("out", None)}
    args.update(overrides)
    with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen), \
         mock.patch("socket.getaddrinfo", side_effect=fake_getaddrinfo), \
         mock.patch("random.randint", return_value=1):
        return core.t_recon_assets(args)


class ReconAssetsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kartech-recon-assets-")
        self.out = os.path.join(self.tmp, "report.json")
        self.res = run_assets(out=self.out)
        self.assertTrue(self.res.get("ok"), self.res)
        self.zone = self.res["data"]["zones"][0]

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_registered_in_tools_reg(self):
        self.assertIn("recon_assets", core.TOOLS_REG)
        self.assertEqual(core.TOOLS_REG["recon_assets"],
                         core.t_recon_assets)

    def test_invalid_zone_refused(self):
        for bad in ({"zones": ["bad"]}, {"zones": ["a/b.com"]},
                    {"zones": []}, {}, {"domain": ""},
                    {"zones": ["x%d.com" % i for i in range(11)]}):
            res = core.t_recon_assets(bad)
            self.assertFalse(res.get("ok"), msg=bad)
            self.assertIn("note", res)

    def test_domain_is_synonym_for_single_zone(self):
        res = run_assets(domain="example.com", out=self.out)
        self.assertTrue(res["ok"])
        self.assertEqual(res["data"]["zones"][0]["zone"], "example.com")

    def test_names_merged_and_normalized(self):
        # evil-example.com отброшен нормализацией; apex и www добавлены всегда
        self.assertEqual(self.zone["names_total"], 5)
        with open(self.out, encoding="utf-8") as fh:
            rep = json.load(fh)
        names = {h["name"] for h in rep["zones"][0]["hosts"]}
        self.assertEqual(names, {"example.com", "www.example.com",
                                 "sub.example.com", "mx.example.com"})

    def test_wildcard_names_dropped(self):
        self.assertEqual(self.zone["wildcard_dropped"], 1)
        with open(self.out, encoding="utf-8") as fh:
            rep = json.load(fh)
        self.assertNotIn("dead.example.com",
                         {h["name"] for h in rep["zones"][0]["hosts"]})

    def test_owner_classification(self):
        with open(self.out, encoding="utf-8") as fh:
            rep = json.load(fh)
        hosts = {h["name"]: h for h in rep["zones"][0]["hosts"]}
        self.assertEqual(hosts["example.com"]["owner_class"], "owner")
        self.assertEqual(hosts["example.com"]["holder"], "Yandex LLC")
        self.assertEqual(hosts["example.com"]["asn"], "13238")
        self.assertEqual(hosts["www.example.com"]["owner_class"], "cdn_cloud")
        self.assertEqual(hosts["mx.example.com"]["owner_class"], "other")
        # IPv6 перечислены, владелец по ним не запрашивался
        self.assertIn("2606:2800::1", hosts["sub.example.com"]["ipv6"])

    def test_compact_return_counters(self):
        for key in ("names_total", "resolved", "wildcard_dropped",
                    "ipv4_unique", "owner_class_counts", "hosts_owner",
                    "hosts_other_sample"):
            self.assertIn(key, self.zone, msg=key)
        self.assertEqual(self.zone["resolved"], 5)
        self.assertEqual(self.zone["ipv4_unique"], 4)
        self.assertEqual(self.zone["owner_class_counts"],
                         {"owner": 1, "cdn_cloud": 2, "other": 1})
        owner = self.zone["hosts_owner"][0]
        self.assertEqual(owner["name"], "example.com")
        self.assertEqual(owner["ip"], "93.184.216.34")
        data = self.res["data"]
        self.assertTrue(data["top_holders"])
        self.assertTrue(os.path.exists(data["out_file"]))

    def test_report_file_structure(self):
        with open(self.out, encoding="utf-8") as fh:
            rep = json.load(fh)
        self.assertEqual(rep["tool"], "recon_assets")
        zone = rep["zones"][0]
        self.assertEqual(zone["zone"], "example.com")
        self.assertIn("sources", zone)
        self.assertTrue(zone["sources"]["crt.sh"].startswith("ok:"))
        for host in zone["hosts"]:
            for key in ("name", "ipv4", "ipv6", "asn", "holder",
                        "owner_class"):
                self.assertIn(key, host)
        for iprec in rep["ips"]:
            for key in ("ip", "asn", "holder", "owner_class", "names_count"):
                self.assertIn(key, iprec)
        ips = {r["ip"] for r in rep["ips"]}
        self.assertNotIn(WILDCARD_IP, ips)

    def test_no_resolve_skips_dns(self):
        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen), \
             mock.patch("random.randint", return_value=1), \
             mock.patch("socket.getaddrinfo",
                        side_effect=AssertionError("DNS не нужен")):
            res = core.t_recon_assets({"zones": ["example.com"],
                                       "resolve": False,
                                       "ownership": False,
                                       "out": self.out})
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["data"]["zones"][0]["resolved"], 0)

    def test_hackertarget_source_parsed(self):
        # crt.sh и certspotter пусты → hackertarget отдаёт строки name,ip
        def ht_urlopen(req, timeout=None):
            url = getattr(req, "full_url", str(req))
            if url.startswith("https://crt.sh/"):
                return io.BytesIO(b"[]")
            if "certspotter" in url:
                return io.BytesIO(b"[]")
            if "hackertarget" in url:
                return io.BytesIO(b"a.example.com,1.2.3.4\n"
                                  b"b.example.com,5.6.7.8\n")
            raise OSError("unexpected " + url)

        def empty_dns(host, port, *a, **kw):
            raise socket.gaierror(8, "nodomain")

        with mock.patch("urllib.request.urlopen", side_effect=ht_urlopen), \
             mock.patch("socket.getaddrinfo", side_effect=empty_dns), \
             mock.patch("random.randint", return_value=1):
            res = core.t_recon_assets({"zones": ["example.com"],
                                       "ownership": False, "out": self.out})
        self.assertTrue(res["ok"])
        zone = res["data"]["zones"][0]
        self.assertEqual(zone["names_total"], 4)   # a, b + apex + www
        with open(self.out, encoding="utf-8") as fh:
            rep = json.load(fh)
        self.assertTrue(rep["zones"][0]["sources"]["hackertarget"]
                        .startswith("ok:"))

    def test_rapiddns_fallback(self):
        def rd_urlopen(req, timeout=None):
            url = getattr(req, "full_url", str(req))
            if url.startswith("https://crt.sh/"):
                return io.BytesIO(b"[]")
            if "certspotter" in url:
                raise OSError("rate limited")
            if "hackertarget" in url:
                return io.BytesIO(b"")
            if "rapiddns" in url:
                return io.BytesIO(b"<td><a>r1.example.com</a></td>"
                                  b"<td><a>r2.example.com</a></td>")
            raise OSError("unexpected " + url)

        def empty_dns(host, port, *a, **kw):
            raise socket.gaierror(8, "nodomain")

        with mock.patch("urllib.request.urlopen", side_effect=rd_urlopen), \
             mock.patch("socket.getaddrinfo", side_effect=empty_dns), \
             mock.patch("random.randint", return_value=1):
            res = core.t_recon_assets({"zones": ["example.com"],
                                       "ownership": False, "out": self.out})
        self.assertTrue(res["ok"])
        with open(self.out, encoding="utf-8") as fh:
            rep = json.load(fh)
        src = rep["zones"][0]["sources"]
        self.assertEqual(src["crt.sh"], "empty")
        self.assertEqual(src["certspotter"], "error")
        self.assertTrue(src["rapiddns"].startswith("ok:"))
        self.assertIn("certspotter", " ".join(res["data"]["errors"]))


# --- часть B: bb-гейт probe_http / m9 / m10 ----------------------------------

PROFILE_TMPL = {
    "program": "Test Program",
    "scope_domains": ["example.org", "*.example.org"],
}


def _fake_curl_run(cmd, **kwargs):
    return subprocess.CompletedProcess(
        args=cmd, returncode=0,
        stdout="HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\nbody lab-note-x",
        stderr="")


class ProbeHttpBBTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kartech-probe-bb-")
        core._PROBE_PACE_TS["ts"] = 0.0
        self.profile_path = os.path.join(self.tmp, "prog.json")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _engagement(self, headers=None, pace=None, scope=None):
        profile = dict(PROFILE_TMPL)
        if scope:
            profile["scope_domains"] = scope
        if headers is not None:
            profile["headers"] = headers
        if pace is not None:
            profile["pace"] = list(pace)
        with open(self.profile_path, "w", encoding="utf-8") as fh:
            json.dump(profile, fh)
        return mock.patch(
            "engagement.current",
            return_value={"mode": "bb", "profile": "prog",
                          "profile_path": self.profile_path})

    def test_bb_without_headers_refused_without_request(self):
        with self._engagement(headers=None), \
             mock.patch("subprocess.run",
                        side_effect=AssertionError("сеть не нужна")):
            res = core.t_probe_http({"url": "https://api.example.org/"})
        self.assertFalse(res["ok"])
        self.assertIn("headers", res["note"])

    def test_bb_out_of_scope_refused(self):
        with self._engagement(headers={"User-Agent": "bugbounty-Test"}), \
             mock.patch("subprocess.run",
                        side_effect=AssertionError("сеть не нужна")):
            res = core.t_probe_http({"url": "https://evil.com/"})
        self.assertFalse(res["ok"])
        self.assertIn("scope_domains", res["note"])

    def test_bb_headers_reach_curl_command(self):
        with self._engagement(headers={"User-Agent": "bugbounty-Test",
                                       "Cookie": "X_Bug_Bounty=Test"}), \
             mock.patch("subprocess.run", side_effect=_fake_curl_run) as run:
            res = core.t_probe_http({"url": "https://api.example.org/"})
        self.assertTrue(res["ok"], res)
        cmd = run.call_args[0][0]
        self.assertIn("-H", cmd)
        self.assertIn("User-Agent: bugbounty-Test", cmd)
        self.assertIn("Cookie: X_Bug_Bounty=Test", cmd)
        self.assertEqual(cmd[-1], "https://api.example.org/")

    def test_combat_command_unchanged(self):
        with mock.patch("engagement.current",
                        return_value={"mode": "combat", "profile": None,
                                      "profile_path": None}), \
             mock.patch("subprocess.run", side_effect=_fake_curl_run) as run:
            res = core.t_probe_http({"url": "https://any.example.net/"})
        self.assertTrue(res["ok"], res)
        cmd = run.call_args[0][0]
        self.assertNotIn("-H", cmd)
        self.assertEqual(cmd, ["curl", "-sk", "-m", "12", "-D", "-", "-o",
                               "-", "--max-filesize", "200000",
                               "https://any.example.net/"])

    def test_bb_pace_enforced_between_calls(self):
        with self._engagement(headers={"User-Agent": "bugbounty-Test"},
                              pace=(1.5, 3.0)), \
             mock.patch("subprocess.run", side_effect=_fake_curl_run), \
             mock.patch("time.sleep") as sleep:
            core.t_probe_http({"url": "https://api.example.org/"})
            self.assertFalse(sleep.called)      # первый вызов — без паузы
            core.t_probe_http({"url": "https://api.example.org/x"})
            sleep.assert_called_once()
            self.assertGreaterEqual(sleep.call_args[0][0], 1.0)


class SourcemapsOasBBTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kartech-m9-bb-")
        self.profile_path = os.path.join(self.tmp, "prog.json")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _engagement(self, profile):
        with open(self.profile_path, "w", encoding="utf-8") as fh:
            json.dump(profile, fh)
        return mock.patch(
            "engagement.current",
            return_value={"mode": "bb", "profile": "prog",
                          "profile_path": self.profile_path})

    def test_m9_bb_without_headers_refused(self):
        with self._engagement(dict(PROFILE_TMPL)), \
             mock.patch.object(core, "_py",
                               side_effect=AssertionError("скрипт не нужен")):
            res = core.t_recon_sourcemaps({"url": "https://api.example.org/"})
        self.assertFalse(res["ok"])
        self.assertIn("headers", res["note"])

    def test_m9_bb_passes_header_and_pace(self):
        prof = dict(PROFILE_TMPL, headers={"User-Agent": "bugbounty-Test"},
                    pace=[1.5, 3.0])
        with self._engagement(prof), \
             mock.patch.object(core, "_py", return_value={"ok": True,
                                                          "data": {}}) as py:
            res = core.t_recon_sourcemaps({"url": "https://api.example.org/"})
        self.assertTrue(res["ok"], res)
        argv = py.call_args[0][1]
        self.assertIn("--header", argv)
        self.assertIn("User-Agent: bugbounty-Test", argv)
        self.assertIn("--pace", argv)
        self.assertEqual(argv[argv.index("--pace") + 1], "1.5")

    def test_m10_bb_out_of_scope_refused(self):
        prof = dict(PROFILE_TMPL, headers={"User-Agent": "bugbounty-Test"})
        with self._engagement(prof), \
             mock.patch.object(core, "_py",
                               side_effect=AssertionError("скрипт не нужен")):
            res = core.t_recon_oas({"base": "https://evil.com/"})
        self.assertFalse(res["ok"])
        self.assertIn("scope_domains", res["note"])

    def test_m9_combat_argv_has_no_header(self):
        with mock.patch("engagement.current",
                        return_value={"mode": "combat", "profile": None,
                                      "profile_path": None}), \
             mock.patch.object(core, "_py", return_value={"ok": True,
                                                          "data": {}}) as py:
            core.t_recon_sourcemaps({"url": "https://any.example.net/"})
        argv = py.call_args[0][1]
        self.assertNotIn("--header", argv)
        self.assertNotIn("--pace", argv)


class HeaderHelpersTests(unittest.TestCase):
    """Разбор 'Name: value' в m9/m10: CRLF-мусор отбрасывается."""

    def _load(self, name):
        import importlib.util
        path = os.path.join(ROOT, "tools", name)
        spec = importlib.util.spec_from_file_location(name[:-3], path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_clean_header_pairs(self):
        for name in ("m9_sourcemap.py", "m10_oas.py"):
            mod = self._load(name)
            pairs = ["User-Agent: bugbounty-Test",
                     "Cookie: X_Bug_Bounty=Example LLC",
                     "Bad\r\nInjected: 1", "NoColon", ": empty-name",
                     "X-Empty:  "]
            clean = mod._clean_header_pairs(pairs)
            self.assertEqual(clean, {"User-Agent": "bugbounty-Test",
                                     "Cookie": "X_Bug_Bounty=Example LLC"},
                             msg=name)
            # pace ждёт только между запросами, не перед первым
            mod._LAST_REQ[0] = 0.0
            mod.PACE = 5.0
            with mock.patch("time.sleep") as sleep:
                mod._pace_wait()
                self.assertFalse(sleep.called)


if __name__ == "__main__":
    unittest.main()
