# -*- coding: utf-8 -*-
"""Тесты этапа 2: DNS-pin и проверка всех IP (net_policy.py + policy_engine).

Все сценарии — с инъектированным резолвером, без сети (спецификация 2.5).
"""
import os
import shutil
import socket
import tempfile
import unittest

import net_policy
import policy_engine as pe
import self_guard
import targets_store as ts

CONSENT = {"given": True, "by": "owner", "at": "2026-12-18T10:00:00Z",
           "ref": "test"}


def ctx(mode, profile=None, source="gui"):
    return pe.Context(mode=mode, profile=profile, source=source)


def bb_profile():
    return {"program": "Test", "scope_domains": ["example.com", "*.example.org"],
            "exclude_domains": ["admin.example.org"]}


def resolver_map(mapping):
    calls = []

    def resolver(host):
        calls.append(host)
        value = mapping[host]
        if isinstance(value, Exception):
            raise value
        return list(value)

    resolver.calls = calls
    return resolver


class IsolatedHome(unittest.TestCase):
    def setUp(self):
        self._home = os.environ.get("KARTECH_HOME")
        self._tmp = tempfile.mkdtemp(prefix="kartech-netpol-")
        os.environ["KARTECH_HOME"] = self._tmp

    def tearDown(self):
        if self._home is None:
            os.environ.pop("KARTECH_HOME", None)
        else:
            os.environ["KARTECH_HOME"] = self._home
        shutil.rmtree(self._tmp, ignore_errors=True)


class ResolvePinnedTests(unittest.TestCase):
    def test_domain_returns_all_addresses_in_deterministic_order(self):
        resolver = resolver_map({"api.example.com": [
            "2606:4700::1111", "93.184.216.34", "1.1.1.1", "::ffff:93.184.216.34"]})
        pinned = net_policy.resolve_pinned("https://API.example.com./x?q=1", 443,
                                           resolver=resolver)
        self.assertEqual(resolver.calls, ["api.example.com"])
        self.assertEqual(pinned.host, "api.example.com")
        self.assertFalse(pinned.is_ip)
        self.assertEqual(pinned.addrs, ("1.1.1.1", "93.184.216.34",
                                        "2606:4700::1111"))  # IPv4 → IPv6, без дублей mapped
        self.assertEqual(pinned.chosen, "1.1.1.1")
        self.assertEqual(pinned.family, socket.AF_INET)
        again = net_policy.resolve_pinned("api.example.com", resolver=resolver_map(
            {"api.example.com": ["93.184.216.34", "1.1.1.1", "2606:4700::1111"]}))
        self.assertEqual(again.addrs, pinned.addrs)   # порядок детерминирован
        v6 = net_policy.resolve_pinned("v6.example.com", resolver=lambda _h: ["2001:db8::1"])
        self.assertEqual(v6.family, socket.AF_INET6)
        self.assertEqual(v6.chosen, "2001:db8::1")

    def test_ip_literal_and_onion_do_not_resolve(self):
        def boom(_h):
            raise AssertionError("резолвер не должен вызываться")

        pinned = net_policy.resolve_pinned("::ffff:127.0.0.1", resolver=boom)
        self.assertTrue(pinned.is_ip)
        self.assertEqual(pinned.addrs, ("127.0.0.1",))
        self.assertEqual(pinned.chosen, "127.0.0.1")
        self.assertEqual(pinned.family, socket.AF_INET)
        pinned = net_policy.resolve_pinned("8.8.8.8", 53, resolver=boom)
        self.assertEqual(pinned.addrs, ("8.8.8.8",))
        onion = "a" * 56 + ".onion"
        pinned = net_policy.resolve_pinned(onion, resolver=boom)
        self.assertEqual((pinned.is_ip, pinned.addrs, pinned.chosen, pinned.family),
                         (False, (), onion, net_policy.NO_FAMILY))

    def test_empty_or_failing_resolution_is_dns_error(self):
        for resolver in (lambda _h: [], lambda _h: RuntimeError("down"),
                         lambda _h: ["not-an-ip"]):
            with self.assertRaises(net_policy.DnsError):
                net_policy.resolve_pinned("nx.example.com", resolver=resolver)
        with self.assertRaises(net_policy.DnsError):
            net_policy.resolve_pinned("", resolver=lambda _h: ["1.1.1.1"])

    def test_pin_cache_resolves_once_per_request(self):
        resolver = resolver_map({"rebind.example.com": ["93.184.216.34"]})
        cache = net_policy.PinCache(resolver=resolver)
        first = cache.resolve("rebind.example.com", 443)
        answers = iter([["93.184.216.34"], ["127.0.0.1"]])
        cache2 = net_policy.PinCache(resolver=lambda _h: next(answers))
        a = cache2.resolve("rebind.example.com", 443)
        b = cache2.resolve("rebind.example.com", 443)
        self.assertEqual(a.chosen, "93.184.216.34")
        self.assertEqual(b.chosen, "93.184.216.34")   # pin не меняется
        self.assertEqual(len(cache2), 1)
        self.assertIs(a, b)
        self.assertEqual(first.chosen, "93.184.216.34")
        self.assertEqual(cache.get("rebind.example.com", 443).chosen, first.chosen)

    def test_default_resolver_uses_getaddrinfo_with_timeout(self):
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
                 (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:4700::1111", 443, 0, 0)),
                 (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("::ffff:1.1.1.1", 443))]
        import unittest.mock as mock
        seen = {}

        def fake_getaddrinfo(host, port, family, type_):
            seen.update(host=host, port=port, family=family, type=type_)
            return infos

        with mock.patch.object(socket, "getaddrinfo", side_effect=fake_getaddrinfo):
            pinned = net_policy.resolve_pinned("example.com", 8443, timeout=1.0)
        self.assertEqual(seen, {"host": "example.com", "port": 8443, "family": 0,
                                "type": socket.SOCK_STREAM})
        self.assertEqual(pinned.addrs, ("1.1.1.1", "93.184.216.34", "2606:4700::1111"))

    def test_evaluate_classes(self):
        verdict = net_policy.evaluate(["169.254.169.254", "::ffff:127.0.0.1",
                                       "10.0.0.5", "192.0.2.113", "8.8.8.8",
                                       "8.8.8.8", "garbage"])
        self.assertEqual(verdict.metadata, ("169.254.169.254",))
        self.assertEqual(verdict.loopback, ("127.0.0.1",))
        self.assertEqual(verdict.private, ("10.0.0.5",))
        self.assertEqual(verdict.our, ("192.0.2.113",))
        self.assertEqual(verdict.public, ("8.8.8.8",))
        self.assertTrue(verdict.forbidden)
        self.assertTrue(net_policy.all_public(["8.8.8.8", "2606:4700::1111"]))
        self.assertFalse(net_policy.all_public(["8.8.8.8", "100.64.0.1"]))
        self.assertFalse(net_policy.all_public([]))


class SelfGuardClassifyTests(unittest.TestCase):
    def test_mapped_metadata_and_private_literals(self):
        self.assertEqual(self_guard.classify("::ffff:169.254.169.254"), "metadata")
        self.assertEqual(self_guard.classify("http://[::ffff:169.254.169.254]/x"),
                         "metadata")
        self.assertEqual(self_guard.classify("::ffff:127.0.0.1"), "loopback")
        self.assertEqual(self_guard.classify("::ffff:10.0.0.1"), "private")
        for value in ("fe80::1", "fc00::1", "fd12::1", "100.64.0.1", "198.18.0.1",
                      "224.0.0.1", "239.255.255.250", "240.0.0.1", "ff02::1",
                      "fec0::1", "0.0.0.0", "::"):
            with self.subTest(value=value):
                self.assertIn(self_guard.classify(value), ("private", "loopback"), value)
                self.assertTrue(self_guard.is_private(value), value)
        for value in ("8.8.8.8", "203.0.113.5", "2001:4860:4860::8888",
                      "2606:4700:4700::1111"):
            with self.subTest(value=value):
                self.assertEqual(self_guard.classify(value), "public", value)
                self.assertFalse(self_guard.is_private(value), value)
        # CGNAT/benchmark есть и в файле политики (переопределяет дефолт)
        for net in ("100.64.0.0/10", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
                    "fec0::/10", "ff00::/8"):
            self.assertIn(net, self_guard.POLICY["private_subnets"], net)


class NetPolicyPdpTests(IsolatedHome):
    def test_public_resolution_allowed_with_scope_or_record(self):
        resolver = resolver_map({"example.com": ["93.184.216.34", "2606:4700::1111"]})
        d = pe.decide("vuln_scan", {"target": "example.com"}, ctx("bb", bb_profile()),
                      resolve=True, resolver=resolver)
        self.assertTrue(d.allow, (d.code, d.reason))
        self.assertEqual(resolver.calls, ["example.com"])
        ts.add_entry("cidr", "93.184.216.34/32", consent=CONSENT)
        d = pe.decide("vuln_scan", {"target": "example.com"}, ctx("own"),
                      resolve=True, resolver=resolver)
        self.assertTrue(d.allow, (d.code, d.reason))
        # доменная запись с consent в own — тоже разрешает (публичные IP)
        ts.add_entry("domain", "api.example.org", consent=CONSENT)
        resolver = resolver_map({"api.example.org": ["1.1.1.1"]})
        d = pe.decide("vuln_scan", {"target": "api.example.org"}, ctx("own"),
                      resolve=True, resolver=resolver)
        self.assertTrue(d.allow, (d.code, d.reason))

    def test_domain_to_private_in_bb_denied_resolves_private(self):
        resolver = resolver_map({"inner.example.org": ["10.0.0.5"]})
        d = pe.decide("vuln_scan", {"target": "inner.example.org"},
                      ctx("bb", bb_profile()), resolve=True, resolver=resolver)
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "resolves_private")
        self.assertEqual(d.zone, "private")
        # loopback — то же
        resolver = resolver_map({"loop.example.org": ["127.0.0.1"]})
        d = pe.decide("vuln_scan", {"target": "loop.example.org"},
                      ctx("bb", bb_profile()), resolve=True, resolver=resolver)
        self.assertEqual((d.allow, d.code), (False, "resolves_private"))
        # passive: пассивному инструменту — тоже отказ
        d = pe.decide("cve_lookup", {"target": "inner.example.org"}, ctx("passive"),
                      resolve=True, resolver=resolver_map({"inner.example.org": ["10.0.0.5"]}))
        self.assertEqual((d.allow, d.code), (False, "resolves_private"))
        # вне scope домен и так не проходит
        d = pe.decide("vuln_scan", {"target": "evil.example.net"}, ctx("bb", bb_profile()),
                      resolve=True, resolver=lambda _h: ["10.0.0.5"])
        self.assertEqual(d.code, "resolves_private")

    def test_mixed_answers_one_private_denied_in_bb(self):
        resolver = resolver_map({"example.com": ["93.184.216.34", "192.168.1.10"]})
        d = pe.decide("vuln_scan", {"target": "example.com"}, ctx("bb", bb_profile()),
                      resolve=True, resolver=resolver)
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "resolves_private")
        # один из адресов — наш IP: тоже отказ (свои активы)
        resolver = resolver_map({"example.com": ["93.184.216.34", "192.0.2.113"]})
        d = pe.decide("vuln_scan", {"target": "example.com"}, ctx("bb", bb_profile()),
                      resolve=True, resolver=resolver)
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "own_asset_no_override")

    def test_dns_rebinding_uses_single_pin_per_request(self):
        answers = iter([["93.184.216.34"], ["127.0.0.1"], ["10.0.0.5"]])
        calls = []

        def flapping(host):
            calls.append(host)
            return next(answers)

        cache = net_policy.PinCache(resolver=flapping)
        d = pe.decide("vuln_scan", {"target": "example.com", "url": "https://example.com"},
                      ctx("bb", bb_profile()), resolve=True, pinned=cache)
        self.assertTrue(d.allow, (d.code, d.reason))
        self.assertEqual(calls, ["example.com"])       # один резолв на запрос
        self.assertEqual(cache.get("example.com").chosen, "93.184.216.34")
        # повторное решение в том же контексте — без нового DNS-запроса,
        # pin прежний (rebinding-ответ 127.0.0.1 не используется)
        d = pe.decide("probe_http", {"target": "example.com"}, ctx("bb", bb_profile()),
                      resolve=True, pinned=cache)
        self.assertTrue(d.allow)
        self.assertEqual(calls, ["example.com"])
        # словарь как контекст — тот же эффект
        shared = {}
        calls2 = []

        def flapping2(host):
            calls2.append(host)
            return next(answers)

        d = pe.decide("vuln_scan", {"target": "example.com"}, ctx("bb", bb_profile()),
                      resolve=True, resolver=flapping2, pinned=shared)
        self.assertFalse(d.allow)                     # следующий ответ — 10.0.0.5
        self.assertEqual(d.code, "resolves_private")
        self.assertEqual(len(calls2), 1)
        d = pe.decide("vuln_scan", {"target": "example.com"}, ctx("bb", bb_profile()),
                      resolve=True, resolver=flapping2, pinned=shared)
        self.assertEqual(len(calls2), 1)

    def test_private_resolution_in_own_requires_ip_consent_or_flag(self):
        resolver = resolver_map({"intra.example.org": ["10.0.0.5"]})
        for mode in ("own", "combat"):
            d = pe.decide("vuln_scan", {"target": "intra.example.org"}, ctx(mode),
                          resolve=True, resolver=resolver)
            self.assertFalse(d.allow, mode)
            self.assertEqual(d.code, "resolves_private", mode)
        # consent-запись на IP/CIDR — достаточно
        ts.add_entry("cidr", "10.0.0.0/16", purpose="lab", consent=CONSENT)
        for mode in ("own", "combat"):
            d = pe.decide("vuln_scan", {"target": "intra.example.org"}, ctx(mode),
                          resolve=True, resolver=resolver)
            self.assertTrue(d.allow, (mode, d.code, d.reason))
        # домен с consent, но без allow_private_dns — недостаточно
        ts.add_entry("domain", "hidden.example.org", purpose="own_asset",
                     owner_override=True, consent=CONSENT)
        resolver = resolver_map({"hidden.example.org": ["192.168.1.20"]})
        d = pe.decide("vuln_scan", {"target": "hidden.example.org"}, ctx("own"),
                      resolve=True, resolver=resolver)
        self.assertEqual((d.allow, d.code), (False, "resolves_private"))
        # с явным allow_private_dns=true — разрешено; в bb — по-прежнему отказ
        ts.add_entry("domain", "hidden2.example.org", purpose="own_asset",
                     owner_override=True, consent=CONSENT, allow_private_dns=True)
        resolver = resolver_map({"hidden2.example.org": ["192.168.1.20"]})
        d = pe.decide("vuln_scan", {"target": "hidden2.example.org"}, ctx("own"),
                      resolve=True, resolver=resolver)
        self.assertTrue(d.allow, (d.code, d.reason))
        profile = dict(bb_profile(), scope_domains=["hidden2.example.org"])
        d = pe.decide("vuln_scan", {"target": "hidden2.example.org"},
                      ctx("bb", profile), resolve=True, resolver=resolver)
        self.assertEqual((d.allow, d.code), (False, "resolves_private"))
        # истёкшая запись — не действует
        ts.add_entry("cidr", "172.16.0.0/12", purpose="lab", consent=CONSENT,
                     expires="2020-01-01")
        resolver = resolver_map({"old.example.org": ["172.16.3.4"]})
        d = pe.decide("vuln_scan", {"target": "old.example.org"}, ctx("own"),
                      resolve=True, resolver=resolver)
        self.assertEqual(d.code, "consent_expired")

    def test_metadata_resolution_denied_everywhere(self):
        resolver = resolver_map({"meta.example.org": ["::ffff:169.254.169.254"]})
        ts.add_entry("domain", "meta.example.org", purpose="own_asset",
                     owner_override=True, consent=CONSENT, allow_private_dns=True)
        # сам metadata-адрес в store не добавляется даже с override
        with self.assertRaises(ts.TargetStoreError):
            ts.add_entry("cidr", "169.254.169.254/32", purpose="own_asset",
                         owner_override=True, consent=CONSENT)
        for mode in ("passive", "bb", "own", "combat"):
            tool = "cve_lookup" if mode == "passive" else "vuln_scan"
            d = pe.decide(tool, {"target": "meta.example.org"}, ctx(mode),
                          resolve=True, resolver=resolver)
            self.assertFalse(d.allow, mode)
            self.assertEqual(d.code, "metadata_denied", mode)
        # литерал mapped — без резолва
        for mode in ("bb", "own", "combat"):
            d = pe.decide("vuln_scan", {"target": "::ffff:169.254.169.254"},
                          ctx(mode))
            self.assertEqual((d.allow, d.code), (False, "metadata_denied"))
        d = pe.decide("vuln_scan", {"target": "::ffff:169.254.169.254"},
                      pe.compat_context())
        self.assertFalse(d.allow)

    def test_mapped_private_literals_denied_in_bb_and_allowed_with_consent(self):
        for value in ("::ffff:127.0.0.1", "[::ffff:127.0.0.1]:8080", "fe80::1",
                      "fc00::1", "100.64.0.1", "198.18.0.1"):
            d = pe.decide("vuln_scan", {"target": value}, ctx("bb", bb_profile()))
            self.assertFalse(d.allow, value)
            self.assertEqual(d.code, "private_no_consent", value)
        ts.add_entry("cidr", "127.0.0.0/8", purpose="lab", consent=CONSENT)
        d = pe.decide("vuln_scan", {"target": "::ffff:127.0.0.1"}, ctx("own"))
        self.assertTrue(d.allow, (d.code, d.reason))
        d = pe.decide("vuln_scan", {"target": "::ffff:127.0.0.1"},
                      ctx("bb", bb_profile()))
        self.assertFalse(d.allow)

    def test_dns_error_fail_closed(self):
        for resolver in (lambda _h: [], lambda _h: OSError("nx")):
            d = pe.decide("vuln_scan", {"target": "example.com"},
                          ctx("bb", bb_profile()), resolve=True, resolver=resolver)
            self.assertFalse(d.allow)
            self.assertEqual(d.code, "dns_error")
            d = pe.decide("vuln_scan", {"target": "example.com"}, ctx("own"),
                          resolve=True, resolver=resolver)
            self.assertEqual(d.code, "dns_error")

    def test_own_asset_domain_override_allow_own_deny_bb(self):
        resolver = resolver_map({"acme.com": ["192.0.2.113"]})
        for mode in ("own", "bb"):
            d = pe.decide("vuln_scan", {"target": "acme.com"},
                          ctx(mode, bb_profile()), resolve=True, resolver=resolver)
            self.assertFalse(d.allow, mode)
        ts.add_entry("domain", "acme.com", purpose="own_asset",
                     owner_override=True, consent=CONSENT)
        d = pe.decide("vuln_scan", {"target": "acme.com"}, ctx("own"),
                      resolve=True, resolver=resolver)
        self.assertTrue(d.allow, (d.code, d.reason))
        d = pe.decide("vuln_scan", {"target": "kz.acme.com"}, ctx("own"),
                      resolve=True, resolver=resolver)
        self.assertTrue(d.allow, (d.code, d.reason))
        d = pe.decide("vuln_scan", {"target": "acme.com"},
                      ctx("bb", bb_profile()), resolve=True, resolver=resolver)
        self.assertFalse(d.allow)
        self.assertEqual(d.code, "own_asset_no_override")

    def test_classify_target_fields(self):
        tc = pe.classify_target("inner.example.org", resolve=True,
                                resolver=lambda _h: ["10.0.0.5", "127.0.0.1"])
        self.assertTrue(tc.resolves_private)
        self.assertTrue(tc.resolve_error is False)
        self.assertEqual(tc.zone, "private")
        self.assertEqual(sorted(str(i) for i in tc.resolved_ips), ["10.0.0.5", "127.0.0.1"])
        self.assertEqual(tc.pinned.chosen, "10.0.0.5")
        tc = pe.classify_target("10.0.0.5")
        self.assertFalse(tc.resolves_private)        # литерал — не DNS
        tc = pe.classify_target("example.com", resolve=True, resolver=lambda _h: [])
        self.assertTrue(tc.resolve_error)

        def boom(_h):
            raise AssertionError("наш домен не резолвится — гейт our_asset раньше")

        tc = pe.classify_target("acme.com", resolve=True, resolver=boom)
        self.assertEqual(tc.cls, "our_asset")
        self.assertFalse(tc.resolve_error)


if __name__ == "__main__":
    unittest.main(verbosity=2)
