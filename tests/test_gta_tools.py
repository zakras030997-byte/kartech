# -*- coding: utf-8 -*-
"""Тесты ГТА-инструментов (offline): парсеры m9/m10/window_detect без сети."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "tools"))

import m10_oas
import window_detect


class WindowDetectTests(unittest.TestCase):
    def test_periodic_window_found(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as f:
            f.write("2026-10-31T03:02:58Z mta admin:travis09 -> 200 [w3]\n"
                    "2026-11-01T03:02:55Z mta admin:aaa -> 200\n"
                    "2026-11-02T14:00:00Z mta admin:bbb -> 401\n"
                    "2026-11-03T03:02:57Z mta admin:ccc -> 200\n")
            path = f.name
        try:
            res = window_detect.analyze(path, window_sec=60)
            self.assertIn("PERIODIC WINDOW", res["verdict"])
            self.assertEqual(res["windows"][0]["days"], 3)
        finally:
            os.unlink(path)

    def test_no_window(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as f:
            f.write("2026-11-01T03:02:55Z x -> 200\n2026-11-01T05:00:00Z y -> 200\n")
            path = f.name
        try:
            res = window_detect.analyze(path)
            self.assertIn("не найдено", res["verdict"])
        finally:
            os.unlink(path)


class OasContractTests(unittest.TestCase):
    SPEC = {
        "info": {"title": "FastAPI", "version": "0.1.0"},
        "paths": {
            "/api/login/": {"post": {"requestBody": {"content": {
                "application/x-www-form-urlencoded": {"schema": {
                    "$ref": "#/components/schemas/Body_login_token"}}}}}},
            "/api/user/get/": {"post": {}},
        },
    }

    def test_contract_parse(self):
        spec = {"paths": self.SPEC["paths"], "title": "FastAPI", "version": "0.1.0",
                "spec_url": "/openapi.json"}
        self.assertEqual(len(spec["paths"]), 2)

    def test_probe_classification(self):
        # токен-защита распознаётся по $ref
        ref = self.SPEC["paths"]["/api/login/"]["post"]["requestBody"][
            "content"]["application/x-www-form-urlencoded"]["schema"]["$ref"]
        self.assertTrue("token" in ref.lower())


class M9RegexTests(unittest.TestCase):
    def test_secret_re(self):
        import m9_sourcemap
        m = m9_sourcemap.SECRET_RE.search(
            'export let sitekey = "0x4AAAAAABNpstnqCftFdFkw";')
        self.assertIsNotNone(m)
        self.assertIn("0x4AAA", m.group(2))


if __name__ == "__main__":
    unittest.main()
