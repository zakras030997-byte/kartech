# -*- coding: utf-8 -*-
"""P0-1: per-IP rate limit публичного REST /api/v1."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import mcp_http_bridge as B  # noqa: E402


class TestApiRateLimit(unittest.TestCase):
    def setUp(self):
        B._api_rl.clear()

    def test_limit_120_per_min(self):
        ip = "203.0.113.7"
        ok_all = all(B._api_rl_ok(ip)[0] for _ in range(B._API_RL_LIMIT))
        self.assertTrue(ok_all, "все %d запросов в окне должны проходить" % B._API_RL_LIMIT)
        ok, retry = B._api_rl_ok(ip)
        self.assertFalse(ok, "запрос сверх лимита должен быть отклонён")
        self.assertGreaterEqual(retry, 1)
        self.assertLessEqual(retry, B._API_RL_WINDOW + 1)

    def test_per_ip_isolation(self):
        ip1, ip2 = "203.0.113.8", "203.0.113.9"
        for _ in range(B._API_RL_LIMIT):
            B._api_rl_ok(ip1)
        self.assertFalse(B._api_rl_ok(ip1)[0])
        self.assertTrue(B._api_rl_ok(ip2)[0], "лимит одного IP не должен задевать другой")

    def test_window_slides(self):
        ip = "203.0.113.10"
        fake = [1.0] * B._API_RL_LIMIT
        B._api_rl[ip] = list(fake)
        # подменяем время: окно 60с прошло — все метки устарели
        orig_time = __import__("time").time
        class FakeTime:
            @staticmethod
            def time():
                return 1.0 + 120
        import time as tmod
        tmod.time = FakeTime.time
        try:
            self.assertTrue(B._api_rl_ok(ip)[0], "после скольжения окна лимит должен обнулиться")
        finally:
            tmod.time = orig_time


if __name__ == "__main__":
    unittest.main()
