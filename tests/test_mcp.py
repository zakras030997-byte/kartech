# -*- coding: utf-8 -*-
"""Тесты kartech-mcp: протокол MCP, гейт approve, headless-core, навигация."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
# вызовы call_tool пишут аудит/решения PDP в хранилище — держим его во временном
# каталоге, а не в ~/Library/Application Support/Kartech
os.environ.setdefault("KARTECH_HOME", tempfile.mkdtemp(prefix="kartech-test-"))


def _mcp(requests: list[dict], env: dict | None = None) -> list[dict]:
    p = subprocess.run([sys.executable, os.path.join(ROOT, "mcp_server.py")],
                       input="\n".join(json.dumps(r) for r in requests),
                       capture_output=True, text=True, timeout=60,
                       env=dict(os.environ, **(env or {})))
    return [json.loads(l) for l in p.stdout.splitlines() if l.strip()]


class McpProtocolTests(unittest.TestCase):
    def test_initialize_and_list(self):
        out = _mcp([
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        ])
        self.assertEqual(out[0]["result"]["serverInfo"]["name"], "kartech-mcp")
        names = [t["name"] for t in out[1]["result"]["tools"]]
        self.assertIn("recon_internetdb", names)
        import mcp_server as _srv
        if _srv._PT is not None:                          # закрытый контур есть в поставке
            self.assertIn("fleet_control", names)
        self.assertNotIn("shotgun_attack", names)  # fail-closed: его нет вообще

    def test_fleet_control_requires_approve(self):
        import mcp_server as _srv
        if _srv._PT is None:                             # открытая сборка: закрытого контура нет
            self.skipTest("no private contour in this build")
        # тестируем approve-гейт напрямую (мок лицензии, не бэкдор)
        import mcp_server as _srv
        with mock.patch.object(_srv, "_license_gate", return_value=None):
            result = _srv.call_tool("fleet_control", {"action": "stop"})
        text = result["content"][0]["text"]
        self.assertIn("human approval", text)

    def test_unknown_tool(self):
        out = _mcp([{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": {"name": "nope", "arguments": {}}}])
        self.assertIn("unknown", out[0]["result"]["content"][0]["text"])


class CoreTests(unittest.TestCase):
    def test_registry(self):
        sys.path.insert(0, ROOT)
        import core
        try:
            import private_tools as PT
        except ImportError:          # открытая сборка без закрытого контура
            PT = None
        for t in ("recon_sourcemaps", "recon_oas", "recon_internetdb",
                  "window_detect", "shotgun_check"):
            self.assertIn(t, core.TOOLS_REG)
        # флот/C2-статусы — закрытый контур: в ядре их нет; в открытой сборке их нет вообще
        for t in ("fleet_status", "c2_status"):
            self.assertNotIn(t, core.TOOLS_REG)
        if PT is not None:
            for t in ("fleet_status", "c2_status"):
                self.assertIn(t, PT.NAMES)
            self.assertTrue(callable(PT.t_fleet_status) and callable(PT.t_c2_status))

    def test_unknown_tool_fail(self):
        sys.path.insert(0, ROOT)
        import core
        res = core.run_tool("nope")
        self.assertFalse(res["ok"])

    def test_audit_written(self):
        sys.path.insert(0, ROOT)
        import core
        core.run_tool("nope")
        self.assertTrue(os.path.exists(core.AUDIT))


FIXTURE = os.path.join(ROOT, "tests", "fixtures", "tools_spec_schema.json")


def _all_spec(S):
    """Полный список: публичные инструменты + закрытый контур (TOOLS_SPEC уже включает его, если модуль есть в поставке)."""
    return list(S.TOOLS_SPEC)
NAV_TOPICS = ["start_here", "tool_map", "bb_program", "combat_engagement",
              "lab_own", "notes_bridge", "incident_stop"]


class NavigationTests(unittest.TestCase):
    """Навигационно-инструментальный слой: guide, prompts/*, описания, схемы."""

    @classmethod
    def setUpClass(cls):
        import mcp_server
        cls.S = mcp_server

    def _call(self, name, args, **kw):
        # аудит guide пишется в .artefacts/ — в тесте не трогаем
        with mock.patch.object(self.S, "_audit"):
            return self.S.call_tool(name, args, **kw)

    def test_tools_list_has_guide_and_prompts_capability(self):
        out = _mcp([
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        ])
        self.assertEqual(out[0]["result"]["capabilities"].get("prompts"),
                         {"listChanged": False})
        names = [t["name"] for t in out[1]["result"]["tools"]]
        self.assertIn("guide", names)
        self.assertEqual(names[0], "guide", "навигация — первой записью")

    def test_guide_visible_without_private_tools(self):
        out = _mcp([{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}],
                   env={"KARTECH_PRIVATE_TOOLS": "0"})
        names = [t["name"] for t in out[0]["result"]["tools"]]
        self.assertIn("guide", names)
        self.assertNotIn("fleet_control", names)
        self.assertFalse(self.S._is_private("guide"))

    def test_guide_returns_prompt_text(self):
        for topic in NAV_TOPICS:
            with self.subTest(topic=topic):
                res = self._call("guide", {"topic": topic})
                text = res["content"][0]["text"]
                self.assertFalse(text.startswith("{"), "ожидался текст, не JSON")
                self.assertGreater(len(text), 200)
        self.assertIn("PDP", self._call("guide", {"topic": "start_here"})
                       ["content"][0]["text"])
        # без topic — стартовая ориентация
        self.assertIn("СТАРТ", self._call("guide", {})["content"][0]["text"])
        # посторонние аргументы отбрасываются, как у остальных инструментов
        self.assertEqual(self.S._sanitize_args("guide", {"topic": "x", "url": "y"}),
                         {"topic": "x"})
        self.assertIn("guide", self.S._ARG_WHITELIST)

    def test_guide_unknown_topic_is_error(self):
        res = self._call("guide", {"topic": "no_such_topic"})
        body = json.loads(res["content"][0]["text"])
        self.assertFalse(body["ok"])
        self.assertIn("no_such_topic", body["note"])
        self.assertIn("start_here", body["note"])

    def test_prompts_over_stdio(self):
        out = _mcp([
            {"jsonrpc": "2.0", "id": 1, "method": "prompts/list"},
            {"jsonrpc": "2.0", "id": 2, "method": "prompts/get",
             "params": {"name": "start_here", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 3, "method": "prompts/get",
             "params": {"name": "nope", "arguments": {}}},
        ])
        names = {p["name"] for p in out[0]["result"]["prompts"]}
        self.assertTrue(set(NAV_TOPICS) <= names)
        self.assertIn("orient", names)
        text = out[1]["result"]["messages"][0]["content"]["text"]
        self.assertIn("PDP", text)
        self.assertNotIn("error", out[1]["result"])
        self.assertIn("error", out[2])
        self.assertIn("nope", out[2]["error"]["message"])

    def test_guide_equals_prompts_get(self):
        import mcp_prompts as MP
        self.assertEqual(MP.GUIDE_TOPICS, NAV_TOPICS)
        self.assertEqual(
            self._call("guide", {"topic": "tool_map"})["content"][0]["text"],
            MP.guide_text("tool_map", "combat", owner=self.S.PRIVATE_TOOLS))
        enum = {t["name"]: t for t in self.S.TOOLS_SPEC}["guide"]["inputSchema"] \
            ["properties"]["topic"]["enum"]
        self.assertEqual(enum, NAV_TOPICS)

    def test_tool_schemas_unchanged(self):
        """Имена, inputSchema и required — как в снимке до навигационного слоя;
        менялись только description. guide — единственное дополнение."""
        with open(FIXTURE, encoding="utf-8") as fh:
            snap = json.load(fh)["tools"]
        cur = {t["name"]: t for t in _all_spec(self.S)}
        self.assertEqual(len({n for n in cur}) , len(_all_spec(self.S)),
                         "дубли имён в TOOLS_SPEC + PRIVATE_SPEC")
        self.assertEqual(set(cur) - {t["name"] for t in snap}, {"guide"})
        closed = getattr(self.S, "_PT", None) is None   # открытая сборка: закрытого контура нет
        for old in snap:
            if closed and old["name"] not in cur:
                continue      # инструмент закрытого контура в этой сборке отсутствует
            with self.subTest(tool=old["name"]):
                self.assertEqual(cur[old["name"]]["inputSchema"], old["inputSchema"])
        self.assertEqual(cur["guide"]["inputSchema"].get("required", []), [])

    def test_descriptions_are_navigational(self):
        """Каждое описание: что делает · Когда · Режим · Гейт · Далее — чтобы
        агент ориентировался по tools/list без отдельных промтов."""
        for t in _all_spec(self.S):
            with self.subTest(tool=t["name"]):
                d = t["description"]
                for key in ("Когда:", "Режим:", "Гейт:", "Далее:"):
                    self.assertIn(key, d)
                self.assertLessEqual(len(d), 700, "описание слишком длинное")
                self.assertTrue(d.rstrip().endswith("."), "описание обрывается")
        guide = {t["name"]: t for t in self.S.TOOLS_SPEC}["guide"]["description"]
        for topic in NAV_TOPICS:
            self.assertIn(topic, guide)


class BridgeGuideTests(unittest.TestCase):
    """HTTP-мост: tools/call guide отдаётся мостом под тариф лицензии (до PDP,
    без форварда в ядро); prompts/get — тот же текст; вне профиля — отказ."""

    @classmethod
    def setUpClass(cls):
        import threading
        import mcp_http_bridge
        cls.B = mcp_http_bridge
        cls.srv = cls.B.ThreadingHTTPServer(("127.0.0.1", 0), cls.B.Handler)
        cls.port = cls.srv.server_address[1]
        cls.t = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.t.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def _call(self, lic, method, params, tools):
        import base64
        import urllib.request
        B = self.B
        captured = {}

        def rpc(r):
            captured["req"] = r
            return {"jsonrpc": "2.0", "id": 1,
                    "result": {"content": [{"type": "text", "text": "{}"}]}}
        bearer = base64.urlsafe_b64encode(json.dumps(lic).encode()).decode().rstrip("=")
        patches = [mock.patch.object(B, "_pubkey", return_value="00"),
                   mock.patch.object(B.license_keys, "verify", return_value=(True, "")),
                   mock.patch.object(B, "_profile", return_value={"tools_allowed": list(tools)}),
                   mock.patch.object(B, "_rpc", side_effect=rpc),
                   mock.patch.object(B, "_rate_ok", return_value=(True, "ok")),
                   mock.patch.object(B, "_audit")]
        for p in patches:
            p.start()
        try:
            req = urllib.request.Request(
                f"http://127.0.0.1:{self.port}/mcp",
                data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                                 "params": params}).encode(),
                method="POST", headers={"Authorization": "Bearer " + bearer})
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read()), captured
        finally:
            for p in patches:
                p.stop()

    def test_guide_served_by_bridge_under_license_plan(self):
        import mcp_prompts as MP
        lic = {"license_id": "kt-passive0001", "plan": "passive"}
        code, resp, cap = self._call(lic, "tools/call",
                                     {"name": "guide", "arguments": {"topic": "start_here"}},
                                     MP.PLAN_TOOLS["passive"])
        self.assertEqual(code, 200)
        self.assertNotIn("error", resp)
        self.assertEqual(resp["result"]["content"][0]["text"],
                         MP.guide_text("start_here", "passive"))
        self.assertNotIn("req", cap, "guide не должен уходить в ядро")
        # prompts/get — тот же текст
        code, resp, _ = self._call(lic, "prompts/get", {"name": "start_here", "arguments": {}},
                                   MP.PLAN_TOOLS["passive"])
        self.assertEqual(resp["result"]["messages"][0]["content"]["text"],
                         MP.guide_text("start_here", "passive"))

    def test_guide_topic_above_plan_and_unknown(self):
        import mcp_prompts as MP
        lic = {"license_id": "kt-passive0002", "plan": "passive"}
        code, resp, cap = self._call(lic, "tools/call",
                                     {"name": "guide", "arguments": {"topic": "combat_engagement"}},
                                     MP.PLAN_TOOLS["passive"])
        self.assertEqual(resp["error"]["code"], -32602)
        self.assertIn("combat", resp["error"]["message"])
        code, resp, cap = self._call(lic, "tools/call",
                                     {"name": "guide", "arguments": {"topic": "nope"}},
                                     MP.PLAN_TOOLS["passive"])
        self.assertEqual(resp["error"]["code"], -32602)
        self.assertIn("nope", resp["error"]["message"])
        self.assertNotIn("req", cap)

    def test_guide_outside_profile_is_refused(self):
        lic = {"license_id": "kt-solo00000003", "plan": "combat"}
        code, resp, cap = self._call(lic, "tools/call",
                                     {"name": "guide", "arguments": {"topic": "tool_map"}},
                                     ["scope_status"])
        self.assertEqual(resp["error"]["code"], -32601)
        self.assertIn("not in plan", resp["error"]["message"])
        self.assertNotIn("req", cap)


if __name__ == "__main__":
    unittest.main()
