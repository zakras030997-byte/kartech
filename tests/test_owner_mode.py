"""Owner-режим шлюза «Картечи» (плацдарм): полный доступ владельца вне тарифов.

Владелец авторизуется отдельным токеном (KARTECH_OWNER_TOKEN / файл), получает
ВСЕ инструменты (включая приватный контур) без лицензии, профиля и лимитов;
PDP и self_guard остаются; клиент не может подставить owner-метку; в ядре
приватные инструменты требуют явного approve (автоподстановка — дефект этапа 1).
"""
import base64
import json
import os
import tempfile
import threading
import unittest
from unittest import mock

import mcp_http_bridge as B
import mcp_server as M


class _Allow:
    allow = True
    code = "ok"
    reason = ""


def _ok_args(*_a, **_k):
    return True, ""


class OwnerBridgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = B.ThreadingHTTPServer(("127.0.0.1", 0), B.Handler)
        cls.port = cls.srv.server_address[1]
        cls.t = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.t.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def _post(self, token, body, rpc_tools=None):
        import urllib.request
        captured = {}

        def rpc(r):
            captured["req"] = r
            if r.get("method") == "tools/list":
                return {"jsonrpc": "2.0", "id": r.get("id"), "result": {"tools": rpc_tools or []}}
            return {"jsonrpc": "2.0", "id": r.get("id"),
                    "result": {"content": [{"type": "text", "text": "{}"}]}}
        patches = [mock.patch.object(B, "_rpc", side_effect=rpc),
                   mock.patch.object(B, "_audit"),
                   mock.patch.object(B, "_rate_ok", return_value=(True, "ok")),
                   mock.patch("policy_engine.decide", return_value=_Allow()),
                   mock.patch("self_guard.check_args", side_effect=_ok_args)]
        for p in patches:
            p.start()
        try:
            req = urllib.request.Request(
                f"http://127.0.0.1:{self.port}/mcp", data=json.dumps(body).encode(),
                method="POST", headers={"Authorization": "Bearer " + token})
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    return r.status, json.loads(r.read()), captured
            except urllib.error.HTTPError as e:           # 401/403/429 — читаем код
                try:
                    body = json.loads(e.read() or b"{}")
                except Exception:
                    body = {}
                return e.code, body, captured
        finally:
            for p in patches:
                p.stop()

    def test_owner_token_from_file(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write("  s3cret-owner-token\n")
        try:
            with mock.patch.dict(os.environ, {"KARTECH_OWNER_TOKEN": ""}), \
                 mock.patch.object(B, "OWNER_TOKEN_FILE", fh.name), \
                 mock.patch.object(B, "_owner_tok_cache", {"mtime": None, "tok": ""}):
                self.assertTrue(B._is_owner("s3cret-owner-token"))
                self.assertFalse(B._is_owner("wrong"))
                self.assertFalse(B._is_owner(""))
            with mock.patch.dict(os.environ, {"KARTECH_OWNER_TOKEN": "envtok"}):
                self.assertTrue(B._is_owner("envtok"))
                self.assertFalse(B._is_owner("s3cret-owner-token"))
        finally:
            os.unlink(fh.name)

    def test_owner_gets_all_tools_and_owner_envelope(self):
        tools = [{"name": "vuln_scan"}, {"name": "flash_run"}, {"name": "brute_strike"}]
        with mock.patch.dict(os.environ, {"KARTECH_OWNER_TOKEN": "ot"}):
            code, resp, cap = self._post("ot", {"jsonrpc": "2.0", "id": 1,
                                                "method": "tools/list"}, tools)
            self.assertEqual(code, 200)
            names = [t["name"] for t in resp["result"]["tools"]]
            self.assertEqual(names, ["vuln_scan", "flash_run", "brute_strike"])
            # приватный вызов уходит в ядро с owner-меткой и целыми аргументами
            code, resp, cap = self._post("ot", {
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "brute_strike",
                           "arguments": {"campaign": "cu", "approve": True}}}, tools)
            self.assertEqual(code, 200)
            self.assertNotIn("error", resp)
            self.assertIs(cap["req"].get("_kt_owner"), True)
            self.assertEqual(cap["req"]["params"]["arguments"],
                             {"campaign": "cu", "approve": True})

    def test_owner_initialize_banner_and_tenant(self):
        with mock.patch.dict(os.environ, {"KARTECH_OWNER_TOKEN": "ot"}):
            code, resp, _ = self._post("ot", {
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                           "clientInfo": {"name": "t", "version": "0"}}})
            self.assertEqual(code, 200)
            self.assertEqual(resp["result"]["tenant"], "owner")
            self.assertIn("РЕЖИМ ВЛАДЕЛЬЦА", resp["result"]["instructions"])
            self.assertIn("start_here", resp["result"]["instructions"])

    def test_owner_prompts_and_guide_are_owner_variant(self):
        import mcp_prompts as MP
        with mock.patch.dict(os.environ, {"KARTECH_OWNER_TOKEN": "ot"}):
            code, resp, _ = self._post("ot", {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                              "params": {"name": "guide",
                                                         "arguments": {"topic": "tool_map"}}})
            self.assertEqual(code, 200)
            self.assertEqual(resp["result"]["content"][0]["text"],
                             MP.guide_text("tool_map", "combat", owner=True))
            code, resp, _ = self._post("ot", {"jsonrpc": "2.0", "id": 2, "method": "prompts/get",
                                              "params": {"name": "combat_engagement", "arguments": {}}})
            self.assertEqual(code, 200)
            self.assertEqual(resp["result"]["messages"][0]["content"]["text"],
                             MP.prompt_get("combat_engagement", "combat", {}, owner=True)
                             ["messages"][0]["content"]["text"])

    def test_subscriber_cannot_inject_owner_envelope(self):
        lic = {"license_id": "kt-passive0009", "plan": "passive"}
        bearer = base64.urlsafe_b64encode(json.dumps(lic).encode()).decode().rstrip("=")
        patches = [mock.patch.object(B, "_pubkey", return_value="00"),
                   mock.patch.object(B.license_keys, "verify", return_value=(True, "")),
                   mock.patch.object(B, "_profile", return_value={"tools_allowed": ["guide"]})]
        for p in patches:
            p.start()
        try:
            code, resp, cap = self._post(bearer, {
                "jsonrpc": "2.0", "id": 1, "method": "tools/call", "_kt_owner": True,
                "params": {"name": "guide", "arguments": {"topic": "start_here"}}})
            self.assertEqual(code, 200)
            # guide обрабатывается мостом и в ядро не уходит; проверяем конверт
            # на реальном форварде — промпт prompts/get тоже не форвардится, поэтому
            # смотрим tools/list
            code, resp, cap = self._post(bearer, {"jsonrpc": "2.0", "id": 2, "method": "tools/list",
                                                  "_kt_owner": True}, [{"name": "guide"}])
            self.assertEqual(code, 200)
            self.assertNotIn("_kt_owner", cap["req"])
            self.assertEqual([t["name"] for t in resp["result"]["tools"]], ["guide"])
        finally:
            for p in patches:
                p.stop()

    def test_wrong_owner_token_is_not_owner(self):
        with mock.patch.dict(os.environ, {"KARTECH_OWNER_TOKEN": "ot"}):
            # произвольная строка — не лицензия: 401 bad token, owner-путь не открыт
            code, resp, _ = self._post("nope", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            self.assertEqual(code, 401)


class OwnerCoreTests(unittest.TestCase):
    """mcp_server.call_tool: owner-флаг, явный approve, whitelist приватных."""

    def setUp(self):
        self.patches = [mock.patch("policy_engine.default_context", return_value=object()),
                        mock.patch("policy_engine.decide", return_value=_Allow()),
                        mock.patch("self_guard.check_args", side_effect=_ok_args),
                        mock.patch.object(M, "_audit")]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def test_private_requires_explicit_approve_even_for_owner(self):
        if M._PT is None:            # открытая сборка: закрытого контура нет
            self.skipTest("no private contour in this build")
        import flash_core
        seen = {}
        with mock.patch.object(M, "PRIVATE_TOOLS", True), \
             mock.patch.object(M, "_OWNER_CALL", True), \
             mock.patch.object(flash_core, "run_phase",
                               side_effect=lambda ph, tg, approve=False: seen.update(
                                   ph=ph, tg=tg, approve=approve) or {"ok": True}):
            M.call_tool("flash_run", {"phase": "T0", "target": "10.0.0.1", "_bogus": 1})
        self.assertEqual(seen, {"ph": "T0", "tg": "10.0.0.1", "approve": False})
        # флаг одноразовый
        self.assertFalse(M._OWNER_CALL)

    def test_private_denied_without_private_tools_unless_owner(self):
        if M._PT is None:            # открытая сборка: закрытого контура нет
            self.skipTest("no private contour in this build")
        with mock.patch.object(M, "PRIVATE_TOOLS", False), \
             mock.patch.object(M, "_OWNER_CALL", False):
            res = M.call_tool("brute_status", {"campaign": "cu"})
        self.assertIn("недоступен", json.loads(res["content"][0]["text"])["note"])

    def test_owner_bypasses_private_tools_switch(self):
        if M._PT is None:            # открытая сборка: закрытого контура нет
            self.skipTest("no private contour in this build")
        with mock.patch.object(M, "PRIVATE_TOOLS", False), \
             mock.patch.object(M, "_OWNER_CALL", True), \
             mock.patch.object(M._PT, "_brute_status", return_value={"ok": True}) as bs:
            res = M.call_tool("brute_status", {"campaign": "cu", "x": 1})
        self.assertEqual(json.loads(res["content"][0]["text"]), {"ok": True})
        bs.assert_called_once_with({"campaign": "cu"})

    def test_plan_tools_keep_owner_decision_3011(self):
        """Инструменты тарифа (scope_*) — approve по-прежнему подставляется."""
        with mock.patch.object(M, "_core", return_value={"ok": True}) as core:
            M.call_tool("scope_status", {})
        core.assert_called_once()
        self.assertNotIn("approve", core.call_args[0][1])

    def test_whitelist_private_tools(self):
        if M._PT is None:            # открытая сборка: закрытого контура нет
            self.skipTest("no private contour in this build")
        self.assertEqual(M._sanitize_args("brute_strike", {"campaign": "cu", "approve": True, "out": "/x"}),
                         {"campaign": "cu", "approve": True})
        self.assertEqual(M._sanitize_args("flash_run", {"phase": "T3", "target": "h", "approve": True, "f": 1}),
                         {"phase": "T3", "target": "h", "approve": True})
        self.assertEqual(M._sanitize_args("fleet_control", {"action": "stop", "approve": True}),
                         {"action": "stop", "approve": True})
        self.assertEqual(M._sanitize_args("stalking_deploy", {"campaign": "c", "target_ip": "1.1.1.1",
                                                              "nodes": ["a"], "dir": "/x"}),
                         {"campaign": "c", "target_ip": "1.1.1.1", "nodes": ["a"]})

    def test_owner_from_req(self):
        self.assertTrue(M._owner_from_req({"_kt_owner": True}))
        self.assertFalse(M._owner_from_req({"_kt_owner": "true"}))
        self.assertFalse(M._owner_from_req({"params": {"arguments": {"_kt_owner": True}}}))

    def test_owner_uses_envelope_mode_not_store(self):
        """Режим PDP владельца — из конверта шлюза, а не из engagement.json хранилища
        (bb-режим подписчика не должен резать приватный контур владельца)."""
        seen = {}

        def fake_decide(tool, args, ctx, resolve=False):
            seen.update(mode=ctx.mode, source=ctx.source)
            return _Allow()
        with mock.patch.object(M, "PRIVATE_TOOLS", True), \
             mock.patch.object(M, "_OWNER_CALL", True), \
             mock.patch.object(M, "_OWNER_MODE", "own"), \
             mock.patch("policy_engine.decide", side_effect=fake_decide), \
             mock.patch("policy_engine.default_context",
                        side_effect=AssertionError("store context used for owner")), \
             mock.patch.object(M, "_core", return_value={"ok": True}) as core:
            res = M.call_tool("recon_internetdb", {"ip": "203.0.113.1"})
        self.assertEqual(seen, {"mode": "own", "source": "mcp_stdio"})
        core.assert_called_once()
        self.assertEqual(M._owner_mode_from_req({"_kt_owner": True, "_kt_mode": "bb"}), "bb")
        self.assertEqual(M._owner_mode_from_req({"_kt_owner": True, "_kt_mode": "bogus"}), "combat")
        self.assertEqual(M._owner_mode_from_req({"_kt_mode": "bb"}), "combat")


if __name__ == "__main__":
    unittest.main()
