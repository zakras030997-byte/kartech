#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты коннектора tools/kartech_link.py (только локальные фейковые серверы).

Все серверы поднимаются на 127.0.0.1 с портом 0: фейковый SOCKS5-прокси,
который проверяет байты приветствия/CONNECT и соединяет клиента с фейковым
HTTP-сервером, и «молчаливый» сервер для проверки таймаута. Внешняя сеть и
настоящий Tor не нужны. Модуль коннектора загружается через importlib по
пути файла, чтобы не зависеть от пакета.
"""

import importlib.util
import io
import json
import os
import socket
import subprocess
import sys
import threading
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL_PATH = os.path.join(REPO_ROOT, "tools", "kartech_link.py")

_spec = importlib.util.spec_from_file_location("kartech_link", TOOL_PATH)
kartech_link = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(kartech_link)

# Тестовый токен: проверяем, что он не утекает в сообщения об ошибках.
TOKEN = "TESTTOKEN-do-not-leak-0001"


# ---------------------------------------------------------------------------
# Фейковый HTTP-сервер
# ---------------------------------------------------------------------------

class _FakeHTTPHandler(BaseHTTPRequestHandler):
    """Отвечает на POST фиксированными ответами; маршрут — по полю "case"."""

    protocol_version = "HTTP/1.0"  # закрывает соединение после ответа

    def log_message(self, format, *args):  # тише в консоли тестов
        pass

    def _send_json(self, code, obj):
        data = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_chunked(self, obj):
        payload = json.dumps(obj).encode("utf-8")
        half = max(1, len(payload) // 2)
        pieces = (payload[:half], payload[half:])
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for piece in pieces:
            self.wfile.write(b"%x\r\n" % len(piece))
            self.wfile.write(piece)
            self.wfile.write(b"\r\n")
        self.wfile.write(b"0\r\n\r\n")

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(size) if size > 0 else b""
        self.server.last_request = {
            "method": "POST",
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": raw,
        }
        try:
            req = json.loads(raw or b"{}")
        except ValueError:
            req = {}
        case = req.get("case")
        if case == "202":
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif case == "401":
            self._send_json(401, {"error": "unauthorized"})
        elif case == "429":
            self._send_json(429, {"error": "rate limit exceeded"})
        elif case == "500":
            self._send_json(500, {"error": "internal boom"})
        elif case == "chunked":
            self._send_chunked({"jsonrpc": "2.0", "id": req.get("id"),
                                "result": {"chunked": True}})
        elif req.get("method") == "initialize":
            if self.headers.get("Authorization") == "Bearer " + TOKEN:
                self._send_json(200, {"jsonrpc": "2.0", "id": req.get("id"),
                                      "result": {"ok": True}})
            else:
                self._send_json(401, {"error": "bad token"})
        else:
            self._send_json(200, {"jsonrpc": "2.0", "id": req.get("id"),
                                  "result": {"echo": True}})

    def do_GET(self):
        self.server.last_request = {
            "method": "GET",
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": b"",
        }
        if self.path.split("?", 1)[0] == "/api/v1/pricing":
            self._send_json(200, {"pricing": [], "rates": {}})
        else:
            self._send_json(404, {"error": "not found"})


# ---------------------------------------------------------------------------
# Фейковый SOCKS5-прокси и молчаливый сервер
# ---------------------------------------------------------------------------

def _read_exact(sock, count):
    data = b""
    while len(data) < count:
        part = sock.recv(count - len(data))
        if not part:
            raise ConnectionError("соединение закрыто")
        data += part
    return data


class FakeSOCKS(threading.Thread):
    """SOCKS5 без аутентификации: проверяет байты CONNECT и байт-в-байт
    соединяет клиента с локальным HTTP-сервером (upstream)."""

    def __init__(self, upstream_addr):
        super().__init__(daemon=True)
        self.upstream_addr = upstream_addr
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.addr = self.listener.getsockname()
        self.seen = []  # разобранные запросы CONNECT (по одному на соединение)
        self._stopping = False

    def run(self):
        while not self._stopping:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                break
            threading.Thread(target=self._serve_client, args=(conn,),
                             daemon=True).start()

    def stop(self):
        self._stopping = True
        try:
            self.listener.close()
        except OSError:
            pass

    def _serve_client(self, conn):
        upstream = None
        try:
            greeting = _read_exact(conn, 3)
            if greeting != b"\x05\x01\x00":
                return
            conn.sendall(b"\x05\x00")
            ver, cmd, _rsv, atyp = _read_exact(conn, 4)
            if atyp == 0x03:
                name_len = _read_exact(conn, 1)[0]
                host = _read_exact(conn, name_len).decode("ascii")
            elif atyp == 0x01:
                host = socket.inet_ntoa(_read_exact(conn, 4))
            elif atyp == 0x04:
                host = socket.inet_ntop(socket.AF_INET6, _read_exact(conn, 16))
            else:
                return
            port = int.from_bytes(_read_exact(conn, 2), "big")
            self.seen.append({"greeting": greeting, "ver": ver, "cmd": cmd,
                              "atyp": atyp, "host": host, "port": port})
            # успешный ответ: rep=0, фиктивный IPv4-адрес и порт
            conn.sendall(b"\x05\x00\x00\x01" + b"\x00\x00\x00\x00" + b"\x00\x00")
            upstream = socket.create_connection(self.upstream_addr, timeout=10)
            upstream.settimeout(None)
            # дальше — просто труба в обе стороны
            pump = threading.Thread(target=self._pump, args=(conn, upstream),
                                    daemon=True)
            pump.start()
            self._pump(upstream, conn)
        except (OSError, ValueError, ConnectionError):
            # Клиент закрылся после приветствия (режим --check) и т.п.
            pass
        finally:
            for sock in (conn, upstream):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

    @staticmethod
    def _pump(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class SilentServer(threading.Thread):
    """Принимает соединения и молчит — для проверки таймаута коннектора."""

    def __init__(self):
        super().__init__(daemon=True)
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.addr = self.listener.getsockname()
        self._conns = []

    def run(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                break
            self._conns.append(conn)  # держим открытыми, ничего не отвечаем

    def stop(self):
        try:
            self.listener.close()
        except OSError:
            pass
        for conn in self._conns:
            try:
                conn.close()
            except OSError:
                pass
        self._conns = []


# ---------------------------------------------------------------------------
# Тесты
# ---------------------------------------------------------------------------

class KartechLinkTest(unittest.TestCase):

    def setUp(self):
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), _FakeHTTPHandler)
        self.http.daemon_threads = True
        self.http.last_request = None
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.socks = FakeSOCKS(self.http.server_address)
        self.socks.start()
        self.silent = SilentServer()
        self.silent.start()
        self.addCleanup(self.http.server_close)
        self.addCleanup(self.http.shutdown)
        self.addCleanup(self.socks.stop)
        self.addCleanup(self.silent.stop)

    def configure(self, socks_addr=None, timeout=5.0, token=TOKEN):
        kartech_link.configure(
            url="http://unit-test-host:%d/mcp" % self.http.server_address[1],
            socks="%s:%d" % (socks_addr or self.socks.addr),
            token=token,
            timeout=timeout)

    def _run_tool(self, argv, env_extra, stdin_text=None):
        """Запустить коннектор subprocess'ом с чистым KARTECH_*-окружением."""
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("KARTECH_")}
        env.update(env_extra)
        return subprocess.run(
            [sys.executable, TOOL_PATH] + argv,
            input=stdin_text, capture_output=True, text=True,
            env=env, cwd=REPO_ROOT, timeout=60)

    # -- байты SOCKS5 -------------------------------------------------------

    def test_socks_greeting_and_connect_bytes(self):
        sock = kartech_link.socks_connect("%s:%d" % self.socks.addr,
                                          "mytarget.onion", 8080, 5.0)
        self.addCleanup(sock.close)
        record = self.socks.seen[-1]
        self.assertEqual(record["greeting"], b"\x05\x01\x00")
        self.assertEqual(record["ver"], 5)
        self.assertEqual(record["cmd"], 1)
        self.assertEqual(record["atyp"], 0x03)
        self.assertEqual(record["host"], "mytarget.onion")
        self.assertEqual(record["port"], 8080)
        # туннель работает: HTTP POST через него доходит до фейкового сервера
        status, headers, body = kartech_link.http_post(
            sock, "mytarget.onion", "/mcp",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            TOKEN, 5.0)
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "application/json")
        self.assertEqual(json.loads(body)["id"], 1)

    # -- разбор HTTP-ответов ------------------------------------------------

    def test_parse_http_response_content_length(self):
        raw = (b"HTTP/1.1 200 OK\r\n"
               b"Content-Type: application/json\r\n"
               b"Content-Length: 14\r\n"
               b"\r\n"
               b'{"id":1,"x":2}zz')  # лишние байты после тела отбрасываются
        status, headers, body = kartech_link.parse_http_response(raw)
        self.assertEqual(status, 200)
        self.assertEqual(headers["content-length"], "14")
        self.assertEqual(body, b'{"id":1,"x":2}')

    def test_parse_http_response_202_empty(self):
        raw = b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n"
        status, _headers, body = kartech_link.parse_http_response(raw)
        self.assertEqual(status, 202)
        self.assertEqual(body, b"")

    def test_decode_chunked(self):
        # внутри кусков — байты, похожие на синтаксис самого кодирования
        chunk1 = b'{"jsonrpc":"2.0",\r\n "id":7}'
        chunk2 = b"A" * 10 + b"3\r\n" + b"B" * 5
        raw = b"%x\r\n%s\r\n%x\r\n%s\r\n0\r\n\r\n" % (
            len(chunk1), chunk1, len(chunk2), chunk2)
        self.assertEqual(kartech_link.decode_chunked(raw), chunk1 + chunk2)

    def test_decode_chunked_malformed(self):
        with self.assertRaises(ValueError):
            kartech_link.decode_chunked(b"zz\r\nabc")

    # -- forward ------------------------------------------------------------

    def test_forward_roundtrip(self):
        self.configure()
        req = {"jsonrpc": "2.0", "id": 41, "method": "tools/list"}
        out = kartech_link.forward(req)
        self.assertIsInstance(out, str)
        parsed = json.loads(out)
        self.assertEqual(parsed["id"], 41)
        self.assertTrue(parsed.get("result", {}).get("echo"))
        # сервер получил ровно тот запрос и правильные заголовки
        sent = self.http.last_request
        self.assertEqual(sent["method"], "POST")
        self.assertEqual(sent["path"], "/mcp")
        self.assertEqual(json.loads(sent["body"]), req)
        self.assertEqual(sent["headers"].get("authorization"),
                         "Bearer " + TOKEN)
        self.assertEqual(sent["headers"].get("content-type"),
                         "application/json")
        self.assertEqual(sent["headers"].get("connection"), "close")
        self.assertEqual(int(sent["headers"].get("content-length")),
                         len(sent["body"]))

    def test_forward_notification_202_no_output(self):
        self.configure()
        out = kartech_link.forward(
            {"jsonrpc": "2.0", "method": "notifications/initialized",
             "case": "202"})
        self.assertIsNone(out)

    def test_forward_401(self):
        self.configure()
        out = json.loads(kartech_link.forward(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list",
             "case": "401"}))
        self.assertEqual(out["id"], 2)
        self.assertIn("error", out)
        self.assertIn("токен", out["error"]["message"])
        self.assertNotIn(TOKEN, out["error"]["message"])

    def test_forward_429(self):
        self.configure()
        out = json.loads(kartech_link.forward(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list",
             "case": "429"}))
        self.assertEqual(out["id"], 3)
        self.assertIn("лимит", out["error"]["message"])
        self.assertNotIn(TOKEN, out["error"]["message"])

    def test_forward_500(self):
        self.configure()
        out = json.loads(kartech_link.forward(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/list",
             "case": "500"}))
        self.assertEqual(out["id"], 4)
        self.assertIn("500", out["error"]["message"])
        self.assertIn("internal boom", out["error"]["message"])  # первые 200 символов тела
        self.assertNotIn(TOKEN, out["error"]["message"])

    def test_forward_chunked_response(self):
        self.configure()
        out = json.loads(kartech_link.forward(
            {"jsonrpc": "2.0", "id": 5, "method": "tools/list",
             "case": "chunked"}))
        self.assertEqual(out["id"], 5)
        self.assertTrue(out["result"]["chunked"])

    def test_forward_timeout_error_does_not_break(self):
        self.configure(socks_addr=self.silent.addr, timeout=0.5)
        out1 = json.loads(kartech_link.forward(
            {"jsonrpc": "2.0", "id": 9, "method": "tools/list"}))
        self.assertEqual(out1["id"], 9)
        self.assertEqual(out1["error"]["code"], -32000)
        # цикл не сломался: следующий запрос тоже получает ошибку, а не исключение
        out2 = json.loads(kartech_link.forward(
            {"jsonrpc": "2.0", "id": 10, "method": "tools/list"}))
        self.assertEqual(out2["id"], 10)
        self.assertEqual(out2["error"]["code"], -32000)

    # -- режим --check (subprocess, окружение вместо реального Tor) ----------

    def test_check_mode_ok(self):
        proc = self._run_tool(
            ["--check"],
            {"KARTECH_URL": "http://check-host:%d/mcp"
                            % self.http.server_address[1],
             "KARTECH_SOCKS": "%s:%d" % self.socks.addr,
             "KARTECH_TOKEN": TOKEN,
             "KARTECH_TIMEOUT": "5"})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = [l for l in proc.stdout.splitlines() if l.strip()]
        self.assertEqual(len(lines), 3, proc.stdout)
        self.assertTrue(lines[0].startswith("SOCKS5: доступен"), lines[0])
        self.assertIn("Сервер: отвечает (200)", lines[1])
        self.assertTrue(lines[2].startswith("Токен: принят"), lines[2])
        self.assertNotIn(TOKEN, proc.stdout + proc.stderr)

    def test_check_mode_bad_token(self):
        proc = self._run_tool(
            ["--check"],
            {"KARTECH_URL": "http://check-host:%d/mcp"
                            % self.http.server_address[1],
             "KARTECH_SOCKS": "%s:%d" % self.socks.addr,
             "KARTECH_TOKEN": "WRONG-TOKEN-42",
             "KARTECH_TIMEOUT": "5"})
        self.assertEqual(proc.returncode, 1, proc.stderr)
        lines = [l for l in proc.stdout.splitlines() if l.strip()]
        self.assertTrue(lines[2].startswith("Токен: не принят"), lines[2])
        self.assertIn("401", lines[2])

    def test_check_mode_no_socks(self):
        proc = self._run_tool(
            ["--check"],
            {"KARTECH_URL": "http://check-host:%d/mcp"
                            % self.http.server_address[1],
             "KARTECH_SOCKS": "127.0.0.1:1",  # заведомо закрытый порт
             "KARTECH_TOKEN": TOKEN,
             "KARTECH_TIMEOUT": "5"})
        self.assertEqual(proc.returncode, 1, proc.stderr)
        lines = [l for l in proc.stdout.splitlines() if l.strip()]
        self.assertTrue(lines[0].startswith("SOCKS5: недоступен"), lines[0])

    # -- главный цикл stdio (subprocess) ------------------------------------

    def test_stdio_end_to_end(self):
        stdin_text = (
            "\n"
            "   \n"
            "not json {{{\n"
            '{"jsonrpc":"2.0","id":41,"method":"tools/list"}\n'
            '{"jsonrpc":"2.0","method":"notifications/initialized","case":"202"}\n')
        proc = self._run_tool(
            [],
            {"KARTECH_URL": "http://check-host:%d/mcp"
                            % self.http.server_address[1],
             "KARTECH_SOCKS": "%s:%d" % self.socks.addr,
             "KARTECH_TOKEN": TOKEN,
             "KARTECH_TIMEOUT": "5"},
            stdin_text=stdin_text)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out_lines = [l for l in proc.stdout.splitlines() if l.strip()]
        # ровно одна строка: пустые/невалидные пропущены, уведомление с 202 молчит
        self.assertEqual(len(out_lines), 1, proc.stdout)
        parsed = json.loads(out_lines[0])
        self.assertEqual(parsed["id"], 41)
        self.assertTrue(parsed["result"]["echo"])
        self.assertNotIn(TOKEN, proc.stdout + proc.stderr)

    def test_token_file_with_bom_and_crlf(self):
        # файл ключа, сохранённый в Блокноте Windows: BOM и CRLF
        import tempfile
        with tempfile.NamedTemporaryFile("wb", suffix=".txt", delete=False) as fh:
            fh.write(b"\xef\xbb\xbf" + (TOKEN + "\r\n").encode("utf-8"))
        path = fh.name
        try:
            with mock.patch.dict(os.environ, {"KARTECH_TOKEN": ""}):
                self.assertEqual(kartech_link.load_token(path), TOKEN)
        finally:
            os.unlink(path)

    def test_stdio_streams_reconfigured_only_in_server_mode(self):
        # UTF-8 + LF для канала stdio (Windows: cp1251 и CRLF), но не для --check
        class _Stream:
            def __init__(self, lines=()):
                self._lines = list(lines)
                self.calls = []
                self.out = []

            def __iter__(self):
                return iter(self._lines)

            def reconfigure(self, **kw):
                self.calls.append(kw)

            def write(self, text):
                self.out.append(text)

            def flush(self):
                pass

        def run(extra):
            stdin, stdout = _Stream(['{"jsonrpc":"2.0","method":"notifications/initialized"}']), _Stream()
            with mock.patch.object(kartech_link.sys, "argv",
                                   ["kartech_link.py", "--token-file", os.devnull] + extra), \
                    mock.patch.dict(os.environ, {"KARTECH_TOKEN": TOKEN,
                                                 "KARTECH_SOCKS": "127.0.0.1:9",
                                                 "KARTECH_TOKEN_FILE": ""}), \
                    mock.patch.object(kartech_link.sys, "stdin", stdin), \
                    mock.patch.object(kartech_link.sys, "stdout", stdout):
                code = kartech_link.main()
            return code, stdin, stdout

        code, stdin, stdout = run([])
        self.assertEqual(code, 0)
        want = {"encoding": "utf-8", "errors": "strict", "newline": "\n"}
        self.assertEqual(stdin.calls, [want])
        self.assertEqual(stdout.calls, [want])
        code, stdin, stdout = run(["--check"])
        self.assertEqual(code, 1, "без SOCKS проверка возвращает 1")
        self.assertEqual(stdin.calls, [], "в --check кодировку консоли не трогаем")
        self.assertEqual(stdout.calls, [])

    # -- автоопределение Tor: демон 9050, затем запущенный Tor Browser 9150 --

    def test_detect_socks_prefers_daemon_then_tor_browser(self):
        alive = {"127.0.0.1:9150"}
        with mock.patch.object(kartech_link, "socks_alive",
                               side_effect=lambda addr, t: addr in alive):
            self.assertEqual(kartech_link.detect_socks(5),
                             ("127.0.0.1:9150", "Tor Browser"))
            alive.add("127.0.0.1:9050")
            self.assertEqual(kartech_link.detect_socks(5), ("127.0.0.1:9050", "Tor-демон"))
            alive.clear()
            self.assertEqual(kartech_link.detect_socks(5), (None, None))

    def test_socks_alive_real_handshake(self):
        self.assertTrue(kartech_link.socks_alive("%s:%d" % self.socks.addr, 5))
        self.assertFalse(kartech_link.socks_alive("127.0.0.1:9", 5))

    def _check_main(self, detect):
        env = {"KARTECH_URL": "http://check-host:%d/mcp" % self.http.server_address[1],
               "KARTECH_SOCKS": "", "KARTECH_TOKEN": TOKEN, "KARTECH_TIMEOUT": "5"}
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(kartech_link, "detect_socks", return_value=detect), \
                mock.patch.object(kartech_link.sys, "argv", ["kartech_link.py", "--check"]), \
                mock.patch.dict(os.environ, env), \
                mock.patch.object(kartech_link.sys, "stdout", out), \
                mock.patch.object(kartech_link.sys, "stderr", err):
            code = kartech_link.main()
        return code, out.getvalue(), err.getvalue()

    def test_check_autodetects_tor_when_socks_not_set(self):
        code, out, err = self._check_main(("%s:%d" % self.socks.addr, "Tor Browser"))
        self.assertEqual(code, 0, out + err)
        self.assertIn("SOCKS5: доступен (Tor Browser, 127.0.0.1:", out)
        self.assertIn("Токен: принят", out)

    def test_check_fails_clearly_without_tor(self):
        code, out, err = self._check_main((None, None))
        self.assertEqual(code, 2)
        self.assertIn("Tor не найден", err)
        self.assertEqual(out, "")

    def test_missing_token_exit_2(self):
        proc = self._run_tool([], {"KARTECH_URL": "http://check-host/mcp"})
        self.assertEqual(proc.returncode, 2)
        self.assertIn("токен", proc.stderr.lower())
        self.assertEqual(proc.stdout, "")


if __name__ == "__main__":
    unittest.main()
