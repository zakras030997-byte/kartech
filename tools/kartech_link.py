#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""kartech_link — локальный MCP-коннектор к продукту «Картечь».

Назначение
----------
Клиенты MCP (Claude Desktop, Cursor и подобные) умеют говорить только с
локальными MCP-серверами по stdio и не умеют ни SOCKS5-прокси, ни
onion-адреса. Этот коннектор стоит на компьютере клиента: для клиента он —
обычный локальный MCP-сервер (строки JSON-RPC 2.0 через stdin/stdout), а
каждый запрос он пересылает HTTP POST'ом на сервер «Картечи» через SOCKS5
прокси локального Tor-демона. Коннектор — только транспорт, никакой
прикладной логики.

Требования к окружению
----------------------
- Python 3.9+ (только стандартная библиотека, внешних зависимостей нет).
- Работающий Tor на этом компьютере — подойдёт любой из двух:
  • Tor-демон (пакет tor / служба tor) с SOCKS5 на 127.0.0.1:9050;
  • запущенный Tor Browser (его SOCKS5 на 127.0.0.1:9150 открыт другим
    программам; проверено на Tor Browser 16). Закрыли браузер — связь пропала.
  Если KARTECH_SOCKS не задан, коннектор сам ищет сначала демон, затем Tor Browser.
- Токен лицензии клиента.

Настройка
---------
Переменные окружения (и те же аргументы командной строки):
- KARTECH_TOKEN      — токен лицензии (приоритетнее файла);
- KARTECH_TOKEN_FILE — путь к файлу с токеном, читается один раз при старте
                       (аргумент --token-file);
- KARTECH_URL        — адрес MCP-эндпоинта (по умолчанию DEFAULT_URL);
- KARTECH_SOCKS      — адрес SOCKS5-прокси Tor (если не задан — автоопределение:
                       Tor-демон 127.0.0.1:9050, затем Tor Browser 127.0.0.1:9150);
- KARTECH_TIMEOUT    — таймаут на запрос в секундах (по умолчанию 300).
Токен аргументом командной строки не передаётся, чтобы не попадать в список
процессов.

Режим проверки
--------------
    python3 kartech_link.py --check
не читает stdin, а построчно печатает в stdout состояние SOCKS5, сервера и
токена (сам токен нигде не печатается). Код выхода 0, если все три проверки
в порядке, иначе 1.
"""

import argparse
import json
import os
import socket
import sys
import urllib.parse

# Onion-адрес сайта продукта; скопирован строковым литералом из
# partner_bot.py (константа ONION в начале файла).
ONION = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"

DEFAULT_URL = "http://" + ONION + "/mcp"
DEFAULT_SOCKS = "127.0.0.1:9050"
# Когда KARTECH_SOCKS не задан, коннектор сам ищет Tor: сначала демон (9050),
# затем запущенный Tor Browser (9150) — его канал открыт другим программам.
SOCKS_CANDIDATES = (("127.0.0.1:9050", "Tor-демон"), ("127.0.0.1:9150", "Tor Browser"))
DEFAULT_TIMEOUT = 300

# Текущая конфигурация; заполняется configure() при старте (и в тестах).
_CONFIG = {
    "host": ONION,
    "port": 80,
    "path": "/mcp",
    "socks": DEFAULT_SOCKS,
    "token": "",
    "timeout": float(DEFAULT_TIMEOUT),
}

# Расшифровка кодов REP из ответа SOCKS5-прокси (RFC 1928).
_SOCKS_REP = {
    1: "общая ошибка прокси",
    2: "соединение запрещено правилами прокси",
    3: "сеть недоступна",
    4: "хост недоступен",
    5: "соединение отклонено",
    6: "истёк TTL",
    7: "команда не поддерживается",
    8: "тип адреса не поддерживается",
}


# ---------------------------------------------------------------------------
# Мелкие помощники
# ---------------------------------------------------------------------------

def log_err(message):
    """Диагностика в stderr: строка не длиннее 120 символов.

    Токен и заголовок Authorization в диагностику не попадают никогда:
    они не подставляются в сообщения ни одним вызовом ниже.
    """
    sys.stderr.write(str(message)[:120] + "\n")
    sys.stderr.flush()


def _short(exc):
    """Короткая строка ошибки (до 100 символов) для сообщений пользователю."""
    return (str(exc)[:100] or exc.__class__.__name__)


def split_host_port(addr, default_port):
    """Разобрать 'host[:port]'; порт по умолчанию — default_port."""
    addr = (addr or "").strip()
    if not addr:
        raise ValueError("пустой адрес")
    if addr.startswith("[") and "]" in addr:
        # IPv6 в квадратных скобках: [::1]:9050
        host, rest = addr[1:].split("]", 1)
        port = int(rest[1:]) if rest.startswith(":") else default_port
    elif addr.count(":") == 1:
        host, port_text = addr.split(":", 1)
        port = int(port_text)
    else:
        host, port = addr, default_port
    if not host:
        raise ValueError("в адресе нет хоста")
    if not 1 <= port <= 65535:
        raise ValueError("некорректный порт")
    return host, port


def split_url(url):
    """Разобрать URL вида http://host[:port]/path -> (host, port, path)."""
    url = (url or "").strip()
    if not url:
        raise ValueError("пустой адрес эндпоинта")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "http":
        raise ValueError("поддерживается только http:// (через Tor)")
    host = (parts.hostname or "").strip()
    if not host:
        raise ValueError("в адресе нет хоста")
    port = parts.port or 80
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return host, port, path


def configure(url, socks, token, timeout):
    """Заполнить модульную конфигурацию (вызывается из main и из тестов)."""
    host, port, path = split_url(url)
    socks_host, socks_port = split_host_port(socks, 9050)
    _CONFIG["host"] = host
    _CONFIG["port"] = port
    _CONFIG["path"] = path
    _CONFIG["socks"] = "%s:%d" % (socks_host, socks_port)
    _CONFIG["token"] = token
    _CONFIG["timeout"] = timeout


def load_token(token_file):
    """Вернуть токен из KARTECH_TOKEN или из файла; None — с сообщением в stderr."""
    token = (os.environ.get("KARTECH_TOKEN") or "").strip()
    if token:
        return token
    if token_file:
        try:
            # utf-8-sig: файл, сохранённый в Блокноте Windows, начинается с BOM
            with open(token_file, "r", encoding="utf-8-sig") as fh:
                data = fh.read().strip()
        except OSError as exc:
            log_err("не удалось прочитать файл токена: %s" % _short(exc))
            return None
        if data:
            return data
        log_err("файл токена пуст: %s" % token_file)
        return None
    log_err("не задан токен: укажите KARTECH_TOKEN или KARTECH_TOKEN_FILE (--token-file)")
    return None


def rpc_error(request_id, message, code=-32000):
    """Собрать JSON-RPC-объект ошибки одной строкой (для stdout)."""
    return json.dumps(
        {"jsonrpc": "2.0", "id": request_id,
         "error": {"code": code, "message": message}},
        ensure_ascii=False)


# ---------------------------------------------------------------------------
# SOCKS5
# ---------------------------------------------------------------------------

def socks_alive(socks, timeout):
    """Отвечает ли SOCKS5-прокси приветствием без аутентификации."""
    host, port = split_host_port(socks, 9050)
    wait = max(0.5, min(float(timeout), 3.0))
    try:
        probe = socket.create_connection((host, port), timeout=wait)
    except OSError:
        return False
    try:
        probe.settimeout(wait)
        probe.sendall(b"\x05\x01\x00")
        return _recv_exact(probe, 2) == b"\x05\x00"
    except OSError:
        return False
    finally:
        probe.close()


def detect_socks(timeout):
    """Первый живой прокси из SOCKS_CANDIDATES: (адрес, название) или (None, None)."""
    for addr, name in SOCKS_CANDIDATES:
        if socks_alive(addr, timeout):
            return addr, name
    return None, None


def _recv_exact(sock, count):
    """Прочитать ровно count байт; при обрыве — понятная ошибка."""
    data = b""
    while len(data) < count:
        part = sock.recv(count - len(data))
        if not part:
            raise ConnectionError("прокси закрыл соединение посреди ответа")
        data += part
    return data


def socks_connect(proxy, host, port, timeout):
    """Соединиться с host:port через SOCKS5-прокси без аутентификации.

    Локального DNS нет: в запросе CONNECT передаётся тип адреса 0x03
    (имя домена), onion-адрес резолвит сам Tor. Возвращает сокет, уже
    соединённый с целевым хостом.
    """
    proxy_host, proxy_port = split_host_port(proxy, 9050)
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        # Приветствие: VER=5, один метод, 0x00 = «без аутентификации».
        sock.sendall(b"\x05\x01\x00")
        reply = _recv_exact(sock, 2)
        if reply != b"\x05\x00":
            raise ConnectionError(
                "SOCKS5-прокси не согласовал работу без аутентификации")
        # Запрос CONNECT: VER CMD(1) RSV ATYP(0x03) LEN NAME PORT.
        name = host.encode("ascii")
        if not name or len(name) > 255:
            raise ValueError("некорректное имя хоста для SOCKS5")
        request = (b"\x05\x01\x00\x03" + bytes([len(name)]) + name +
                   port.to_bytes(2, "big"))
        sock.sendall(request)
        head = _recv_exact(sock, 4)
        version, rep, _rsv, atyp = head[0], head[1], head[2], head[3]
        if version != 5:
            raise ConnectionError("SOCKS5-прокси вернул несовместимый ответ")
        # Вычитываем привязанный адрес из ответа: он не нужен, но очередь
        # байтов надо очистить до начала HTTP-обмена.
        if atyp == 0x01:
            _recv_exact(sock, 4)
        elif atyp == 0x03:
            name_len = _recv_exact(sock, 1)[0]
            _recv_exact(sock, name_len)
        elif atyp == 0x04:
            _recv_exact(sock, 16)
        else:
            raise ConnectionError("SOCKS5-прокси вернул неизвестный тип адреса")
        _recv_exact(sock, 2)  # порт в ответе прокси
        if rep != 0x00:
            reason = _SOCKS_REP.get(rep, "код %d" % rep)
            raise ConnectionError(
                "Tor-прокси не смог соединиться с %s:%d: %s"
                % (host, port, reason))
        return sock
    except BaseException:
        try:
            sock.close()
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# HTTP поверх туннеля
# ---------------------------------------------------------------------------

def _http_request(sock, method, host_header, path, body, token, timeout):
    """Отправить запрос и прочитать ответ до закрытия соединения.

    Возвращает (статус, заголовки-в-нижнем-регистре, тело-байты).
    """
    headers = [
        "%s %s HTTP/1.1" % (method, path),
        "Host: %s" % host_header,
    ]
    if token:
        headers.append("Authorization: Bearer %s" % token)
    payload = b""
    if body is not None:
        payload = body.encode("utf-8")
        headers.append("Content-Type: application/json")
        headers.append("Content-Length: %d" % len(payload))
    headers.append("Accept: application/json")
    headers.append("Connection: close")
    request = ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + payload
    sock.settimeout(timeout)
    sock.sendall(request)
    parts = []
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        parts.append(chunk)
    raw = b"".join(parts)
    if not raw:
        raise ValueError("сервер закрыл соединение без ответа")
    return parse_http_response(raw)


def http_post(sock, host_header, path, body, token, timeout):
    """POST тела JSON на путь через уже открытый туннель."""
    return _http_request(sock, "POST", host_header, path, body, token, timeout)


def http_get(sock, host_header, path, timeout):
    """Простой GET без тела (для режима проверки)."""
    return _http_request(sock, "GET", host_header, path, None, None, timeout)


def parse_http_response(raw):
    """Разобрать сырой HTTP-ответ: (статус, заголовки, тело).

    Заголовки приводятся к нижнему регистру. Тело определяется по
    Content-Length; при Transfer-Encoding: chunked — склеивается
    decode_chunked().
    """
    sep = raw.find(b"\r\n\r\n")
    if sep < 0:
        raise ValueError("ответ без завершённого блока заголовков")
    head = raw[:sep].decode("iso-8859-1")
    body = raw[sep + 4:]
    lines = head.split("\r\n")
    status_parts = lines[0].split(" ", 2)
    if len(status_parts) < 2 or not status_parts[0].upper().startswith("HTTP/"):
        raise ValueError("неизвестная строка статуса ответа")
    try:
        status = int(status_parts[1])
    except ValueError:
        raise ValueError("нечисловой код статуса ответа")
    headers = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers[name.strip().lower()] = value.strip()
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body = decode_chunked(body)
    elif "content-length" in headers:
        try:
            expected = int(headers["content-length"])
        except ValueError:
            raise ValueError("нечисловой Content-Length")
        if len(body) < expected:
            raise ValueError("тело короче Content-Length (%d < %d)"
                             % (len(body), expected))
        body = body[:expected]
    return status, headers, body


def decode_chunked(body):
    """Склеить тело из chunked-кодирования (RFC 7230, размер в HEX)."""
    out = []
    pos = 0
    while True:
        line_end = body.find(b"\r\n", pos)
        if line_end < 0:
            raise ValueError("битое chunked-кодирование: нет размера куска")
        size_text = body[pos:line_end].split(b";")[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            raise ValueError("битое chunked-кодирование: размер не HEX")
        pos = line_end + 2
        if size == 0:
            break  # последний кусок; трейлер после него игнорируем
        if pos + size > len(body):
            raise ValueError("битое chunked-кодирование: обрезанный кусок")
        out.append(body[pos:pos + size])
        pos += size
        if body[pos:pos + 2] != b"\r\n":
            raise ValueError("битое chunked-кодирование: нет CRLF после куска")
        pos += 2
    return b"".join(out)


# ---------------------------------------------------------------------------
# Пересылка JSON-RPC
# ---------------------------------------------------------------------------

def _request_jsonrpc(body):
    """Один цикл «туннель + POST»; возвращает (статус, заголовки, тело)."""
    conf = _CONFIG
    sock = socks_connect(conf["socks"], conf["host"], conf["port"],
                         conf["timeout"])
    try:
        host_header = conf["host"]
        if conf["port"] != 80:
            host_header = "%s:%d" % (conf["host"], conf["port"])
        return http_post(sock, host_header, conf["path"], body,
                         conf["token"], conf["timeout"])
    finally:
        try:
            sock.close()
        except OSError:
            pass


def forward(req):
    """Переслать один JSON-RPC-запрос (dict) на сервер «Картечи».

    Возвращает строку для stdout — тело ответа сервера при 200, JSON-RPC
    ошибку при 401/403/429/5xx и при сбоях сети — либо None, если выводить
    нечего (уведомление, на которое сервер ответил 202). Наружу исключений
    не бросает: цикл stdio обязан продолжать работу после любой ошибки.
    """
    request_id = req.get("id")
    body = json.dumps(req, ensure_ascii=False)
    try:
        status, _headers, resp_body = _request_jsonrpc(body)
    except Exception as exc:  # сеть, таймаут, разбор ответа
        log_err("сбой запроса: %s" % _short(exc))
        return rpc_error(request_id, "ошибка связи с сервером: %s"
                         % _short(exc))
    if status == 202:
        # Уведомление принято, ответа не будет.
        return None
    text = resp_body.decode("utf-8", "replace").strip()
    if status == 200:
        if not text:
            return rpc_error(request_id, "сервер вернул пустой ответ")
        return text
    if status in (401, 403):
        return rpc_error(request_id,
                         "токен не принят: проверьте ключ или срок подписки "
                         "(HTTP %d)" % status)
    if status == 429:
        return rpc_error(request_id, "превышен лимит запросов, повторите позже")
    return rpc_error(request_id, "сервер вернул HTTP %d: %s"
                     % (status, text[:200]))


# ---------------------------------------------------------------------------
# Режим проверки и главный цикл
# ---------------------------------------------------------------------------

def run_check():
    """--check: три построчные проверки без чтения stdin; код выхода 0/1."""
    conf = _CONFIG
    all_ok = True

    # 1) SOCKS5-прокси живой: TCP + минимальное рукопожатие.
    try:
        proxy_host, proxy_port = split_host_port(conf["socks"], 9050)
        probe = socket.create_connection((proxy_host, proxy_port),
                                         timeout=conf["timeout"])
        try:
            probe.settimeout(conf["timeout"])
            probe.sendall(b"\x05\x01\x00")
            reply = _recv_exact(probe, 2)
        finally:
            probe.close()
        if reply != b"\x05\x00":
            raise ConnectionError("прокси ответил %s" % reply.hex())
        name = conf.get("socks_name")
        print("SOCKS5: доступен" + (" (%s, %s)" % (name, conf["socks"]) if name else ""))
    except Exception as exc:
        all_ok = False
        print("SOCKS5: недоступен (%s) — откройте Tor Browser или запустите Tor-демон"
              % _short(exc))

    # 2) Сервер: простой GET без токена на тот же хост.
    try:
        sock = socks_connect(conf["socks"], conf["host"], conf["port"],
                             conf["timeout"])
        try:
            status, _headers, _body = http_get(
                sock, conf["host"], "/api/v1/pricing", conf["timeout"])
        finally:
            sock.close()
        if status == 200:
            print("Сервер: отвечает (200)")
        else:
            all_ok = False
            print("Сервер: не отвечает (HTTP %d)" % status)
    except Exception as exc:
        all_ok = False
        print("Сервер: не отвечает (%s)" % _short(exc))

    # 3) Токен: initialize к MCP-эндпоинту.
    try:
        init = json.dumps({"jsonrpc": "2.0", "id": "kartech-check",
                           "method": "initialize", "params": {}})
        sock = socks_connect(conf["socks"], conf["host"], conf["port"],
                             conf["timeout"])
        try:
            status, _headers, _body = http_post(
                sock, conf["host"], conf["path"], init,
                conf["token"], conf["timeout"])
        finally:
            sock.close()
        if status == 200:
            print("Токен: принят (200)")
        else:
            all_ok = False
            print("Токен: не принят (HTTP %d)" % status)
    except Exception as exc:
        all_ok = False
        print("Токен: не принят (%s)" % _short(exc))

    return 0 if all_ok else 1


def main():
    parser = argparse.ArgumentParser(
        description="Локальный MCP-коннектор к «Картечи» "
                    "(stdio -> Tor SOCKS5 -> onion).")
    parser.add_argument("--url",
                        default=os.environ.get("KARTECH_URL") or DEFAULT_URL,
                        help="адрес MCP-эндпоинта")
    parser.add_argument("--socks",
                        default=os.environ.get("KARTECH_SOCKS"),
                        help="адрес SOCKS5-прокси Tor (по умолчанию: автоопределение — "
                             "Tor-демон 9050, затем Tor Browser 9150)")
    parser.add_argument("--timeout",
                        default=os.environ.get("KARTECH_TIMEOUT")
                        or DEFAULT_TIMEOUT,
                        help="таймаут на запрос, секунд")
    parser.add_argument("--token-file",
                        default=os.environ.get("KARTECH_TOKEN_FILE"),
                        help="путь к файлу с токеном")
    parser.add_argument("--check", action="store_true",
                        help="проверить связь и токен, не читать stdin")
    args = parser.parse_args()

    try:
        timeout = float(args.timeout)
    except (TypeError, ValueError):
        log_err("KARTECH_TIMEOUT/--timeout: нужно число секунд")
        return 2
    if timeout <= 0:
        log_err("KARTECH_TIMEOUT/--timeout: должно быть больше нуля")
        return 2

    token = load_token(args.token_file)
    if token is None:
        return 2

    socks = (args.socks or "").strip()
    socks_name = None
    if not socks:
        socks, socks_name = detect_socks(timeout)
        if not socks:
            log_err("Tor не найден (127.0.0.1:9050 и 127.0.0.1:9150 молчат): "
                    "откройте Tor Browser или запустите Tor-демон и повторите")
            return 2
    else:
        socks_name = dict(SOCKS_CANDIDATES).get(socks)
    try:
        configure(args.url, socks, token, timeout)
    except ValueError as exc:
        log_err("конфигурация: %s" % _short(exc))
        return 2
    _CONFIG["socks_name"] = socks_name

    if args.check:
        return run_check()

    # Режим сервера stdio: канал всегда UTF-8 с LF. На Windows без этого
    # потокам достаётся кодовая страница консоли (cp1251/cp866) — ответы с
    # кириллицей падали бы с UnicodeEncodeError, а текстовый режим писал бы CRLF.
    # Для --check кодировку не трогаем: там вывод идёт в консоль.
    for _stream in (sys.stdin, sys.stdout):
        try:
            _stream.reconfigure(encoding="utf-8", errors="strict", newline="\n")
        except (AttributeError, ValueError, OSError):
            pass

    # Главный цикл stdio: строка JSON-RPC -> ответ одной строкой в stdout.
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            # Содержимое строки в stderr не дублируем: там может быть что угодно.
            log_err("stdin: строка пропущена — не JSON")
            continue
        if not isinstance(req, dict):
            log_err("stdin: строка пропущена — не JSON-RPC объект")
            continue
        out = forward(req)
        if out is None:
            continue
        try:
            sys.stdout.write(out + "\n")
            sys.stdout.flush()
        except BrokenPipeError:
            break
    return 0


if __name__ == "__main__":
    sys.exit(main())
