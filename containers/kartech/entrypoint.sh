#!/bin/bash
# kartech-entrypoint.sh — стартовые проверки контейнера «Картечь» перед запуском шлюза
# mcp_http_bridge.py. Работает от непривилегированного пользователя (uid 10001), корень
# ФС read-only: write-пути — только /data (volume) и /tmp (tmpfs).
#
# Политика проверок:
#   ОШИБКА (exit 1) — только то, без чего мост всё равно падает с нечитаемым traceback:
#     - KARTECH_HOME не задан / не существует / нет записи (store.py, engagement.py, core.py
#       пишут при импорте);
#     - /app/.artefacts или /app/findings (symlink в /data) недоступны на запись (мост делает
#       makedirs в main() без try/except);
#     - KARTECH_PORT не число (int() в мосте при импорте).
#   ПРЕДУПРЕЖДЕНИЕ, запуск продолжается — всё остальное: нет ключей/профилей, неверные права,
#     приватный ключ в контейнере, включённые приватные инструменты/планировщик. Мост сам
#     отвечает fail-closed: без keys/license_pk.hex каждый Bearer отклоняется.
#
# Что нужно мосту (по коду mcp_http_bridge.py, пути от корня кода /app):
#   keys/license_pk.hex      — публичный ключ Ed25519 (PK_FILE, _pubkey()) — ОБЯЗАТЕЛЕН для /mcp
#   keys/revoke.json         — список отзыва (REVOKE_FILE, _revoke()); нет файла → [] ; читается
#                               на каждый запрос — правка на хосте действует без рестарта
#   mcp/profiles/<plan>.json — passive|bb|combat: tools_allowed для tools/list и tools/call
#   self_guard_policy.json   — свои активы для PDP/self_guard; нет → DEFAULT_POLICY
#   .artefacts/  findings/   — аудит, rate_limit.json, заказы / отчёты сканов, cve_db.sqlite
#                               (symlink → /data/.artefacts, /data/findings)
#   $KARTECH_HOME (/data)    — хранилище этапа 1: targets.json, engagement.json, audit/, projects/
#
# Локальная проверка скрипта без контейнера и без запуска сервера:
#   KARTECH_APP_DIR=/tmp/kartech-test/app KARTECH_HOME=/tmp/kartech/data \
#     KARTECH_ENTRYPOINT_DRY_RUN=1 bash entrypoint.sh
set -euo pipefail

APP="${KARTECH_APP_DIR:-/app}"
HOME_DIR="${KARTECH_HOME:-}"
KEYS="$APP/keys"
PROFILES="$APP/mcp/profiles"
POLICY="$APP/self_guard_policy.json"
DRY_RUN="${KARTECH_ENTRYPOINT_DRY_RUN:-0}"

info() { printf '[kartech-entrypoint] %s\n' "$*"; }
warn() { printf '[kartech-entrypoint] ВНИМАНИЕ: %s\n' "$*" >&2; }
fail() { printf '[kartech-entrypoint] ОШИБКА: %s\n' "$*" >&2; exit 1; }
# права в виде 700/600 (python есть всегда; stat -c есть только в GNU)
mode_of() { python3 -c 'import os,sys; print(format(os.stat(sys.argv[1]).st_mode & 0o777, "o"))' "$1" 2>/dev/null || echo '?'; }
writable() { local d="$1"; ( : > "$d/.entrypoint-rw-test" ) 2>/dev/null && rm -f "$d/.entrypoint-rw-test"; }

# --- 1. KARTECH_HOME: хранилище этапа 1 ------------------------------------------------
if [ -z "$HOME_DIR" ]; then
  fail "KARTECH_HOME не задан (в образе /data). Без него store.py уйдёт в macOS-путь ~/Library/Application Support/Kartech и упадёт на read-only корне."
fi
if [ ! -d "$HOME_DIR" ]; then
  fail "KARTECH_HOME=$HOME_DIR не существует — volume не смонтирован (docker-compose.yml: kartech-data:/data)."
fi
if ! mkdir -p "$HOME_DIR/.artefacts" "$HOME_DIR/findings" "$HOME_DIR/c2_tenants" 2>/dev/null || ! writable "$HOME_DIR"; then
  fail "нет записи в KARTECH_HOME=$HOME_DIR. Владелец volume должен быть uid 10001 (пользователь kartech). Не создавайте volume заранее вручную — пусть compose при первом запуске скопирует скелет /data из образа; иначе chown 10001:10001 точку монтирования volume на хосте."
fi
# Права хранилища — 0o700 (store.py так делает для KARTECH_HOME и своих каталогов).
# Если мы владелец — приводим сами; иначе (чужой mount) — только предупреждаем.
if [ "$(mode_of "$HOME_DIR")" != "700" ]; then
  if chmod 700 "$HOME_DIR" 2>/dev/null; then info "KARTECH_HOME: права приведены к 700"; else warn "KARTECH_HOME имеет права $(mode_of "$HOME_DIR"), ожидается 700 (store.py выставит 0o700 при первом обращении)"; fi
fi
for sub in .artefacts findings c2_tenants; do
  if [ "$(mode_of "$HOME_DIR/$sub")" != "700" ]; then
    if chmod 700 "$HOME_DIR/$sub" 2>/dev/null; then info "$HOME_DIR/$sub: права приведены к 700"; else warn "$HOME_DIR/$sub имеет права $(mode_of "$HOME_DIR/$sub"), ожидается 700"; fi
  fi
done
# Файлы хранилища этапа 1 — 0o600 (targets.json, engagement.json, store.json, audit/*.jsonl).
# Legacy-каталоги .artefacts/findings/c2_tenants не проверяем: там пишут старые модули
# с обычным umask (кэш CVE, отчёты), store.py на своё ставит 0o600 сам.
insecure="$(python3 - "$HOME_DIR" <<'PY'
import os, sys
root = sys.argv[1]; skip = {".artefacts", "findings", "c2_tenants"}; bad = []
for dp, dn, fn in os.walk(root):
    rel = os.path.relpath(dp, root)
    if rel != "." and rel.split(os.sep)[0] in skip:
        dn[:] = []; continue
    if rel.count(os.sep) >= 1:          # глубина: корень и audit/ (projects/, legacy/ — файлы в них создаёт store.py с 0o600)
        dn[:] = []
    for f in fn:
        p = os.path.join(dp, f)
        try:
            if os.stat(p).st_mode & 0o077: bad.append(os.path.relpath(p, root))
        except OSError:
            pass
print(" ".join(bad))
PY
)"
if [ -n "$insecure" ]; then
  warn "в KARTECH_HOME файлы доступны группе/другим (ожидается 0o600): $insecure"
fi
info "KARTECH_HOME=$HOME_DIR доступен на запись (права 700)"

# --- 2. Legacy-пути кода: /app/.artefacts и /app/findings (symlink → /data) ---------------
for d in "$APP/.artefacts" "$APP/findings"; do
  if [ ! -d "$d" ]; then
    fail "$d отсутствует (в образе это symlink в /data; не удаляйте и не перемонтируйте поверх read-only каталогом)"
  fi
  if ! writable "$d"; then
    fail "нет записи в $d (→ $(readlink -f "$d" 2>/dev/null || echo '?')). Мост и ядро пишут туда аудит/отчёты при старте и упадут."
  fi
done
info "$APP/.artefacts и $APP/findings доступны на записи (→ $(readlink -f "$APP/.artefacts" 2>/dev/null || echo '?'))"

# --- 3. Ключи лицензий: только публичный ключ и список отзыва ---------------------------
# Приватный ключ подписи (license_sk.hex) в контейнере быть НЕ должно: лицензии выпускаются
# на Mac (tools/license_keys.py make) / на хабе. То же — токены ботов, watch-only кошельки.
if [ ! -s "$KEYS/license_pk.hex" ]; then
  warn "нет $KEYS/license_pk.hex — лицензии тарифов отклоняются; работает только owner-токен владельца (см. README, secrets/keys/)"
else
  info "публичный ключ лицензий на месте: $KEYS/license_pk.hex"
fi
[ -s "$KEYS/revoke.json" ] || info "нет $KEYS/revoke.json — список отзыва пуст (это нормально)"
if [ -e "$KEYS/license_sk.hex" ]; then
  warn "В КОНТЕЙНЕРЕ ЛЕЖИТ ПРИВАТНЫЙ КЛЮЧ $KEYS/license_sk.hex — уберите его: подпись лицензий только на Mac/хабе. Монтирование keys должно быть read-only и содержать лишь license_pk.hex (+ revoke.json)"
fi
for f in "$KEYS"/*; do
  [ -e "$f" ] || continue
  base="$(basename "$f")"
  case "$base" in
    license_pk.hex|revoke.json) ;;
    *) warn "в keys/ лишний файл '$base' — контейнеру не нужен (только license_pk.hex и revoke.json)" ;;
  esac
  if python3 -c 'import os,sys; sys.exit(0 if (os.stat(sys.argv[1]).st_mode & 0o022) else 1)' "$f"; then
    warn "keys/$base доступен на записи группе/другим ($(mode_of "$f")); достаточно 644 root:root (revoke.json меняет только владелец на хосте)"
  fi
done

# --- 4. Тарифные профили и политика самозащиты ------------------------------------------
for plan in passive bb combat; do
  [ -s "$PROFILES/$plan.json" ] || warn "нет профиля $PROFILES/$plan.json — лицензии плана '$plan' получат 403 'no profile'"
done
[ -s "$POLICY" ] || info "нет $POLICY — self_guard работает на DEFAULT_POLICY (свои активы не защищены)"

# --- 5. Окружение -----------------------------------------------------------------------
port="${KARTECH_PORT:-9090}"
case "$port" in
  ''|*[!0-9]*) fail "KARTECH_PORT='$port' не число — мост упадёт при импорте (int())" ;;
esac
listen="${KARTECH_LISTEN:-127.0.0.1}"
info "мост будет слушать ${listen}:${port}"
if [ "$listen" = "0.0.0.0" ]; then
  warn "KARTECH_LISTEN=0.0.0.0: при network_mode: host шлюз (включая публичный REST /api/v1/*: заказы, партнёры, поддержка) будет слышен на ВСЕХ интерфейсах хоста — поставьте 127.0.0.1 или приватный адрес. Для bridge-сети (вариант б) это норма — доступ ограничен публикацией порта"
fi
if [ "${KARTECH_PRIVATE_TOOLS:-0}" = "1" ]; then
  # плацдарм: приватный контур включён в воркерах; шлюз отдаёт его только owner-токену
  if [ -z "${KARTECH_OWNER_TOKEN_FILE:-}" ]; then
    warn "KARTECH_PRIVATE_TOOLS=1 без KARTECH_OWNER_TOKEN_FILE — приватный контур включён, но owner-маршрута нет: подписчикам он закрыт профилем, владельцу недоступен"
  else
    ot="$KARTECH_OWNER_TOKEN_FILE"
    if [ ! -s "$ot" ]; then
      warn "owner-токен не найден/пуст: $ot — плацдарм работает только для лицензий тарифов"
    elif ! head -c 1 "$ot" >/dev/null 2>&1; then
      # -s и stat работают даже без права чтения, а шлюз читает файл от uid 10001:
      # файл 0600 владельца-человека на хосте молча закрывает owner-маршрут (401 bad token)
      warn "owner-токен НЕ ЧИТАЕТСЯ пользователем $(id -un) (uid $(id -u)) — шлюз получит 401 bad token. Исправьте на хосте: sudo chown 10001:10001 secrets/owner.token && sudo chmod 400 secrets/owner.token"
    else
      om="$(mode_of "$ot")"
      case "$om" in
        600|400) info "owner-маршрут включён: полный доступ владельца вне тарифов (файл $om)" ;;
        *) warn "owner-токен доступен группе/другим ($om) — нужен 0600; шлюз продолжит работу, но исправьте права" ;;
      esac
      [ -n "${KARTECH_OWNER_TOKEN:-}" ] && warn "KARTECH_OWNER_TOKEN задан в env — токен виден в окружении процесса; предпочтителен файл 0600"
    fi
  fi
  info "KARTECH_OWNER_MODE=${KARTECH_OWNER_MODE:-combat} — режим PDP для owner-запросов"
else
  info "приватные инструменты выключены (KARTECH_PRIVATE_TOOLS=0)"
fi
if [ "${KARTECH_SCHEDULE:-0}" = "1" ]; then
  warn "KARTECH_SCHEDULE=1 — фоновый планировщик перепроверок ВКЛЮЧЁН; изолированный профиль предполагает 0"
else
  info "планировщик выключен (KARTECH_SCHEDULE=0)"
fi
if [ -n "${KARTECH_INTERNAL_TOKEN:-}" ]; then
  info "KARTECH_INTERNAL_TOKEN задан — /api/v1/internal/* и POST /api/v1/admin/revoke включены"
else
  info "KARTECH_INTERNAL_TOKEN не задан — internal-маршруты моста отвечают 403 (fail-closed)"
fi
[ -n "${KARTECH_HUB_URL:-}" ] && warn "KARTECH_HUB_URL задан — выдача free/demo лицензий пойдёт на хаб; для приватного контейнера владельца это не требуется"
for v in KARTECH_KEYS_DIR KARTECH_LEDGER_DIR KARTECH_TICKETS_DIR KARTECH_PRICING_FILE KARTECH_RATES_FILE KARTECH_PARTNERS_DB KARTECH_C2_STATE; do
  val="${!v:-}"
  if [ -n "$val" ] && [ "${val#/data}" = "$val" ]; then
    warn "$v=$val вне /data — на read-only корне запись туда невозможна"
  fi
done

# --- 6. Запуск ---------------------------------------------------------------------------
if [ "$DRY_RUN" = "1" ]; then
  info "KARTECH_ENTRYPOINT_DRY_RUN=1 — проверки выполнены, сервер не запускается"
  exit 0
fi
cd "$APP"
info "запуск mcp_http_bridge.py от $(id -un) (uid $(id -u))"
exec python3 "$APP/mcp_http_bridge.py"
