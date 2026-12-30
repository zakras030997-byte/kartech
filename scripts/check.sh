#!/usr/bin/env bash
# Единая проверка «Картечи» (этап 0 спецификации).
# Запуск из любого каталога: bash scripts/check.sh
# Код возврата 0 — всё зелёное; ненулевой — есть ошибки/провалы.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1
ROOT="$(pwd)"
FAIL=0
LOGDIR="$(mktemp -d "${TMPDIR:-/tmp}/kartech-check.XXXXXX")"
TEST_HOME="$(mktemp -d "${TMPDIR:-/tmp}/kartech-home.XXXXXX")"
trap 'rm -rf "$LOGDIR" "$TEST_HOME"' EXIT

echo "== [1/6] compileall =="
if python3 - <<'PY'
import compileall
import os
import re
import sys

root = os.getcwd()
rx = re.compile(r"(^|/)(dist|build|devtools|\.venv|__pycache__)(/|$)")
ok = True
for name in sorted(os.listdir(root)):
    path = os.path.join(root, name)
    if os.path.isfile(path) and name.endswith(".py"):
        ok = bool(compileall.compile_file(path, quiet=1)) and ok
for sub in ("tests", "tools", "scripts", "onion_probe", "mcp"):
    path = os.path.join(root, sub)
    if os.path.isdir(path):
        ok = bool(compileall.compile_dir(path, quiet=1, rx=rx)) and ok
sys.exit(0 if ok else 1)
PY
then
  echo "OK: синтаксис"
else
  echo "FAIL: compileall"
  FAIL=1
fi

echo "== [2/6] unittest (tests/) =="
KARTECH_HOME="$TEST_HOME" python3 -m unittest discover -s tests -p 'test_*.py' >"$LOGDIR/tests.log" 2>&1
RC=$?
grep -E '^(Ran |OK|FAILED|ERROR|FAIL:)' "$LOGDIR/tests.log" | tail -20
if [ "$RC" -ne 0 ]; then
  echo "FAIL: unittest tests (код $RC); последние строки:"
  tail -40 "$LOGDIR/tests.log"
  FAIL=1
else
  echo "OK: tests/"
fi

echo "== [3/6] unittest (корневые тесты) =="
KARTECH_HOME="$TEST_HOME" python3 -m unittest test_self_guard test_mcp_prompts >"$LOGDIR/root.log" 2>&1
RC=$?
grep -E '^(Ran |OK|FAILED|ERROR|FAIL:|ПРОВЕР|ПРОВАЛ)' "$LOGDIR/root.log" | tail -10
if [ "$RC" -ne 0 ]; then
  echo "FAIL: корневые тесты (код $RC); последние строки:"
  tail -30 "$LOGDIR/root.log"
  FAIL=1
else
  echo "OK: корневые тесты"
fi

echo "== [4/6] инвентаризация инструментов =="
if python3 scripts/inventory_tools.py --out "$LOGDIR/tools.json" --md "$LOGDIR/tools.md" --quiet; then
  echo "OK: инвентаризация построена"
else
  echo "FAIL: inventory_tools.py"
  FAIL=1
fi
if [ "${KARTECH_CHECK_INVENTORY_STRICT:-0}" = "1" ]; then
  if python3 scripts/inventory_tools.py --check --quiet; then
    echo "OK: реестр согласован"
  else
    echo "FAIL: расхождения реестра инструментов"
    FAIL=1
  fi
fi

echo "== [5/6] ruff (опционально) =="
if command -v ruff >/dev/null 2>&1; then
  if ruff check . >"$LOGDIR/ruff.log" 2>&1; then
    echo "OK: ruff"
  else
    echo "FAIL: ruff"
    tail -30 "$LOGDIR/ruff.log"
    FAIL=1
  fi
else
  echo "ПРОПУЩЕНО: ruff не установлен"
fi

echo "== [6/6] итог =="
if [ "$FAIL" -eq 0 ]; then
  echo "РЕЗУЛЬТАТ: OK"
  exit 0
fi
echo "РЕЗУЛЬТАТ: FAIL (см. вывод выше)"
exit 1
