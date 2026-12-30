# -*- coding: utf-8 -*-
"""window_detect.py — детектор периодических окон цели (урок «ГТА»: окно 03:02Z).

Парсит attempts/hits-логи брута (или любой CSV-подобный лог с ISO-timestamp),
кластеризует аномальные события по времени суток и находит повторяющиеся окна.

CLI: python3 window_detect.py file.log [--event "!HIT|-> 200"] [--window 30]
Выход: JSON {windows: [{hh:mm, count, days}], verdict}
"""
from __future__ import annotations
import argparse, json, re, sys
from collections import defaultdict

TS_RE = re.compile(r"(20\d\d-\d\d-\d\d)T(\d\d):(\d\d):(\d\d)")
EVENT_RE = re.compile(r"!!HIT|-> 200|\[200\]|ПОПАДАНИЕ")


def analyze(path: str, window_sec: int = 30, event_re=None) -> dict:
    event_re = event_re or EVENT_RE
    by_slot: dict[str, set[str]] = defaultdict(set)  # "HH:MM-slot" -> {dates}
    for line in open(path, encoding="utf-8", errors="ignore"):
        if not event_re.search(line):
            continue
        m = TS_RE.search(line)
        if not m:
            continue
        date, hh, mm, ss = m.groups()
        slot = int(ss) // window_sec * window_sec
        by_slot[f"{hh}:{mm}:{slot:02d}"].add(date)
    windows = sorted(
        ({"slot": k, "days": len(v), "dates": sorted(v)}
         for k, v in by_slot.items() if len(v) >= 2),
        key=lambda w: -w["days"])
    recurring = [w for w in windows if w["days"] >= 2]
    return {"file": path, "window_sec": window_sec,
            "windows": windows[:10],
            "verdict": ("PERIODIC WINDOW FOUND — ставь window-strike на "
                        f"{recurring[0]['slot']}" if recurring
                        else "повторяющихся окон не найдено (нужно ≥2 дат)")}


if __name__ == "__main__":
    import os
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--window", type=int, default=30)
    ap.add_argument("--event", default=None)
    a = ap.parse_args()
    # путь жёстко ограничен findings/ — клиент не может читать произвольные
    # файлы платформы (ключи, заказы, аудит). .artefacts/ закрыт: там лежат
    # журналы подписчиков с license_id, и регулярка клиента превращала
    # инструмент в оракул по ним.
    base = os.path.basename(a.file)
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = None
    cand = os.path.join(here, "findings", base)
    if os.path.isfile(cand) and re.fullmatch(r"[A-Za-z0-9._-]{1,120}", base):
        path = cand
    if not path:
        print(json.dumps({"ok": False,
                          "note": "файл должен лежать в findings/ и содержать "
                                  "только буквы, цифры, точку, дефис; загрузка "
                                  "своих логов через MCP не поддерживается"},
                         ensure_ascii=False))
        raise SystemExit(0)
    # ReDoS: ограничить длину и сложность регулярки клиента
    event_re = None
    if a.event:
        if len(a.event) > 120:
            print(json.dumps({"ok": False, "note": "event слишком длинный (макс 120)"},
                             ensure_ascii=False))
            raise SystemExit(0)
        try:
            event_re = re.compile(a.event)
        except re.error as e:
            print(json.dumps({"ok": False, "note": f"битая регулярка: {e}"},
                             ensure_ascii=False))
            raise SystemExit(0)
    window = max(5, min(a.window, 3600))
    print(json.dumps(analyze(path, window, event_re), ensure_ascii=False, indent=1))
