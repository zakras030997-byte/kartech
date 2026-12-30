#!/usr/bin/env python3
"""kev_backfill.py — поэтапное дозаполнение KEV-карточек живым NVD.

KEV-записи создаются только флагом (fetch_kev), поэтому cvss/description
у большинства пусты. Скрипт за прогон обрабатывает столько, сколько
укладывается в бюджет (--minutes), начиная с самых свежих dateAdded
(их эксплуатируют прямо сейчас). Прогресс сохраняется — следующий
прогон продолжает с места остановки. Вызывать из таймера cve-update.
"""
from __future__ import annotations
import argparse, json, os, sqlite3, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cve_db as C


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--minutes", type=int, default=8,
                    help="бюджет времени на прогон")
    a = ap.parse_args()
    deadline = time.time() + a.minutes * 60
    conn = sqlite3.connect(C.DB)
    rows = conn.execute(
        """SELECT id, COALESCE((SELECT epss FROM cve_cards cc2
             WHERE cc2.id = cve_cards.id), 0) AS epss
           FROM cve_cards
           WHERE kev=1 AND (cvss IS NULL OR description IS NULL
                            OR description='')
           ORDER BY epss DESC, id DESC""").fetchall()
    total = len(rows)
    done = 0
    print(f"KEV без полноты: {total}; бюджет {a.minutes} мин", flush=True)
    for (cid, _epss) in rows:
        if time.time() > deadline:
            break
        try:
            card = C._backfill_card(conn, cid)
            if card:
                done += 1
                print(f"  {cid}: cvss={card.get('cvss')} "
                      f"poc={card.get('poc')}", flush=True)
        except Exception as exc:
            print(f"  {cid}: skip ({type(exc).__name__})", flush=True)
        time.sleep(6)          # лимит NVD без ключа
    left = conn.execute(
        """SELECT COUNT(*) FROM cve_cards
           WHERE kev=1 AND (cvss IS NULL OR description IS NULL
                            OR description='')""").fetchone()[0]
    conn.close()
    print(f"итог прогона: дозаполнено {done}, осталось {left}", flush=True)


if __name__ == "__main__":
    main()
