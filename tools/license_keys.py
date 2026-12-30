# -*- coding: utf-8 -*-
"""license_keys.py — Ed25519-лицензии подписки «Картечь» (R1 ТЗ-API-MCP).

Приватный ключ ТОЛЬКО на Mac (keys/). В WS передаются public key + revoke-list.
Zero deps (ed25519.py self-contained).

CLI:
  python3 license_keys.py keygen
  python3 license_keys.py make --plan bb --demo --ttl 7 --contact tg:123
  python3 license_keys.py make --plan combat --ttl 30 --contact tg:123
  python3 license_keys.py verify <license.json>
  python3 license_keys.py revoke <license_id>
  python3 license_keys.py list
"""
from __future__ import annotations
import argparse
import datetime
import json
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ed25519

ROOT = os.path.dirname(os.path.abspath(__file__))
KEYDIR = os.environ.get("KARTECH_KEYS_DIR", os.path.join(ROOT, "..", "keys"))
REGISTRY = os.path.join(KEYDIR, "license_registry.jsonl")
REVOKE = os.path.join(KEYDIR, "revoke.json")

PLAN_MODE = {"passive": "passive", "bb": "bb", "combat": "combat"}
PLAN_LIMITS = {
    "passive": {"rate_per_min": 20, "daily_quota": 100, "max_targets": 1},
    "bb": {"rate_per_min": 60, "daily_quota": 1000, "max_targets": 10},
    "combat": {"rate_per_min": 60, "daily_quota": 5000, "max_targets": 50},
}
DEMO_LIMITS = {"rate_per_min": 20, "daily_quota": 100, "max_targets": 2}


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _iso(dt):
    return dt.isoformat(timespec="seconds").replace("+00:00", "Z")


def _canonical(d):
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _load_sk():
    p = os.path.join(KEYDIR, "license_sk.hex")
    if not os.path.exists(p):
        raise SystemExit("нет приватного ключа — сначала keygen (только на Mac)")
    return bytes.fromhex(open(p).read().strip())


def _load_pk():
    p = os.path.join(KEYDIR, "license_pk.hex")
    if not os.path.exists(p):
        raise SystemExit("нет публичного ключа — сначала keygen")
    return bytes.fromhex(open(p).read().strip())


def keygen():
    os.makedirs(KEYDIR, exist_ok=True)
    skp = os.path.join(KEYDIR, "license_sk.hex")
    pkp = os.path.join(KEYDIR, "license_pk.hex")
    if os.path.exists(skp):
        raise SystemExit("ключ уже существует — не перезаписываем")
    sk = secrets.token_bytes(32)
    pk = ed25519.publickey(sk)
    open(skp, "w").write(sk.hex())
    os.chmod(skp, 0o600)
    open(pkp, "w").write(pk.hex())
    print("keygen OK; pk =", pk.hex())


def _registry():
    if not os.path.exists(REGISTRY):
        return []
    return [json.loads(l) for l in open(REGISTRY) if l.strip()]


def _revoke():
    if not os.path.exists(REVOKE):
        return []
    return json.load(open(REVOKE))


def make(plan, demo, ttl, contact, anchor=None, team_id=None, seat=None,
         seats_total=None):
    """Подписать лицензию. team_id/seat/seats_total — для командного заказа:
    все места несут один team_id (по нему шлюз сверяет доступ к общему списку
    целей)."""
    if plan not in PLAN_MODE:
        raise SystemExit("plan должен быть passive|bb|combat")
    if demo and plan == "combat":
        raise SystemExit("combat не выдаётся в демо (только по контракту)")
    # анти-абьюз: один живой демо-ключ на контакт
    now = _now()
    base = anchor or now  # якорь срока: момент оплаты (ТЗ ч.2 §5)
    for r in _registry():
        if r.get("contact_id") == contact and r.get("demo"):
            exp = datetime.datetime.fromisoformat(r["expires_at"].replace("Z", "+00:00"))
            if exp > now and r["license_id"] not in _revoke():
                raise SystemExit("у контакта уже живой демо-ключ (один на контакт)")
    lic = {
        "license_id": "kt-" + secrets.token_hex(6),
        "plan": plan,
        "demo": bool(demo),
        "mode": PLAN_MODE[plan],
        "contact_id": contact,
        "issued_at": _iso(base),
        "expires_at": _iso(base + datetime.timedelta(days=ttl)),
        "limits": DEMO_LIMITS if demo else PLAN_LIMITS[plan],
    }
    if team_id:
        n_seats = max(1, int(seats_total or 1))
        lic["team_id"] = team_id
        lic["seat"] = int(seat or 1)
        lic["seats_total"] = n_seats
        if n_seats > 1:
            # общая квота команды = квота тарифа × число мест (счётчик один
            # на team_id — его ведёт шлюз); число целей остаётся общим
            lic["limits"] = dict(lic["limits"])
            for k in ("rate_per_min", "daily_quota"):
                if k in lic["limits"]:
                    lic["limits"][k] = int(lic["limits"][k]) * n_seats
    sk = _load_sk()
    pk = ed25519.publickey(sk)
    lic["sig"] = ed25519.signature(_canonical(lic), sk, pk).hex()
    reg = {k: lic[k] for k in ("license_id", "plan", "demo", "contact_id", "expires_at")}
    if team_id:
        reg["team_id"] = team_id
        reg["seat"] = lic["seat"]
    with open(REGISTRY, "a") as fh:
        fh.write(json.dumps(reg) + "\n")
    return lic


def verify(lic, pubkey_hex=None, revoke=None):
    pk = bytes.fromhex(pubkey_hex) if pubkey_hex else _load_pk()
    rev = revoke if revoke is not None else _revoke()
    if not isinstance(lic, dict):
        return False, "not-dict"
    if lic.get("license_id") in rev:
        return False, "revoked"
    sig = lic.get("sig")
    if not sig:
        return False, "no-sig"
    body = {k: v for k, v in lic.items() if k != "sig"}
    try:
        ok = ed25519.checkvalid(bytes.fromhex(sig), _canonical(body), pk)
    except Exception:
        return False, "bad-sig"
    if not ok:
        return False, "invalid-signature"
    exp = datetime.datetime.fromisoformat(lic["expires_at"].replace("Z", "+00:00"))
    if exp <= _now():
        return False, "expired"
    if lic.get("mode") != PLAN_MODE.get(lic.get("plan")):
        return False, "mode-plan-mismatch"
    return True, "ok"


def revoke(license_id):
    rev = _revoke()
    if license_id not in rev:
        rev.append(license_id)
        json.dump(rev, open(REVOKE, "w"))
    print("revoked:", license_id)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen")
    m = sub.add_parser("make")
    m.add_argument("--plan", required=True)
    m.add_argument("--demo", action="store_true")
    m.add_argument("--ttl", type=int, required=True)
    m.add_argument("--contact", required=True)
    m.add_argument("--out")
    v = sub.add_parser("verify")
    v.add_argument("file")
    r = sub.add_parser("revoke")
    r.add_argument("license_id")
    sub.add_parser("list")
    a = ap.parse_args()
    if a.cmd == "keygen":
        keygen()
    elif a.cmd == "make":
        lic = make(a.plan, a.demo, a.ttl, a.contact)
        out = a.out or f"license_{lic['license_id']}.json"
        json.dump(lic, open(out, "w"), indent=2)
        print(json.dumps(lic, indent=2))
        print("saved:", out)
    elif a.cmd == "verify":
        lic = json.load(open(a.file))
        ok, reason = verify(lic)
        print("VERIFY:", ok, reason)
    elif a.cmd == "revoke":
        revoke(a.license_id)
    elif a.cmd == "list":
        for r in _registry():
            print(r)


if __name__ == "__main__":
    main()
