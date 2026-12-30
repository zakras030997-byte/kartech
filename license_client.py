# -*- coding: utf-8 -*-
"""license_client.py — клиентская часть лицензии «Картечи» (rev 2.37).

Клиент НЕ решает, что доступно — решает сервер (/license/check).
Offline-верификация: ed25519 pubkey от сервера → проверка подписи кэша.
Подделка кэша → elite заблокирован (fail-closed).
"""
from __future__ import annotations
import datetime
import hashlib
import hmac as _hmac
import json
import os
import subprocess
import time
import urllib.request
import urllib.error

import tiers as T

# ВШИТЫЙ pubkey — НЕ из license.json (атакующий не может подменить)
LICENSE_PUBKEY_B64 = "3Ch82e0nWByyUGFE/mwOHN73wPhC/g5u1OkPsvCO7P4="

try:
    from ed25519_crypto import verify as _ed_verify
except ImportError:
    _ed_verify = None

STORE = os.path.expanduser("~/Library/Application Support/Kartech")
LICENSE_FILE = os.path.join(STORE, "license.json")
GRACE_PERIOD = 72 * 3600  # 72 часа офлайн-допуска
DEFAULT_SERVER = os.environ.get(
    "KARTECH_LICENSE_URL",
    "http://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion")  # onion MCP


def hardware_id() -> str:
    try:
        uuid = subprocess.run(
            ["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
            capture_output=True, text=True, timeout=10).stdout
        for line in uuid.splitlines():
            if "IOPlatformUUID" in line:
                mac_uuid = line.split('"')[-2]
                break
        else:
            mac_uuid = "unknown"
    except Exception:
        mac_uuid = "unknown"
    try:
        cpu = subprocess.run(
            ["sysctl", "-n", "machdep.cpu.brand_string"],
            capture_output=True, text=True, timeout=5).stdout.strip()
    except Exception:
        cpu = "unknown"
    return hashlib.sha256(
        (mac_uuid + cpu).encode()).hexdigest()[:32]


# ─── кэш ───────────────────────────────────────────────────────────────
def load_cached() -> dict | None:
    try:
        data = open(LICENSE_FILE, encoding="utf-8").read()
        lic = json.loads(data)
        # проверка chmod 600 (блокер 7)
        if os.stat(LICENSE_FILE).st_mode & 0o777 != 0o600:
            os.chmod(LICENSE_FILE, 0o600)
        return lic
    except (OSError, ValueError):
        return None


def save_cache(lic: dict):
    os.makedirs(STORE, exist_ok=True)
    json.dump(lic, open(LICENSE_FILE, "w", encoding="utf-8"), indent=1)
    os.chmod(LICENSE_FILE, 0o600)  # блокер 7


def _verify_cache_sig(lic: dict, feature: str) -> bool:
    """Проверить ed25519 подпись кэша ВШИТЫМ pubkey.
    Подмена pubkey/sig → False (fail-closed)."""
    sig = lic.get("sig", "")
    if not sig or _ed_verify is None:
        return False
    msg = f"{lic.get('key', '')}|{lic.get('hardware_id', '')}|" \
          f"{feature}|True|{lic.get('expires', 0)}"
    try:
        return _ed_verify(LICENSE_PUBKEY_B64, msg, sig)
    except Exception:
        return False


# ─── сервер ────────────────────────────────────────────────────────────
def _post(url: str, body: dict) -> dict:
    req = urllib.request.Request(
        url, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"})
    try:
        r = urllib.request.urlopen(req, timeout=15)
        return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read())
        except Exception:
            return {"ok": False, "error": f"HTTP {e.code}"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:120]}


def activate(key: str,
             server: str = DEFAULT_SERVER) -> dict:
    hw = hardware_id()
    res = _post(f"{server}/license/activate",
                {"key": key, "hardware_id": hw})
    if res.get("ok"):
        save_cache({"key": key, "tier": res["tier"],
                    "expires": res["expires"],
                    "features": res.get("features", []),
                    "sig": res.get("sig", ""),
                    "last_validated": time.time(),
                    "hardware_id": hw})
    return res


def validate(server: str = DEFAULT_SERVER) -> dict:
    cached = load_cached()
    if not cached:
        return {"ok": False, "tier": None,
                "error": "лицензия не активирована"}
    hw = hardware_id()
    res = _post(f"{server}/license/validate",
                {"key": cached["key"], "hardware_id": hw})
    if res.get("ok"):
        save_cache({**cached,
                    "last_validated": time.time(),
                    "tier": res["tier"],
                    "expires": res["expires"]})
        return res
    # сервер недоступен → офлайн-допуск
    age = time.time() - cached.get("last_validated", 0)
    if age < GRACE_PERIOD and res.get("error", "").startswith(
            ("HTTP", "connection", "timed")):
        return {"ok": True, "tier": cached["tier"],
                "expires": cached["expires"],
                "offline": True,
                "features": T.features_for(cached["tier"])}
    return {"ok": False, "tier": None, "error": res.get("error", "invalid")}


def has_feature(feature: str,
                server: str = DEFAULT_SERVER) -> bool:
    """Серверный гейт: /license/check → ok+sig. Кэш 72ч."""
    cached = load_cached()
    if not cached:
        return False
    hw = hardware_id()
    # сначала кэш (если свежий и подписан)
    age = time.time() - cached.get("last_validated", 0)
    if age < GRACE_PERIOD and _verify_cache_sig(cached, feature):
        return True
    # сервер
    res = _post(f"{server}/license/check",
                {"key": cached["key"], "hardware_id": hw,
                 "feature": feature})
    if res.get("ok") and res.get("sig"):
        save_cache({**cached,
                    "last_validated": time.time(),
                    "sig": res["sig"],
                    "expires": res.get("expires",
                                       cached.get("expires", 0)),
                    "hardware_id": hw})
        return True
    return False


def current_tier() -> str | None:
    cached = load_cached()
    return cached.get("tier") if cached else None


def deactivate(server: str = DEFAULT_SERVER) -> dict:
    cached = load_cached()
    if not cached:
        return {"ok": False, "error": "нет активной лицензии"}
    hw = hardware_id()
    res = _post(f"{server}/license/deactivate",
                {"key": cached["key"], "hardware_id": hw})
    if res.get("ok"):
        try:
            os.unlink(LICENSE_FILE)
        except OSError:
            pass
    return res


def days_left() -> int:
    cached = load_cached()
    if not cached:
        return 0
    exp = cached.get("expires", 0)
    return max(0, round((exp - time.time()) / 86400))


# ─── UI-only: показать/скрыть (НЕ для гейта) ─────────────────────────
def ui_features() -> set[str]:
    tier = current_tier()
    return T.features_for(tier) if tier else set()
