# -*- coding: utf-8 -*-
"""tiers.py — единые тарифы «Картечи». Импортируется сервером и клиентом.

Клиент использует ТОЛЬКО для UI (показать/скрыть кнопку).
Гейт доступа — серверный (/license/check), не локальный.
"""

TIER_ORDER = ["recon", "operator", "commander", "elite"]

TIERS = {
    "recon": [
        "vuln_scan", "recon_internetdb", "recon_oas",
        "recon_sourcemaps", "recon_assets", "window_detect", "report_gen",
        "cve_intel",
    ],
    "operator": [
        # + всё из recon
        "shotgun_check", "onion_scan",
        "stalking_deploy", "stalking_status",
    ],
    "commander": [
        # + всё из operator
        "brute_status", "brute_control", "brute_land",
        "brute_strike", "brute_deploy", "brute_nodes",
        "c2_status", "fleet_control", "fleet_status",
        "stalking_stop",
    ],
    "elite": [
        # + всё из commander
        "sim_steal", "sim_defender",
        "flash_run", "flash_snaps",
        "evidence_build",
    ],
}


def features_for(tier: str) -> set[str]:
    """Полный набор функций тарифа (с наследованием вниз)."""
    idx = TIER_ORDER.index(tier) if tier in TIER_ORDER else -1
    if idx < 0:
        return set()
    out: set[str] = set()
    for i in range(idx + 1):
        out.update(TIERS[TIER_ORDER[i]])
    return out


def tier_allows(tier: str, feature: str) -> bool:
    return feature in features_for(tier)



# --- Legacy (license_server.py старого контура) --------------------------
# Используются только license_server.py и его тесты; подписочный контур
# берёт цены из pricing_admin.py, подтверждения — из order_service.py.
PRICING = {
    "recon":     {"monthly_usd": 79,   "xmr_atomic": None},
    "operator":  {"monthly_usd": 299,  "xmr_atomic": None},
    "commander": {"monthly_usd": 749,  "xmr_atomic": None},
    "elite":     {"monthly_usd": 1999, "xmr_atomic": None},
}
CONFIRMATIONS = {"recon": 2, "operator": 5, "commander": 10, "elite": 10}
