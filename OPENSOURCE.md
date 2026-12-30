# Open-core scope

This repository is produced from the private product repository by `tools/opensource_export.py`
(fresh history, no deployment identifiers). It contains the **platform**:

- MCP gateway (`mcp_http_bridge.py`): tier licences, owner route, rate limits, audit
- MCP server (`mcp_server.py`) with argument whitelists and the PDP gate
- Policy engine (`policy_engine.py`, `net_policy.py`, `self_guard.py`)
- Consent registry (`targets_store.py`) and store (`store.py`)
- Explicit egress (`egress_config.py`, `kartech_cli.py`)
- Scheduling of passive re-checks (`schedule_core.py`)
- Passive / BB reconnaissance (`core.py`, `tools/recon_*`, `tools/m9_*`, `tools/m10_*`)
- CVE analytics (`tools/cve_db.py`, `tools/cve_intel.py`, `tools/exploit_match.py`)
- Reporting (`report_formats.py`, `scan_report`, `build_report`)
- Navigation prompts (`mcp_prompts.py`), tier profiles (`mcp/profiles/`)
- Licensing primitives (`tools/license_keys.py`, `tools/ed25519.py`)

**Not included** (closed modules of the commercial product): brute-force campaigns and fleet
management, the C2 tenant layer, implants and evidence collection, lab simulators, «Flash»,
stalking sensors, the CVE-check framework with exploit modules, payments/partners/support contour,
desktop GUI, deployment artefacts.

If you need those, they are available commercially; this repository will never contain them.

## Release procedure

1. Make changes in the private repository; keep `tools/opensource_export.py` allow-list in sync.
2. `python3 tools/opensource_export.py --check` — zero residual identifiers, all modules import,
   curated tests pass.
3. Copy `dist-opensource/kartech/` into a fresh clone of the public repository (single commit per
   release), push. Never merge private history into the public repository.
