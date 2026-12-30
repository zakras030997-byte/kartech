# Container: MCP gateway (open core)

Isolated image with the bridge + stdio worker + tools. Root filesystem is read-only; state lives
in the `kartech-data` volume (`/data`), secrets are mounted read-only.

```bash
cd containers/kartech
cp kartech.env.example kartech.env          # KARTECH_LISTEN / KARTECH_PORT / RPC timeouts
mkdir -p secrets/keys                        # license_pk.hex (+ revoke.json) only — never a private key
echo "$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')" > secrets/owner.token
sudo chown 10001:10001 secrets/owner.token && sudo chmod 400 secrets/owner.token   # the bridge runs as uid 10001
docker compose build
docker compose build --build-arg KARTECH_BASE=python:3.13-slim-bookworm   # if Docker Hub is unreachable
docker compose up -d
curl -s http://127.0.0.1:9090/health
```

- **Owner route** (`secrets/owner.token`): full access for the operator outside tier licences;
  `KARTECH_OWNER_MODE` sets the PDP mode of the operator (default `combat`). Without the file the
  gateway serves licence holders only.
- **Licences:** `tools/license_keys.py` issues Ed25519-signed licence files; the gateway verifies
  them with `license_pk.hex`. Tenants are identified by the licence.
- **HTTP-MCP:** `POST /mcp` with `Authorization: Bearer <licence-or-owner-token>`; `GET /health`.
  TLS is not terminated here — put the gateway behind a reverse proxy or a private network.
- **Billing contour is not part of this build**: its REST routes answer
  `404 billing disabled in this build`.
- **CVE-check framework is not part of this build**: the `shotgun_check` tool is not exposed.

Environment: `KARTECH_HOME=/data`, `KARTECH_PRIVATE_TOOLS` (no effect in this build),
`KARTECH_SCHEDULE=1` to enable scheduled passive re-checks, `KARTECH_RPC_*` worker pool settings.
