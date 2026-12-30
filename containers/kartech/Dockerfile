# Базовый образ — параметр: по умолчанию python:3.12-slim (Docker Hub); при недоступности
# хаба собирайте на локальном зеркале или имеющемся образе, например:
#   docker compose build --build-arg KARTECH_BASE=python:3.13-slim-bookworm
#   (public.ecr.aws/docker/library/python:3.12-slim, mirror.gcr.io/library/python:3.12-slim)
# Директива `# syntax=` убрана: она тянет docker/dockerfile:1 из Docker Hub — на хостах с
# подменой registry-1.docker.io сборка падает по TLS, а встроенного фронтенда достаточно.
ARG KARTECH_BASE=python:3.12-slim
FROM ${KARTECH_BASE}
# «Картечь» — HTTP MCP-шлюз (mcp_http_bridge.py) в изолированном контейнере.
# Цель: Home-сервер (Linux amd64), агент-агенты владельца ходят на POST /mcp по Bearer-лицензии.
#
# Контекст сборки — КОРЕНЬ репозитория (docker-compose.yml: context ../..), поэтому COPY
# ниже берут файлы из корня. В образ попадают ТОЛЬКО явные файлы замыкания импортов
# mcp_http_bridge.py + mcp_server.py (+ tools/*.py, которые core.py запускает как скрипты).
# Без devtools/, findings/, .artefacts/, tests/, .git, __pycache__, keys/, GUI-модулей.
#
# Зависимости: только stdlib (проверено статическим обходом импортов: 0 внешних пакетов).
# Внешние binaries: curl (core.py, tools/recon_vuln_scan.py, tools/cve_db.py) — ставим ниже.
# ssh НЕ ставим: SSH-хопы (fleet/brute — приватные инструменты, WAW-хоп в recon_vuln_scan)
# в контейнере не нужны и не работают (ключей нет, BindInterface=en0 — macOS).
#
# Версия Python: минимальная по коду — 3.9 (tiers.py: `-> set[str]` без `from __future__ import
# annotations`; остальное — либо с __future__, либо без PEP 604/585 в runtime). Признаков 3.13
# нет (нет match/except*/tomllib/itertools.batched/typing.ReadOnly). Берём 3.12-slim.

# curl — рантайм-зависимость ядра; ca-certificates — в *-slim образах отсутствует, а urllib
# ходит по HTTPS (NVD/CISA KEV/OSV/InternetDB). openssh-client — приватный контур владельца
# (fleet/brute, evidence_build ходят на ноды по SSH); без него эти инструменты отвечают
# FileNotFoundError: 'ssh'. pip не используется.
RUN apt-get -o Acquire::ForceIPv4=true -o Acquire::Retries=2 update \
    && apt-get -o Acquire::ForceIPv4=true install -y --no-install-recommends curl ca-certificates openssh-client \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 10001 kartech \
 && useradd --uid 10001 --gid kartech --create-home --home-dir /home/kartech \
            --shell /usr/sbin/nologin kartech

# Изолированный безопасный профиль по умолчанию. KARTECH_PRIVATE_TOOLS / KARTECH_SCHEDULE
# дополнительно жёстко зафиксированы в docker-compose.yml (environment сильнее env_file).
#   KARTECH_HOME      — хранилище этапа 1 (store.py: targets/engagement/audit/decisions) на volume;
#                       без него store.py уходит в macOS-путь ~/Library/Application Support/Kartech.
#   KARTECH_C2_STATE  — иначе c2_tenant.py тоже берёт macOS-путь (нужен scope_*/schedule_*).
#   KARTECH_LISTEN    — 0.0.0.0 для bridge-сети; при network_mode: host переопределить в env_file
#                       на 127.0.0.1 или приватный адрес хоста (см. README).
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    KARTECH_HOME=/data \
    KARTECH_C2_STATE=/data/c2_tenants \
    KARTECH_LISTEN=0.0.0.0 \
    KARTECH_PORT=9090 \
    KARTECH_PRIVATE_TOOLS=0 \
    KARTECH_SCHEDULE=0

WORKDIR /app

# Код ядра и шлюза: root:root, read-only для процесса. Один слой COPY — при отсутствии любого
# файла сборка падает с понятной ошибкой.
COPY --chown=root:root \
    mcp_http_bridge.py \
    mcp_server.py \
    private_tools.py \
    mcp_prompts.py \
    core.py \
    policy_engine.py \
    net_policy.py \
    egress_config.py \
    kartech_cli.py \
    self_guard.py \
    store.py \
    targets_store.py \
    audit_sink.py \
    engagement.py \
    c2_config.py \
    c2_tenant.py \
    schedule_core.py \
    order_service.py \
    orders_db.py \
    partners.py \
    partner_calc.py \
    payment_events.py \
    pricing_admin.py \
    rates.py \
    support_tickets.py \
    wallet.py \
    qr_min.py \
    tiers.py \
    ledger_guard.py \
    report_formats.py \
    arsenal.py \
    atomic_write.py \
    collect_core.py \
    flash_core.py \
    stalking_core.py \
    /app/

# tools/: модули импортируемые (license_keys, ed25519) и скрипты, которые core.py запускает
# через subprocess (cve_*, recon_vuln_scan, exploit_match, window_detect, m9_*, m10_*),
# плюс справочник CPE→технологии. tools/kartech_link.py — КЛИЕНТСКИЙ коннектор, в образ не входит.
COPY --chown=root:root \
    tools/cve_intel.py \
    tools/cve_db.py \
    tools/recon_vuln_scan.py \
    tools/exploit_match.py \
    tools/window_detect.py \
    tools/m9_sourcemap.py \
    tools/m10_oas.py \
    tools/ed25519.py \
    tools/license_keys.py \
    tools/tech_map.json \
    /app/tools/

# Тарифные профили шлюза: фильтр tools/list и tools/call по плану лицензии (passive/bb/combat).
COPY --chown=root:root \
    mcp/profiles/passive.json \
    mcp/profiles/bb.json \
    mcp/profiles/combat.json \
    /app/mcp/profiles/

# Политика самозащиты (свои onion/IP/подсети/домены) — PDP+self_guard отклоняют вызовы по своим
# активам ещё до сети. Файл читается «рядом с модулем» (self_guard.py); отсутствует → дефолты
# DEFAULT_POLICY. Содержит список своих активов владельца → образ не публиковать наружу;
# при желании переопределяется монтированием поверх /app/self_guard_policy.json.
COPY --chown=root:root self_guard_policy.json /app/self_guard_policy.json

COPY --chown=root:root containers/kartech/entrypoint.sh /usr/local/bin/kartech-entrypoint.sh

# Legacy-пути, которые код считает жёстко от корня (/app/.artefacts — аудит/rate-limit/заказы,
# /app/findings — отчёты сканов и cve_db.sqlite), уводим символическими ссылками в volume /data:
# корень остаётся read-only, данные переживают пересборку. Скелет /data создаётся здесь, чтобы
# Docker при первом монтировании пустого named volume скопировал его с правильным владельцем.
# compileall = проверка синтаксиса всего скопированного кода под 3.12 на этапе сборки + быстрый старт.
RUN chmod 0755 /usr/local/bin/kartech-entrypoint.sh \
 && mkdir -p /data /app/keys \
 && mkdir -m 700 /data/.artefacts /data/findings /data/c2_tenants \
 && chown kartech:kartech /data /data/.artefacts /data/findings /data/c2_tenants /app/keys \
 && chmod 0700 /data \
 && ln -s /data/.artefacts /app/.artefacts \
 && ln -s /data/findings /app/findings \
 && python3 -m compileall -q /app

# /data — единственный write-путь (volume). /app/keys — точка монтирования для keys/
# (только license_pk.hex и revoke.json, read-only; приватный ключ — никогда).
VOLUME ["/data"]

# Профили программ BB: engagement.json хранилища ссылается на них по mac-пути
# (~/.config/bughunter/profiles/<program>.json); без файла профиля движок
# режима отвечает unknown и всё закрывается fail-closed. В образе — симлинк на /data/profiles
# (compose: secrets/profiles, read-only, только JSON профилей: без *_creds.json, *.token.json, *.jar).
# Директорию должен создать root — поэтому до USER kartech.
RUN mkdir -p ~/.config/bughunter /data/profiles \
    && ln -sfn /data/profiles ~/.config/bughunter/profiles \
    && chown -R kartech:kartech ~

USER kartech

# Порт шлюза (KARTECH_PORT). Мост слушает KARTECH_LISTEN:KARTECH_PORT (ThreadingHTTPServer).
EXPOSE 9090

# В мосте есть безопасный эндпоинт: GET /health → 200 {"ok": true, "service": "kartech-mcp-bridge"}
# без авторизации (mcp_http_bridge.py, do_GET). Опрашиваем его python-ом (curl внутри контейнера
# есть, но python не зависит от внешних binaries).
HEALTHCHECK --interval=60s --timeout=10s --start-period=20s --retries=3 \
  CMD python3 -c 'import json,os,urllib.request; h=os.environ.get("KARTECH_LISTEN","127.0.0.1"); h="127.0.0.1" if h in ("0.0.0.0","::","") else h; r=json.load(urllib.request.urlopen("http://%s:%s/health" % (h, os.environ.get("KARTECH_PORT","9090")), timeout=5)); raise SystemExit(0 if r.get("ok") else 1)' || exit 1

# Проверки при старте (запись в KARTECH_HOME, ключи/профили, права) → exec python3 mcp_http_bridge.py
ENTRYPOINT ["/usr/local/bin/kartech-entrypoint.sh"]
