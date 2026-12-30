# Kartech — open core

**English.** Kartech is a policy-gated MCP platform for **authorized** security testing: passive and
bug-bounty reconnaissance, CVE triage (NVD / CISA KEV / OSV / InternetDB), consent-based target
registry, audit trail, explicit egress control and reporting — exposed to AI agents through the
Model Context Protocol. Every call passes a Policy Decision Point (PDP) *before* any packet leaves
the host. This repository is the **open core** under AGPL-3.0. The commercial product adds closed
modules on top of it; they are not part of this repository.

**Русский.** «Картечь» — платформа с политикой доступа для **авторизованного** тестирования на
проникновение и баг-баунти: пассивная разведка, приоритизация CVE, реестр целей с согласием,
аудит, явный контроль сетевого выхода и отчёты — всё через MCP для ИИ-агентов. Каждый вызов
проходит через движок политики (PDP) **до** обращения к цели. Это открытое ядро под AGPL-3.0;
коммерческие закрытые модули в него не входят.

## Принципы

- **Fail-closed.** Нет согласия на цель — нет запросов к цели. Неизвестный режим — отказ.
  Любая ошибка движка политики — отказ, а не «разрешить».
- **Согласие — это данные, а не галочка.** Цель вносится в реестр с основанием (`bb` — программа,
  `own` — свой актив, `client` — договор) и сроком; публичная сеть без основания отклоняется.
- **Каждый вызов в аудите:** кто, какой инструмент, какая цель, решение PDP, длительность.
- **Явный сетевой выход.** Нет скрытых маршрутов: нет `egress.json` — прямой выход; выбранный
  маршрут не настроен — ошибка, без тихого переключения на прямой.
- **Приватный контур отделён.** Брут, флот, C2-слой, импланты, симуляторы, платёжный и партнёрский
  контуры в открытую сборку не входят (см. `OPENSOURCE.md`).

## Что внутри (22 инструмента MCP)

| Слой | Инструменты |
|---|---|
| Навигация | `guide` — ориентация, карта инструментов, сценарии по режимам |
| Пассивная разведка | `recon_subdomains`, `recon_wayback`, `recon_assets`, `recon_internetdb`, `recon_oas`, `recon_sourcemaps` |
| Проверка (тариф bb+) | `probe_http`, `vuln_scan` (InternetDB + header-probe, DNS-pin цели) |
| CVE-аналитика | `cve_lookup`, `cve_intel`, `exploit_match` |
| Отчёты | `scan_report`, `build_report` (md / csv / html / json) |
| Регулярные проверки | `schedule_add`, `schedule_list`, `schedule_remove`, `schedule_results`, `window_detect` |
| Допуск целей | `scope_create`, `scope_add_target`, `scope_status` |

Режимы (Passive → BB → Own → Combat) задают, что разрешено; тарифные профили в `mcp/profiles/`.

## Быстрый старт

```bash
# stdio-MCP (пульт): полный список инструментов
python3 mcp_server.py

# HTTP-MCP шлюз с лицензиями тарифов и owner-маршрутом
cd containers/kartech && cp kartech.env.example kartech.env   #_listen/port, ключи, токены
docker compose build && docker compose up -d                  # http://<host>:9090/mcp

# CLI реестра целей: добавить цель с основанием и сроком
python3 kartech_cli.py targets add 203.0.113.5 --purpose bb --program my-program --consent --expires 2030-01-01
python3 kartech_cli.py egress list
```

Хранилище — `$KARTECH_HOME` (или `~/Library/Application Support/Kartech` на macOS). Тесты:
`bash scripts/check.sh` (только стандартная библиотека Python 3.11+).

## Архитектура

```
agent ──MCP──▶ mcp_http_bridge (лицензии, тарифы, owner-маршрут, аудит)
                    │  stdio JSON-RPC
                    ▼
               mcp_server (whitelist аргументов, PDP: policy_engine + self_guard + targets_store)
                    │  subprocess
                    ▼
                 core.py ──▶ tools/ (recon_*, cve_*, window_detect) ──▶ отчёты, findings/
```

- `policy_engine.py` — PDP: режим × инструмент × цель; `net_policy.py` — DNS-pin (проверяется
  каждый IP, а не только имя); `self_guard.py` — запрет своих и служебных адресов (всегда).
- `targets_store.py` — реестр целей с согласием, сроком и аудитом изменений.
- `egress_config.py` — именованные маршруты выхода (direct / socks5 / http_proxy / ssh_hop).
- `audit_sink.py` — единый журнал решений и действий с редакцией секретов.
- `mcp_prompts.py` — навигационные промпты и описания инструментов.

## Лицензия

AGPL-3.0 (`LICENSE`). Использование — только в отношении систем, на тестирование которых у вас есть
письменное разрешение (см. `SECURITY.md`).
