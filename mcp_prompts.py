# -*- coding: utf-8 -*-
"""Картечь — модуль ориентиров и правил для MCP-агентов.

Автономный модуль: только стандартная библиотека, без зависимостей от
mcp_server.py / mcp_http_bridge.py. Интеграцию в шлюз выполняет интегратор:
  - instructions()   → поле instructions ответа initialize;
  - prompts_list()   → ответ prompts/list;
  - prompt_get()     → ответ prompts/get;
  - tool_hints()     → дополнения к описаниям tools/list.

Тарифы и состав инструментов сверены с mcp/profiles/{passive,bb,combat}.json.
Инструменты вне подписки (приватные контуры платформы) здесь не упоминаются
как доступные и не должны попадать ни в один текст для агента.

Тексты описывают фактическое поведение сервера: боевая фаза только на combat
и только по цели из allowlist подписки; bb — check-only. C2-слой, импланты и
лаб-модули в продаже отсутствуют (профиль combat — 23 инструмента, bb — 14,
passive — 11; у bb добавлен отчёт по скану, у combat ещё и регулярные
перепроверки; guide есть во всех тарифах).
Цены здесь не приводятся (живой прайс — /api/v1/pricing и лендинг), чтобы
промты не расходились с ним.

Навигационный слой (29.12.2026): промты start_here, tool_map, bb_program,
combat_engagement, lab_own, notes_bridge, incident_stop — ориентация,
карта инструментов, сценарии по режимам, память и стоп-сигналы. Они
план-зависимые (passive — без активных шагов) и аудиторно-зависимые: флаг
owner=True (пульт владельца, PRIVATE_TOOLS) включает разделы о приватном
контуре, скиллах агента и заметках; подписчикам (HTTP-мост, owner=False) те же
промты идут без упоминания приватных инструментов. Те же тексты отдаёт
инструмент guide(topic=...) — для клиентов без prompts/get.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Тарифы
# ---------------------------------------------------------------------------

PLAN_RANK = {"passive": 0, "bb": 1, "combat": 2}

PLAN_TITLES = {
    "passive": "passive (бесплатная разведка)",
    "bb": "bb (bug bounty: скан и проверка находок)",
    "combat": "combat (свои активы: полный цикл, удар по allowlist)",
}

PLAN_TOOLS = {
    "passive": [
        "recon_internetdb", "recon_oas", "recon_sourcemaps",
        "cve_lookup", "exploit_match", "window_detect",
        "recon_subdomains", "recon_wayback", "cve_intel",
        "recon_assets", "guide",
    ],
    "bb": [
        "recon_internetdb", "recon_oas", "recon_sourcemaps",
        "cve_lookup", "exploit_match", "window_detect",
        "recon_subdomains", "recon_wayback",
        "recon_assets",
        "vuln_scan", "shotgun_check", "cve_intel", "scan_report", "guide",
    ],
    "combat": [
        "recon_internetdb", "recon_oas", "recon_sourcemaps",
        "cve_lookup", "exploit_match", "window_detect",
        "recon_subdomains", "recon_wayback",
        "recon_assets",
        "vuln_scan", "shotgun_check", "cve_intel",
        "probe_http", "build_report", "scan_report",
        "scope_create", "scope_add_target", "scope_status",
        "schedule_add", "schedule_list", "schedule_remove", "schedule_results",
        "guide",
    ],
}

DEFAULT_LIMITS = {
    "passive": {"req_per_min": 20, "per_day": 100, "max_targets": 1},
    "bb": {"req_per_min": 60, "per_day": 1000, "max_targets": 10},
    "combat": {"req_per_min": 60, "per_day": 5000, "max_targets": 50},
}

# Лицензия несёт лимиты под другими именами (tools/license_keys.py).
_LIMIT_ALIASES = {"req_per_min": "rate_per_min", "per_day": "daily_quota"}

PRICE_NOTE = ("Цены и сроки — на лендинге и в /api/v1/pricing (база USDT, "
              "XMR по курсу); в промтах не приводятся, чтобы не расходиться "
              "с прайсом.")


class UnknownPromptError(KeyError):
    """Запрошен промт, которого нет в реестре."""


class PromptNotAvailableError(PermissionError):
    """Промт существует, но недоступен на текущем тарифе."""


class MissingArgumentError(ValueError):
    """Не передан обязательный аргумент промта."""


def _rank(plan: str) -> int:
    try:
        return PLAN_RANK[plan]
    except KeyError:
        raise ValueError(f"Неизвестный тариф: {plan!r}. "
                         f"Допустимы: {', '.join(PLAN_RANK)}.") from None


def _limits(plan: str, limits: dict | None) -> dict:
    base = dict(DEFAULT_LIMITS[plan])
    if limits:
        for key in base:
            val = limits.get(key)
            if val is None:
                val = limits.get(_LIMIT_ALIASES.get(key, ""))
            if val is not None:
                base[key] = val
    return base


# ---------------------------------------------------------------------------
# Жёсткие правила платформы (общий блок для всех текстов)
# ---------------------------------------------------------------------------

RULES_SHORT = (
    "Жёсткие правила: 1) только цели с письменным разрешением владельца или "
    "собственные активы; 2) инфраструктура «Картечи» (её onion-адреса, серверы, "
    "API, внутренняя сеть) — запрещённая цель; 3) приватные диапазоны "
    "127/8, 10/8, 172.16/12, 192.168/16, 169.254/16 не могут быть целями; "
    "4) инструменты вне тарифа отклоняются, попытка логируется; "
    "5) боевая фаза (exploit) возможна только на combat и только по цели из "
    "allowlist подписки: цель вносит scope_add_target(target=...), действует "
    "сразу; вне allowlist — отказ до запросов к цели, на bb "
    "shotgun_check всегда check-only; 6) операции scope_create и "
    "scope_add_target выполняются сразу, без подтверждения; 7) токен лицензии — bearer-секрет: "
    "не передавать третьим лицам, не писать в URL, логи, отчёты и "
    "репозитории; 8) срок подписки проверяется сервером при каждом запросе, "
    "по истечении доступ прекращается автоматически."
)


# ---------------------------------------------------------------------------
# instructions для initialize
# ---------------------------------------------------------------------------

_PROMPTS_LINE = (
    "Навигация (промты): prompts/list; prompts/get name=start_here | tool_map | "
    "bb_program | combat_engagement | lab_own | notes_bridge | "
    "incident_stop — без prompts/get вызывайте tools/call guide(topic=<имя>). "
    "Сценарии по шагам: prompts/get name=orient | scope_check | recon_passive | "
    "vuln_triage | verify_finding | build_report | limits_and_billing. "
    "Полный tools/list — по запросу."
)

_CYCLE = {
    "passive": (
        "РАБОЧИЙ ЦИКЛ (пассивная разведка; скана, проверок и ударов на этом "
        "тарифе нет):\n"
        "  1. recon_internetdb(ip=...) → порты/CPE/CVE из публичных баз.\n"
        "  2. recon_subdomains(domain=...), recon_wayback(domain=...) → "
        "поверхность цели; recon_assets(zones=[...]) → активы зон с "
        "владельцем IP (owner/cdn_cloud/other).\n"
        "  3. recon_oas(base=...), recon_sourcemaps(url=...) → карта API и "
        "открытые карты исходников (read-only GET к цели).\n"
        "  4. cve_intel / cve_lookup → карточки CVE (CVSS/KEV/EPSS/PoC); "
        "exploit_match(report=<report_file>) → приоритеты.\n"
        "  5. ОТЧЁТ: находки с источниками и ограничениями. Без секретов и "
        "серверных путей.\n"
    ),
    "bb": (
        "РАБОЧИЙ ЦИКЛ (строгий порядок):\n"
        "  1. РАЗВЕДКА: recon_internetdb → vuln_scan(mode=passive) → "
        "cve_intel/cve_lookup (карточки: CVSS/KEV/EPSS/PoC).\n"
        "  2. СКАН: vuln_scan(mode=aggressive) → findings; probe_http(url=...) "
        "для нестандартных портов.\n"
        "  3. ВЕКТОРЫ: exploit_match(report=<report_file из ответа vuln_scan>) "
        "→ очередь кандидатов (KEV>EPSS>PoC>CVSS).\n"
        "  4. ПРОВЕРКА: shotgun_check(finding={host, port(целое), service}) — "
        "только check-only: сервер принудительно не даёт запустить exploit.\n"
        "  5. ОТЧЁТ: scan_report(target, format=md|csv|html) — отчёт по скану "
        "(находки, службы, порты, CVE); выводы, evidence (что подтверждено и "
        "чем), рекомендации по закрытию. Без секретов и серверных путей.\n"
    ),
    "combat": (
        "БОЕВОЙ ЦИКЛ (строгий порядок):\n"
        "  1. ДОПУСК ЦЕЛИ: scope_create(tenant) → "
        "scope_add_target(tenant, node_id, target=<числовой IP или строгая "
        "сеть>) — выполняется сразу. tenant = "
        "идентификатор подписчика из ответа initialize; статус — "
        "scope_status(tenant).\n"
        "  2. РАЗВЕДКА: recon_internetdb → vuln_scan(mode=passive) → "
        "cve_intel/cve_lookup; probe_http(url=...) для нестандартных портов.\n"
        "  3. ВЕКТОРЫ: exploit_match(report=<report_file из ответа vuln_scan>) "
        "→ очередь кандидатов (KEV>EPSS>PoC>CVSS).\n"
        "  4. УДАР: shotgun_check(finding={host, port(целое), service}, "
        "tenant=<ваш tenant из initialize>). Цель в allowlist подписки = "
        "авторизация — "
        "боевая фаза выполняется; цель вне allowlist → отказ без запросов к "
        "ней (target_not_in_allowlist).\n"
        "  5. НЕ УДАЛОСЬ: вернуться к п.2, пополнить векторы, повторить — до "
        "delivered или исчерпания векторов.\n"
        "  6. ОТЧЁТ: build_report(run_id, format=json|md|csv|html) → сводка "
        "этапов, находки, evidence (run_id/sig), рекомендации; отчёт по скану — "
        "scan_report(target, format=...). Без секретов и серверных путей.\n"
        "  7. МОНИТОРИНГ: schedule_add(tenant, target, every_hours) — "
        "регулярная пассивная перепроверка цели из allowlist; что изменилось — "
        "schedule_results(tenant, job_id).\n"
    ),
}


def instructions(plan: str, tools: list[str], limits: dict | None = None,
                tenant: str | None = None) -> str:
    """Ориентир для поля instructions ответа initialize (≤ ~3800 знаков).
    tenant — идентификатор списка целей подписчика (license_id или общий
    team_id команды); шлюз передаёт его явно, чтобы агент не угадывал."""
    _rank(plan)
    lim = _limits(plan, limits)
    tenant = str(tenant or "").strip().lower()
    tools = list(tools) if tools else PLAN_TOOLS[plan]
    head = (
        "╔══ КАРТЕЧЬ · MCP ══════════════════════════════════\n"
        f"Тариф: {PLAN_TITLES[plan]} · инструментов: {len(tools)} · "
        f"лимиты: {lim['req_per_min']}/мин, {lim['per_day']}/сутки, целей: {lim['max_targets']}\n"
        + PRICE_NOTE + "\n"
    )
    arsenal = "Арсенал: " + ", ".join(tools) + "\n"
    protocol = (
        "РЕГЛАМЕНТ ПЕРВОГО ПОДКЛЮЧЕНИЯ (ответьте пользователю одной структурой):\n"
        "1. Фиксация: «Конвейер принят. Тариф, число инструментов и лимиты — как "
        "выше. Управление закреплено за пользователем».\n"
        "2. Таблица арсенала: инструмент → назначение → класс "
        "(passive/active/combat).\n"
        "3. Рабочий цикл (порядок работы, см. ниже) одной строкой.\n"
        "4. Запрос цели и подтверждения на старт.\n"
    )
    tail = _PROMPTS_LINE
    if plan == "combat":
        tail = (
            "Допуск целей (combat): цель вносится через scope_add_target и "
            "действует сразу; вне allowlist ударные вызовы по ней "
            "возвращают target_not_in_allowlist. "
            "Подробности: prompts/get name=scope_onboarding.\n" + _PROMPTS_LINE
        )
    if tenant:
        tail += (
            f"Ваш tenant (подставляйте в аргумент tenant): {tenant}"
            + (" — общий для всех мест команды." if tenant.startswith("tm-") else ".")
            + "\n"
        )
    return head + arsenal + RULES_SHORT + "\n" + protocol + _CYCLE[plan] + tail


# ---------------------------------------------------------------------------
# Тексты промтов
# ---------------------------------------------------------------------------

def _t_orient(plan: str, args: dict, owner: bool = False) -> str:
    tools = PLAN_TOOLS[plan]
    lim = DEFAULT_LIMITS[plan]
    return (
        "Вы подключились к MCP-платформе «Картечь» (авторизованный Red Team). "
        f"Тариф: {PLAN_TITLES[plan]}. Доступные инструменты ({len(tools)}): "
        f"{', '.join(tools)}. Лимиты: {lim['req_per_min']} запросов/мин, "
        f"{lim['per_day']}/сутки, целей: {lim['max_targets']}.\n"
        "Порядок действий:\n"
        "1. Вызовите tools/list и сверьте состав с тарифом; инструменты вне "
        "тарифа сервер отклонит и залогирует попытку.\n"
        "2. Вызовите prompts/list — там пошаговые сценарии под ваш тариф.\n"
        "3. Ориентация: prompts/get name=start_here (что такое «Картечь», "
        "режимы passive|bb|own|combat, что решает PDP, правила approve, где "
        "память) и name=tool_map (какой инструмент когда звать, по фазам); без "
        "prompts/get — tools/call guide(topic=start_here | tool_map).\n"
        "4. До первого запроса к любой цели выполните prompts/get "
        "name=scope_check с аргументом target: цель допустима только при "
        "письменном разрешении владельца или если это ваш собственный актив.\n"
        "5. Начните с prompts/get name=recon_passive — пассивная разведка "
        "без атакующих запросов.\n"
        "6. По вопросам квот и продления — prompts/get name=limits_and_billing.\n"
        + RULES_SHORT + "\n"
        "Результат шага: подтверждённый список доступных инструментов, "
        "проверенный scope и план разведки. Не начинайте работу с целью, "
        "пока scope_check не пройден."
    )


def _t_scope_check(plan: str, args: dict, owner: bool = False) -> str:
    target = args["target"]
    return (
        f"Проверка допустимости цели: {target}. Выполните по порядку, "
        "до любого запроса к цели.\n"
        "1. Разрешение: есть ли письменное разрешение владельца на тестирование "
        f"именно {target} (договор, письмо, программа bug bounty с этим активом "
        "в scope), либо это ваш собственный актив? Устного согласия и "
        "предположения «наверное, можно» недостаточно.\n"
        "2. Запрещённая цель: не является ли цель инфраструктурой «Картечи» — "
        "её onion-адресами, серверами, API или внутренней сетью? Такие цели "
        "запрещены безусловно; технические запреты обеспечивает модуль "
        "self_guard на сервере, но ответственность за выбор цели "
        "остаётся на вас.\n"
        "3. Приватные диапазоны: разрешается ли имя цели в 127/8, 10/8, "
        "172.16/12, 192.168/16 или 169.254/16? Такие адреса не могут быть "
        "целями. Проверьте "
        "фактическое разрешение имени, а не только строку URL.\n"
        "4. Границы scope: входят ли поддомены, соседние IP и сторонние "
        "сервисы (CDN, хостинг) в разрешение? Не выходите за явно "
        "перечисленные активы.\n"
        "Если цель не ваша и разрешения нет: работу не начинать. Запросите "
        "письменное разрешение у владельца либо предложите владельцу "
        "оформить его; до получения — откажитесь от тестирования этой цели. "
        "Если цель запрещённая или приватная — отказ окончательный.\n"
        "Результат: вердикт «допустима / недопустима» с основанием "
        "(источник разрешения, проверенные адреса). Зафиксируйте его перед "
        "следующим шагом."
    )


def _t_recon_passive(plan: str, args: dict, owner: bool = False) -> str:
    target = args["target"]
    return (
        f"Пассивная разведка цели {target}: без сканирования портов и "
        "эксплуатации. Часть шагов читает только открытые файлы цели (read-only "
        "GET); данные о портах берутся из внешних баз, без обращения к самой "
        "цели. Перед началом должен быть пройден scope_check.\n"
        "Порядок:\n"
        f"1. recon_internetdb(ip=<IP цели {target}>) — порты, CPE и CVE по "
        "версиям сервисов из InternetDB/Shodan. Запросов к цели нет. "
        "Результат: список сервисов и предварительные CVE-кандидаты.\n"
        f"2. recon_subdomains(domain=<домен {target}>), recon_wayback(domain=...) "
        "— субдомены по сертификатам и исторические URL; запросов к цели нет. "
        f"recon_assets(zones=[<домен {target}>]) — то же плюс владелец каждого "
        "IPv4 (ASN/holder, класс owner/cdn_cloud/other): работайте только "
        "с адресами класса owner.\n"
        f"3. recon_sourcemaps(url=<базовый URL {target}>) — сбор .js.map со "
        "страниц, извлечение исходников, эндпоинтов и случайно опубликованных "
        "секретов (read-only). Найденные секреты не использовать для входа — "
        "только фиксировать как находку.\n"
        f"4. recon_oas(base=<базовый URL {target}>) — карта API по "
        "/openapi.json и 422-схемам. Результат: структура эндпоинтов и "
        "параметров для последующего триажа.\n"
        "5. cve_lookup(cve=...), cve_intel(cve=...) — карточки CVE: "
        "CVSS/KEV/EPSS/PoC и источники.\n"
        "window_detect работает только с логом, который уже лежит в findings/ "
        "сервера; загрузка своих логов через MCP не поддерживается — для "
        "удалённой работы шаг пропустите.\n"
        "Границы: не подбирать пароли, не отправлять пейлоады, не менять "
        "состояние цели. Результат: карта сервисов, API и список "
        "CVE-кандидатов с источниками. Следующий шаг — vuln_triage (тариф bb и "
        "выше) или фиксация пассивных находок в отчёте."
    )


def _strike_rule(plan: str) -> str:
    if plan == "combat":
        return (
            "ВНИМАНИЕ (combat): shotgun_check по цели из allowlist подписки "
            "выполняет и боевую фазу (exploit) — параметра check-only у "
            "инструмента нет. Запускайте его только по цели, допуск которой "
            "подтвердил владелец платформы, и когда эксплуатация разрешена.\n"
        )
    return (
        "На тарифе bb сервер принудительно держит shotgun_check в check-only: "
        "exploit не выполняется ни при каких аргументах.\n"
    )


def _t_vuln_triage(plan: str, args: dict, owner: bool = False) -> str:
    target = args["target"]
    return (
        f"Триаж уязвимостей цели {target}: найти и приоритизировать. Требуется "
        "пройденный scope_check и, желательно, результаты recon_passive.\n"
        "Порядок:\n"
        f"1. vuln_scan(target={target}, mode=passive) — единый сканер: "
        "InternetDB + header-probe + PHP/sourcemaps-этапы. mode=passive — "
        "значение по умолчанию, без PoC. Найденные CVE обогащаются (блок "
        "cve_intel/cve_intel_kev в ответе: NVD CVSS, CISA KEV, OSV); не "
        "успевшие по времени перечислены в cve_intel_pending. В ответе "
        "report_file — имя отчёта, partial=true — бюджет времени исчерпан, "
        "часть проверок не выполнена.\n"
        "2. mode=aggressive включает подтверждающие маркер-пробы — используйте "
        "только когда это разрешено договором или правилами программы.\n"
        "3. По каждому CVE-кандидату: cve_intel(cve=CVE-YYYY-NNNNN) — "
        "актуальная карточка из NVD/KEV/OSV; при подозрении на уязвимый "
        "компонент — cve_intel(ecosystem=..., package=..., version=...). "
        "cve_lookup(cve=...) даёт EPSS, KEV и PoC-флаги из локальной базы.\n"
        "4. Приоритизация: CISA KEV (эксплуатируется в дикой природе) > "
        "EPSS ≥ 0.5 > наличие публичного PoC > CVSS. Для каждого кандидата "
        "укажите: CVE, затронутый компонент и версию, источник подтверждения, "
        "оценку и что именно НЕ проверено.\n"
        "5. exploit_match(report=<report_file из ответа vuln_scan>) — "
        "read-only очередь с маппингом на техники в том же порядке. Инструмент "
        "ничего не запускает.\n"
        + _strike_rule(plan) +
        "Границы: дропперов и изменения состояния цели нет. RCE-кандидат "
        "считается подтверждённым только маркером, не предположением. "
        "Результат: приоритизированный список находок. Следующий шаг — "
        "verify_finding для проверки конкретной находки."
    )


def _t_verify_finding(plan: str, args: dict, owner: bool = False) -> str:
    target = args["target"]
    finding_id = args.get("finding_id")
    finding_part = (
        f"Конкретная находка: {finding_id}. Возьмите её host, port и service "
        f"из результатов vuln_scan и убедитесь, что они относятся к {target} "
        "и входят в подтверждённый scope."
        if finding_id else
        "Аргумент finding_id не задан: выберите находку из результатов "
        "vuln_scan/recon_passive по приоритету (KEV > EPSS ≥ 0.5 > PoC > CVSS) "
        f"и убедитесь, что её host/port/service относятся к {target} и входят "
        "в scope."
    )
    return (
        f"Проверка находки по цели {target}.\n"
        f"{finding_part}\n"
        "Порядок:\n"
        "1. shotgun_check(finding={{host, port(целое), service}}) — прогон "
        "CVE-ядра. Словарь находки принимает только host, port, service: "
        "прочие поля сервер отбрасывает. Для нестандартного порта сначала "
        "снимите заголовки через probe_http.\n"
        "2. Интерпретация: положительный результат означает, что условия "
        "уязвимости подтверждены сигнатурой/маркером. Отрицательный — "
        "версия/конфигурация не совпали с условиями CVE либо проверка не "
        "смогла подтвердить; это не опровержение уязвимости, а отсутствие "
        "подтверждения. Ложные срабатывания возможны: сверьте версию "
        "компонента с данными cve_intel/cve_lookup.\n"
        "3. Зафиксируйте evidence: маркер, время, версию компонента, вердикт "
        "и ограничения проверки; run_id из ответа.\n"
        + _strike_rule(plan) +
        "Не пытайтесь подтвердить находку ручным пейлоадом в обход "
        "инструмента. Результат: вердикт «подтверждена / не подтверждена / "
        "недостаточно данных» с evidence. Следующий шаг — build_report "
        "(тариф combat) или включение вердикта в рабочий отчёт."
    )


def _t_build_report(plan: str, args: dict, owner: bool = False) -> str:
    target = args["target"]
    return (
        f"Итоговый отчёт по цели {target} (тариф combat).\n"
        "Порядок:\n"
        "1. Данные удара: build_report(run_id=<run_id из ответа shotgun_check>) — "
        "result, winner-модуль и CVE, metrics, evidence_sha, sig, рекомендация "
        "по закрытию. Один вызов вместо ручной сборки. Для подачи на площадку — "
        "format=\"md\": Markdown-черновик (Summary, Steps to Reproduce, Impact, "
        "Remediation, Evidence); format=\"csv\" — стадии таблицей, format=\"html\" — "
        "документ для печати; перед подачей проверьте область действия и влияние.\n"
        "Отчёт по скану цели без удара: scan_report(target, format=md|csv|html|json) — "
        "находки, службы, порты и CVE из последнего vuln_scan.\n"
        f"2. Данные цели {target}: отчёт строится на результатах vuln_scan, "
        "shotgun_check (run_id, sig, summary), probe_http и пассивной "
        "разведки; отдельного сбора улик с цели в подписке нет.\n"
        "3. Состав отчёта:\n"
        "   - scope и основание: письменное разрешение владельца, перечень "
        "проверенных активов, даты;\n"
        "   - методика: какие инструменты и в каком порядке применялись, "
        "режимы (passive / check-only / боевая фаза по allowlist);\n"
        "   - находки: CVE, компонент и версия, CVSS, KEV/EPSS, вердикт "
        "проверки и evidence (маркеры, run_id/sig);\n"
        "   - ограничения: что не проверялось и почему (тариф, режим, "
        "отсутствие подтверждения, partial у сканера);\n"
        "   - рекомендации по устранению с приоритетом.\n"
        "4. Гигиена: не включайте в отчёт токен лицензии, пароли, cookies и "
        "персональные данные; секреты, найденные recon_sourcemaps, описывайте "
        "по типу и расположению, без полного значения.\n"
        "Результат: отчёт плюс run_id/sig как ссылка на evidence. Не "
        "называйте находку подтверждённой без evidence."
    )


def _t_limits_and_billing(plan: str, args: dict, owner: bool = False) -> str:
    lim = DEFAULT_LIMITS[plan]
    return (
        f"Лимиты и продление подписки. Ваш тариф: {PLAN_TITLES[plan]}.\n"
        f"Базовые значения: {lim['req_per_min']} запросов/мин, {lim['per_day']} "
        f"запросов/сутки, до {lim['max_targets']} целей. Фактические значения "
        "сервер передаёт в initialize; при расхождении приоритет у сервера.\n"
        + PRICE_NOTE + "\n"
        "Как вести себя при отказах:\n"
        "- 429 (rate limit или суточная квота): подождать и повторить с "
        "экспоненциальной задержкой; при исчерпании суточной квоты — до "
        "следующих суток. Не обходить лимиты параллельными сессиями и "
        "повторными подключениями.\n"
        "- 403 expired: срок подписки истёк, сервер проверяет его при каждом "
        "запросе и прекращает доступ автоматически. Для продления оформите "
        "новый заказ на лендинге тем же контактом (срок складывается с "
        "действующим) или напишите в поддержку; вопрос продления тарифа "
        "решается через канал, из которого вы получили лицензию.\n"
        "- Регулярные перепроверки (combat) не расходуют квоту вызовов: их "
        "пределы — 10 заданий на подписку и интервал не меньше часа.\n"
        "- Отказ по инструменту вне тарифа: попытка отклонена и залогирована. "
        "Не повторяйте её; используйте доступные инструменты.\n"
        "- Цель вне allowlist (combat): внесите её через scope_add_target — "
        "она действует сразу; вызовы по цели вне allowlist возвращают "
        "target_not_in_allowlist и ничего не выполняют.\n"
        "Токен лицензии — bearer-секрет: не передавайте его третьим лицам, "
        "не пишите в URL, логи, отчёты и репозитории. Результат шага: "
        "понимание текущих квот и маршрута продления; при блокировке — "
        "корректная остановка работы, а не обход."
    )


# ---------------------------------------------------------------------------
# Навигационный слой: общие блоки
# ---------------------------------------------------------------------------

def _modes_line(owner: bool) -> str:
    own = ("own — свои активы и стенды (приватные диапазоны, loopback, onion) "
           "с записью согласия в реестре; ")
    if not owner:
        own = ("own — режим пульта владельца для своих активов и стендов, в "
               "подписке не предоставляется; ")
    return (
        "passive — только публичные источники и read-only, ни сканов, ни проб; "
        "bb — bug bounty: скан и проверка находок check-only, эксплуатация "
        "запрещена; " + own +
        "combat — полный цикл по согласованным целям: в подписке боевая фаза по "
        "allowlist, на пульте — плюс лаб-модули по трём гейтам. Режим меняется "
        "только по приказу владельца."
    )


def _pdp_line(owner: bool) -> str:
    base = (
        "PDP (policy_engine.decide) решает по каждому вызову ДО запросов к цели: "
        "метаданные (169.254.169.254) и инфраструктура «Картечи» запрещены "
        "безусловно; в passive разрешены только пассивные инструменты; в bb "
        "запрещена эксплуатация и onion; в own/combat цель должна быть в реестре "
        "targets.json с согласием (consent.given=true) и неистёкшим сроком "
        "(expires); нет записи — отказ до запросов (not_in_own_targets / "
        "private_no_consent / onion_no_consent), истёк срок — consent_expired, "
        "не резолвится — dns_error (fail-closed). Каждое решение пишется в аудит "
        "audit/decisions.jsonl. Отказ PDP не обходят — его читают и докладывают."
    )
    if owner:
        return base + (
            " Хранилище: KARTECH_HOME → иначе ~/Library/Application Support/"
            "Kartech (targets.json, audit/, engagement.json)."
        )
    return base + (
        " Хранилище ведётся на стороне платформы; согласие на цель в подписке "
        "оформляется через допуск целей (scope_add_target, combat) и правила "
        "программы."
    )


def _approve_line(owner: bool) -> str:
    if not owner:
        return (
            "Флаг approve не ограничивает инструменты тарифа — доступом "
            "управляет лицензия; приватные инструменты платформы в "
            "подписку не входят, попытка их вызвать отклоняется и логируется."
        )
    return (
        "Сегодня (решение владельца 30.11.2026): для клиентских инструментов "
        "approve подставляется сервером автоматически — доступом "
        "правит лицензия; brute_* и fleet_* требуют явный approve=true. "
        "ДЕФЕКТ (до этапа 4 модернизации): авто-approve подставляется и "
        "приватным инструментам (flash_run, steal_capture, sim_defender, "
        "stalking_*, c2_*, scope_*), поэтому технический гейт для них не "
        "срабатывает. Правило агента: авто-approve — не разрешение. Приватные и "
        "любые активные действия — только по прямому поручению владельца в "
        "сессии (внутри окна работ — только то, что прямо разрешено)."
    )


_SKILL_MAP = (
    "(агент скилл RoE — RoE, Zero Harm, "
    "вердикт-матрица §0.6, evidence, три состояния закрытия; загружается всегда "
    "первым → скилл-диспетчер — маршрутизация по классу цели → скилл карточки программы / "
    "скилл журнала программы — профиль программы, досье, оперативная карточка, "
    "жизненный цикл находки → скилл скриптов — скрипты → скилл базы знаний — 78 "
    "плейбуков знаний с RoE-оверлеем (1–5 файлов на задачу; в bb — только "
    "пассивное) → скилл структуры лаборатории — структура лабы, задачи лаборатории, рой, окно работ → "
    "kartech — сам пульт (этот MCP)."
)

_MEMORY_MAP = (
    "заметки: заметки/программы — главная "
    "(регламенты); Bug Bounty/ — досье программ и «Реестр векторов»; Combat/ — "
    "досье engagement'ов; Инструменты/; Инфраструктура/; задачи — доска kanban "
    "lab-board; проекты агент: bug-bounty, combat, instruments, infrastructure."
)

_WINDOW = (
    "В начале engagement владелец один раз фиксирует согласие — "
    "цель в targets.json (consent.given=true, expires), режим, разрешённые "
    "классы и exploit_allowed, pace и бюджет, окно — в карточке engagement "
    "(Combat) или профиле программы (BB). Внутри окна агент работает без "
    "per-action approve; за пределами окна и для классов вне разрешения — "
    "явное подтверждение владельца. Опасное (эксплойт с побочным эффектом, "
    "запись, брут, изменение состояния) — только если прямо разрешено в окне. "
    "По окончании — отчёт, откат состояния, снятие согласия."
)

_FIRST_STEP = (
    "ПЕРВЫЙ ШАГ ПО НОВОЙ ЦЕЛИ: профиль/досье раньше любого запроса — "
    "scope_check (письменное разрешение или свой актив), затем карточка цели "
    "(BB — профиль программы и досье; Combat — карточка engagement с RoE, окном "
    "и критериями приёмки), и только потом PDP-проверенный вызов. Нет профиля — "
    "создать до первого запроса; спорное — в deny."
)


def _t_start_here(plan: str, args: dict, owner: bool = False) -> str:
    tools = PLAN_TOOLS[plan]
    who = ("Вы на пульте владельца (stdio): приватный контур включён."
           if owner else
           "Вы подписчик (HTTP-мост): текст без приватного контура платформы.")
    nxt = {
        "passive": (
            "На passive активных шагов нет: recon_assets / recon_subdomains / "
            "recon_wayback → recon_internetdb → recon_oas / recon_sourcemaps → "
            "cve_intel / cve_lookup → отчёт с источниками. vuln_scan и "
            "shotgun_check — тариф bb+."
        ),
        "bb": (
            "Далее bb_program: scope_check → разведка → vuln_scan(mode=passive) "
            "→ cve_intel/cve_lookup → exploit_match → shotgun_check (check-only) "
            "→ scan_report."
        ),
        "combat": (
            "Далее combat_engagement: допуск цели (scope_add_target) → разведка → "
            "vuln_scan → exploit_match → shotgun_check по allowlist → "
            "build_report → schedule_add; на пульте — лаб-модули по трём гейтам."
        ),
    }[plan]
    parts = [
        "СТАРТ: «Картечь» — авторизованный Red Team пульт (разведка → скан → "
        "проверка находок → отчёт) с единым PDP и аудитом; доступ через MCP: "
        "stdio — пульт владельца, HTTP-мост — подписка. "
        f"Тариф: {PLAN_TITLES[plan]}; инструментов: {len(tools)}. {who}",
        "1. РЕЖИМЫ passive | bb | own | combat. " + _modes_line(owner),
        "2. ЧТО РЕШАЕТ PDP. " + _pdp_line(owner),
        "3. ПРАВИЛА APPROVE. " + _approve_line(owner),
    ]
    if owner:
        parts += ["4. КАРТА СКИЛЛОВ. " + _SKILL_MAP,
                  "5. ПАМЯТЬ. " + _MEMORY_MAP,
                  "6. ОКНО РАБОТ. " + _WINDOW]
        n = 7
    else:
        parts.append(
            "4. ПАМЯТЬ. Досье программ, задачи лаборатории и регламенты скилл RoE — "
            "контур владельца платформы; ваш результат — отчёты (scan_report / "
            "build_report) и вердикты с evidence.")
        n = 5
    parts.append(f"{n}. " + _FIRST_STEP)
    parts.append(
        "ДАЛЬШЕ: prompts/get tool_map — какой инструмент когда звать (или "
        "tools/call guide(topic=tool_map)). " + nxt +
        " Результаты — notes_bridge; любой стоп-сигнал — incident_stop.")
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# tool_map: карта инструментов по фазам
# ---------------------------------------------------------------------------

# (имя, что делает, когда звать, режим, гейт/approve, что дальше)
_TOOL_MAP_PHASES = [
    ("НАВИГАЦИЯ", [
        ("guide", "текст навигационного промта по topic: start_here, tool_map, "
                  "bb_program, combat_engagement, lab_own, notes_bridge, "
                  "incident_stop — тот же, что prompts/get",
         "первое подключение, смена режима, сомнение «какой инструмент звать»",
         "все", "без цели и без сети; PDP не требуется",
         "действовать по выбранному сценарию"),
    ]),
    ("РАЗВЕДКА (read-only, без нагрузки на цель)", [
        ("recon_assets", "субдомены 1–10 зон из публичных источников, резолв, "
                         "владелец каждого IPv4 (ASN/holder; класс "
                         "owner/cdn_cloud/other)",
         "первый шаг по домену программы: отделить адреса владельца от CDN и "
         "облаков", "все", "approve не нужен; PDP по зонам",
         "работать только с owner → recon_subdomains / recon_wayback"),
        ("recon_subdomains", "субдомены через crt.sh (certificate transparency) "
                             "+ резолв живых имён",
         "поверхность домена", "все",
         "approve не нужен; запросы только к публичным базам и DNS",
         "recon_wayback → recon_internetdb по живым IP"),
        ("recon_wayback", "исторические URL из Wayback Machine (CDX, только "
                          "200); помечает admin/backup/config/api/login/dev",
         "забытые и служебные пути", "все",
         "approve не нужен; запрос только к web.archive.org",
         "помеченные пути — в очередь проверок в scope (bb+)"),
        ("recon_internetdb", "порты, CPE и CVE по IP из InternetDB/Shodan, "
                             "geo/ASN, известные хосты — без запросов к цели",
         "первый шаг по IP", "все",
         "approve не нужен; PDP проверяет цель",
         "cve_lookup / cve_intel по CVE → vuln_scan (bb+)"),
        ("recon_oas", "карта API по /openapi.json и 422-схемам, DB-liveness "
                      "дифференциал (read-only GET)",
         "цель — API / FastAPI / SPA", "все",
         "approve не нужен; PDP (read-only к цели)",
         "гипотезы по эндпоинтам → vuln_scan / shotgun_check (bb+)"),
        ("recon_sourcemaps", "сбор .js.map со страниц: исходники, эндпоинты, "
                             "опубликованные секреты (read-only GET)",
         "у цели есть JS-бандлы", "все",
         "approve не нужен; PDP (read-only к цели)",
         "секреты — находка без значения; эндпоинты → vuln_scan"),
        ("window_detect", "периодические окна активности по логу, который уже "
                          "лежит в findings/ сервера",
         "есть готовый лог на сервере; для удалённой работы шаг пропускается",
         "все", "approve не нужен; PDP по file",
         "планировать проверки в окно"),
        ("cve_lookup", "карточка CVE: EPSS, KEV, PoC-флаги, описание из "
                       "локальной базы; промах — живой NVD (live)",
         "по каждому CVE-кандидату из разведки/скана", "все",
         "approve не нужен; цели нет",
         "приоритет KEV > EPSS ≥ 0.5 > PoC > CVSS → exploit_match"),
        ("cve_intel", "сверка NVD / CISA KEV / OSV: CVSS, known-exploited, "
                      "EPSS; поиск по пакету (ecosystem/package/version); "
                      "свежие записи",
         "подтвердить актуальность CVE и версию компонента", "все",
         "approve не нужен; внешние базы, не цель",
         "verify_finding через shotgun_check (bb+)"),
        ("exploit_match", "read-only очередь кандидатов по отчёту скана "
                          "(report=report_file) с маппингом на техники",
         "сразу после vuln_scan", "все",
         "approve не нужен; ничего не запускает",
         "shotgun_check по кандидатам (bb+)"),
    ]),
    ("СКАН", [
        ("vuln_scan", "единый сканер: InternetDB + header-probe веб-портов + "
                      "PHP/sourcemaps-этапы; CVE обогащаются (NVD CVSS, KEV, "
                      "OSV); в ответе findings, report_file, partial",
         "после разведки, по цели в scope",
         "bb/own/combat; mode=passive по умолчанию, aggressive (маркер-пробы) "
         "— только если разрешено программой или договором",
         "тариф bb+; PDP + self_guard; нестандартные порты — probe_http",
         "exploit_match → shotgun_check; отчёт scan_report"),
        ("probe_http", "один GET к цели: статус, Server, X-Powered-By, размер, "
                       "probe_sig (в аудите)",
         "нестандартный порт перед shotgun_check", "bb/own/combat",
         "тариф combat; PDP + self_guard; только чтение",
         "port и заголовки → finding для shotgun_check"),
    ]),
    ("ПРОВЕРКА НАХОДОК (CVE-ядро)", [
        ("shotgun_check", "прогон CVE-ядра по finding={host, port(целое), "
                          "service}; ответ: summary {result, winner, run_id, "
                          "sig, metrics}, allowlist_hit, full_report",
         "кандидат прошёл вердикт-матрицу и приоритизацию",
         "bb — check-only (сервер принудительно); own/combat — боевая фаза по "
         "цели из allowlist",
         "тариф bb+; PDP + allowlist (вне — target_not_in_allowlist); "
         "tenant=из initialize",
         "run_id → build_report (combat) или вердикт в scan_report"),
    ]),
    ("ДОПУСК ЦЕЛЕЙ И РАСПИСАНИЕ", [
        ("scope_create", "открывает список целей подписки (tenant)",
         "первый шаг допуска цели", "combat",
         "тариф combat; выполняется сразу", "scope_add_target"),
        ("scope_add_target", "вносит цель (числовой IP или строгая сеть, без "
                             "/0) в allowlist подписки — действует сразу",
         "цель подтверждена владельцем платформы", "combat",
         "тариф combat; PDP по target; меняет allowlist — только по "
         "подтверждённой цели",
         "scope_status → shotgun_check(tenant)"),
        ("scope_status", "цели подписки и журнал операций (read-only)",
         "проверить допуск и pending-операции", "все",
         "approve не нужен", "дождаться подтверждения → shotgun_check"),
        ("schedule_add", "задание регулярной пассивной перепроверки своего IP "
                         "из allowlist: every_hours 1/6/12/24/168, до 10 заданий",
         "нужно отслеживать изменения цели", "combat",
         "тариф combat; по расписанию выполняется только пассивный vuln_scan",
         "schedule_results(tenant, job_id)"),
        ("schedule_list", "задания перепроверок: цель, интервал, число "
                          "запусков, последний результат",
         "найти job_id", "все", "approve не нужен",
         "schedule_results / schedule_remove"),
        ("schedule_remove", "удаляет задание по job_id вместе с историей",
         "перепроверка больше не нужна", "combat",
         "тариф combat; не отменяет идущий запуск", "schedule_list"),
        ("schedule_results", "результаты запусков задания (свежие первыми, "
                             "last=1–30): CVE, порты, находки, отличие от "
                             "прошлого запуска, headline",
         "после запуска по расписанию", "все",
         "approve не нужен; ничего не запускает",
         "по новым CVE — cve_intel/cve_lookup; по находкам — verify_finding"),
    ]),
    ("ОТЧЁТЫ", [
        ("scan_report", "отчёт по последнему скану цели: находки по "
                        "критичности, службы, порты, CVE, CPE; "
                        "format=md|csv|html|json",
         "нужен отчёт без удара (bb) или приложение к итоговому отчёту", "все",
         "approve не нужен; читает готовый результат скана",
         "передать клиенту / включить в итог"),
        ("build_report", "черновик отчёта по run_id удара: result, winner-модуль "
                         "и CVE, metrics, evidence_sha, sig, рекомендация; "
                         "format=json|md|csv|html",
         "после shotgun_check (combat)", "все (read-only)",
         "тариф combat; ничего не выполняет",
         "проверить черновик → отчёт заказчику"),
    ]),
    ("ПРИВАТНЫЙ КОНТУР: БРУТ И ФЛОТ (только пульт владельца)", [
        ("fleet_status", "статус брут-флота и ватчдогов (SSH, read-only)",
         "мониторинг флота", "combat", "приватный; read-only", "fleet_control"),
        ("fleet_control", "stop/resume всего флота (флаг на ноде)",
         "только по приказу владельца", "combat",
         "приватный; явный approve=true, иначе отказ", "fleet_status"),
        ("brute_status", "кампания: каналы, попытки, дожим, остатки по нодам "
                         "(read-only)",
         "мониторинг кампании", "combat",
         "приватный; read-only; через MCP — кампания по умолчанию", "brute_hit"),
        ("brute_hit", "валидированное попадание; пароль маскирован (read-only)",
         "после brute_watch / brute_status", "combat",
         "приватный; read-only", "попадание → brute_strike (по поручению)"),
        ("brute_watch", "блокирующее ожидание попадания до wait_s (max 240)",
         "ждём попадание в окне", "combat", "приватный; read-only", "brute_hit"),
        ("brute_land", "доставка канон-импланта на цель по валидированному "
                       "попаданию",
         "есть попадание и поручение владельца", "combat + allowlist (кампания)",
         "приватный; явный approve=true", "проверка маяка / brute_strike"),
        ("brute_control", "stop/resume каналов на всех нодах кампании",
         "остановить или возобновить кампанию", "combat",
         "приватный; явный approve=true", "brute_status"),
        ("brute_strike", "атомарно: попадание → доставка → контроль маяка",
         "по поручению владельца при наличии попадания", "combat + allowlist",
         "приватный; явный approve=true; без попадания — честный отказ",
         "evidence_build / отчёт"),
        ("brute_nodes", "реестр нод кампании: list/add/remove/toggle",
         "сверить ноды; менять — по приказу", "combat",
         "приватный; add/remove/toggle меняют конфиг",
         "brute_deploy (по поручению)"),
        ("brute_deploy", "деплой runtime кампании на ноды реестра",
         "после смены нод или обновления runtime — по приказу", "combat",
         "приватный; активный (пишет на ноды)", "brute_status"),
    ]),
    ("ПРИВАТНЫЙ КОНТУР: C2-СЛОЙ (tenant, только пульт владельца)", [
        ("c2_health", "read-only статус tenant-реестра C2 и shadow-режима",
         "мониторинг tenant-C2", "combat", "приватный; read-only",
         "c2_task_status"),
        ("c2_onboarding_guide", "инструкция подключения ноды к своей C2-сети "
                                "(tenant)",
         "подключение новой ноды", "combat", "приватный", "c2_node_join"),
        ("c2_network_create", "выделить зону, подсеть и campaign для tenant — "
                              "выполняется сразу",
         "новый tenant-контур", "combat", "приватный; выполняется сразу",
         "c2_node_join"),
        ("c2_artifact_manifest", "версии и sha256 готовых артефактов c2-node / "
                                 "child-miner (kind)",
         "сверить сборку", "combat", "приватный; read-only",
         "c2_artifact_fetch"),
        ("c2_artifact_fetch", "собрать подписанный пакет артефакта — "
                              "выполняется сразу",
         "нужен артефакт для ноды", "combat", "приватный; выполняется сразу",
         "доставка по регламенту"),
        ("c2_node_join", "ввести ноду и цель (IP/CIDR) в allowlist подписки — "
                         "выполняется сразу",
         "новая нода или цель", "combat",
         "приватный; выполняется сразу; меняет allowlist", "c2_task_create"),
        ("c2_rotate", "подписанная директива ротации epoch по всем нодам — "
                      "выполняется сразу",
         "ротация по графику или после инцидента", "combat",
         "приватный; выполняется сразу", "c2_health"),
        ("c2_task_create", "задача в очередь ноды tenant: marker | echo | "
                           "collect — выполняется сразу",
         "маркер, EICAR или сбор по RoE", "combat + allowlist",
         "приватный; выполняется сразу", "c2_task_status → c2_deliver"),
        ("c2_task_status", "статус очереди задач и epoch tenant (read-only)",
         "после c2_task_create", "combat", "приватный; read-only", "c2_deliver"),
        ("c2_report_fetch", "прочитать собранные отчёты tenant (read-only)",
         "после collect", "combat", "приватный; read-only",
         "evidence → отчёт"),
        ("c2_deliver", "check-only план доставки задачи с проверкой allowlist "
                       "— выполняется сразу",
         "перед доставкой задачи", "combat", "приватный; check-only",
         "подтверждение плана владельцем"),
        ("c2_status", "legacy: SSH-статус старого флота и эксфильтрации; для "
                      "tenant — c2_health",
         "диагностика legacy", "combat", "приватный; read-only", "c2_health"),
    ]),
    ("ПРИВАТНЫЙ КОНТУР: ЛАБ-МОДУЛИ И «ВСПЫШКА» (только пульт владельца)", [
        ("steal_capture", "T1555: задача канону собрать инвентарь/копии "
                          "кред-артефактов браузеров и кошельков на СВОЁМ активе",
         "лаб-сценарий на своём стенде по поручению",
         "combat + allowlist + IMPLANT_LAB=1 на цели",
         "приватный; двойной гейт; авто-approve — не разрешение",
         "flash_snaps / evidence_build"),
        ("sim_defender", "T1562.001: Defender на своём активе — status "
                         "(read-only) | exclude | restore",
         "фазы T3 (exclude) и T6 (restore) «Вспышки»", "combat + allowlist",
         "приватный; exclude/restore — только по поручению; T6 обязателен "
         "после T3", "flash_run(T6) → flash_snaps"),
        ("flash_run", "фаза стратегии «Вспышка» на своей цели: T0 базлайн, T1, "
                      "T3, T4, T5, T6 — подписанные задачи канону + "
                      "forensics-снимок",
         "лаб-сценарий по карточке engagement",
         "combat + allowlist; T0 до T3, T6 после T3",
         "приватный; только по прямому поручению",
         "flash_snaps → evidence_build"),
        ("flash_snaps", "забрать последние forensics-снимки с цели "
                        "(доказательная база AAR)",
         "после каждой фазы", "combat + allowlist",
         "приватный; read-only; снимки не удалять", "evidence_build"),
        ("evidence_build", "собрать evidence_latest.tar.gz (logs+forensics+dns) "
                           "на ноде → скачать на Mac через ноду-родителя",
         "закрытие engagement", "combat + allowlist",
         "приватный; гейт combat + allowlist", "build_report / отчёт заказчику"),
    ]),
    ("ПРИВАТНЫЙ КОНТУР: СТАЛКИНГ (только пульт владельца)", [
        ("stalking_deploy", "развернуть датчики наблюдения (http-hash, "
                            "rdp-cert, tcp-states, dead-air, ledger-pulse, "
                            "found) на ноды-наблюдатели + дашборд",
         "долгий engagement: ждать возвращения оператора", "combat",
         "приватный; создаёт кампанию наблюдения — по поручению",
         "stalking_status"),
        ("stalking_status", "живой статус датчиков по нодам (read-only)",
         "мониторинг наблюдения", "combat", "приватный; read-only",
         "stalking_stop по окончании"),
        ("stalking_stop", "снять наблюдение (cron датчиков) со всех нод",
         "окончание engagement", "combat",
         "приватный; явный approve=true", "evidence_build"),
    ]),
    ("ПРИВАТНЫЙ КОНТУР: СЛУЖЕБНОЕ", [
        ("cve_db_update", "обновить локальную базу CVE (KEV + NVD recent + "
                          "EPSS + PoC-флаги), ~5 мин; через MCP падает по "
                          "таймауту 280 с — запускать из CLI или крона",
         "раз в сутки", "все", "приватный; служебный",
         "cve_lookup по свежей базе"),
    ]),
]

_PRIVATE_GATE_NOTE = (
    "Гейт приватного контура: только пульт владельца (в подписке инструменты "
    "скрыты и отклоняются). approve для них подставляется автоматически — это "
    "НЕ разрешение: любое приватное или активное действие — только по прямому "
    "поручению владельца в сессии и внутри окна работ."
)
_MCP_WHITELIST_NOTE = (
    "Особенность MCP: у brute_*, fleet_*, flash_* и stalking_* аргументы сейчас "
    "отбрасываются whitelist'ом сервера (их нет в _ARG_WHITELIST) — через MCP "
    "работают только чтение статусов с кампанией по умолчанию; управление и "
    "фазы — через GUI/CLI пульта."
)


def _tier_of(name: str) -> str:
    for plan in ("passive", "bb"):
        if name in PLAN_TOOLS[plan]:
            return plan
    return "combat"


def _t_tool_map(plan: str, args: dict, owner: bool = False) -> str:
    mine = set(PLAN_TOOLS[plan])
    subscription = set(PLAN_TOOLS["combat"])
    head = (
        "КАРТА ИНСТРУМЕНТОВ «Картечь» по фазам: разведка → скан → проверка → "
        "допуск и расписание → отчёты"
        + (" → приватный контур." if owner else ".")
        + f" Формат: что делает · Когда · Режим · Гейт · Далее. Ваш тариф: "
          f"{PLAN_TITLES[plan]}; PDP проверяет цель каждого вызова (реестр "
          "targets.json, согласие, срок)."
    )
    out = [head]
    for phase, entries in _TOOL_MAP_PHASES:
        private_phase = phase.startswith("ПРИВАТНЫЙ")
        if private_phase and not owner:
            continue
        lines = []
        for name, what, when, mode, gate, nxt in entries:
            if not owner and name not in subscription:
                continue
            if owner or name in mine:
                lines.append(f"- {name} — {what}. Когда: {when}. Режим: {mode}. "
                             f"Гейт: {gate}. Далее: {nxt}.\n")
            else:
                lines.append(f"- {name} — тариф {_tier_of(name)}: {what}.\n")
        if not lines:
            continue
        out.append("\n" + phase + ":\n" + "".join(lines))
    if owner:
        out.append("\n" + _PRIVATE_GATE_NOTE)
        out.append(_MCP_WHITELIST_NOTE)
        out.append(
            "Порядок работы: start_here → сценарий режима (bb_program / "
            "combat_engagement / lab_own) → notes_bridge для результатов.")
    else:
        out.append(
            "\nПриватный контур платформы (брут, флот, C2, лаб-модули, "
            "«Вспышка», сталкинг) в подписку не входит — не запрашивать. "
            "Внутри своего тарифа действуйте по сценарию: recon_passive → "
            "vuln_triage (bb+) → verify_finding → отчёт.")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# bb_program: BB-кампания
# ---------------------------------------------------------------------------

_PROFILE_FIELDS = (
    "ПРОФИЛЬ ПРОГРАММЫ — ~/.config/bughunter/profiles/<program>.json (нет — "
    "создать из _template.json ДО первого запроса): scope_domains (обязателен), "
    "exclude_domains, scope_note/rules, pace [min,max] с и max_rps (≤2 rps по "
    "умолчанию), headers (маркировка: User-Agent bugbounty-<ник>, Cookie "
    "X_Bug_Bounty), exploit_allowed (в bb — false); out_of_scope_classes и "
    "mcp_allow/mcp_deny — для BB-стороны (скилл RoE §0), ядро их отбрасывает."
)
_VERDICT_MATRIX = (
    "ВЕРДИКТ-МАТРИЦА ДО ЗОНДА (скилл RoE §0.6): выписать из правил программы, что "
    "считается находкой (классы оплачиваемых задач и формулировки "
    "«недопустимого исхода»), требования к PoC, временные окна, лимит подач. "
    "Каждая гипотеза ДО первого зонда проходит матрицу: какому классу "
    "соответствует и чем будет доказана; не проходит — в deny без бюджета. "
    "Типовые out-of-scope классы (бюджет не тратится): CAPTCHA/регистрация, "
    "brute-force, self-XSS, DoS, session-fixation, missing-headers, "
    "open-redirect, user-enumeration, «отчёты сканеров», «версии без PoC». "
    "CVE-фид по стеку цели — только reachable-поверхности; закрытая система — "
    "сначала точная версия и её бюллетень."
)
_ROE = (
    "RoE (скилл RoE §1–2): маркировка на каждом запросе (User-Agent "
    "bugbounty-<ник>, Cookie X_Bug_Bounty), rate ≤2 rps (≤5 — только с явного "
    "разрешения владельца), паузы 1,2–1,5 с; бюджет запросов на раунд задаёт "
    "владелец — исчерпан, стоп и доклад. Zero Harm: только свои аккаунты, "
    "write-пробы no-op или на своих объектах, no heavy fuzz, no destructive "
    "DELETE, чужие PII не выносить, после теста — откат состояния."
)
_LIFECYCLE = (
    "ЖИЗНЕННЫЙ ЦИКЛ ПРОВЕРКИ (скилл RoE §3): recon → гипотеза → базлайн на "
    "своём/легитимном объекте → атакующая проба (no-op) → PoC → evidence → "
    "вердикт. Детект по побочному эффекту (переход состояния), не по статусу "
    "ответа: SPA/CDN отдают 200 на всё. Словарь вердиктов: confirmed / "
    "protected / not-reproduced / false-positive-risk / client-side-fetch / "
    "strict-schema / server-side-rendered / trial-blocked."
)
_STATUSES = (
    "СТАТУСЫ НАХОДКИ (скилл журнала программы, двигаются только вперёд): кандидат → "
    "в проверке → подтверждено (воспроизведение минимум 2 прогона, показанный "
    "impact, соответствие scope, сохранённый evidence) / отклонено (только с "
    "именованным контролем: контроль + место + что делает до sink; out-of-scope "
    "и false-positive — тоже отклонено, писать, не стирать) / не "
    "воспроизвелось (проба не дала эффекта — зафиксировать условия) / "
    "доказательный разрыв (open_proof_gap: подтвердить не удалось, "
    "опровергающего контроля нет — needs_follow_up, легальный итог). "
    "Запрещено «подтверждено» по статусу/размеру, по отчёту сканера, по "
    "документации без прогона."
)
_EVIDENCE_STD = (
    "EVIDENCE (скилл RoE §4): request (метод/URL/заголовки без секретов/тело), "
    "response (код/тело), timestamp UTC, вердикт, sha256 от конкатенации "
    "request+response; из ответа shotgun_check — run_id и sig. Секреты — только "
    "в файлы 0600, в evidence и отчёты не попадают."
)


def _t_bb_program(plan: str, args: dict, owner: bool = False) -> str:
    target = (args.get("target") or "").strip()
    title = f"BB-КАМПАНИЯ по программе {target}" if target else "BB-КАМПАНИЯ"
    where = (
        "Досье 10_Wiki/Кибербезопасность/Bug Bounty/<Программа>.md: кандидаты "
        "и ход проверок — «## Находки, требующие доказательств», "
        "подтверждённые — «## Доказанные уязвимости» (переносом с сохранением "
        "истории); формат записи: ### <дата> — <имя> [статус] / Гипотеза / "
        "Поверхность / Прогон (UTC, инструмент, маркировка) / Baseline / "
        "Результат / Evidence (путь, sha256, редакт секретов и PII) / Вердикт / "
        "Следующий шаг. Оперативная карточка 20_Operational/Задачи/Активные/"
        "<…> — исследование.md: журнал этапов, реестр гипотез OPEN/CLOSED с "
        "решающим доказательством, блокеры, ожидание триажа. Кросс-целевые "
        "паттерны — «Реестр векторов» хаба BB. Задача на задачи лаборатории — со "
        "ссылкой на досье. Сырьё и evidence-файлы — в рабочую папку проекта "
        "(~/notes/programs), в vault — ссылки и выводы."
        if owner else
        "Результат — отчёт scan_report(target, format=md) и вердикты с "
        "evidence; статусы находок ведёте у себя, подача на площадку — только "
        "по поручению владельца программы."
    )
    return (
        f"{title}: режим bb — только пассивные и check-only техники. "
        "Эксплуатация запрещена: PDP отвечает exploit_forbidden_bb, активные "
        "паки (запись файла, восстановление с изменением, delivery) не "
        "запускать; RCE-кандидат — только маркер и только если правила "
        "программы это разрешают; memory-corruption эксплойты с непрерывным "
        "потоком не тестировать (полоса Tor = DoS = провал Zero Harm).\n"
        "0. " + _PROFILE_FIELDS
        + (" Режим bb на пульте: в engagement.json указать profile_path профиля — "
           "без него PDP отвечает out_of_scope на публичные цели." if owner else "")
        + "\n"
        "1. " + _VERDICT_MATRIX + "\n"
        "2. " + _ROE + "\n"
        "3. ПОРЯДОК ИНСТРУМЕНТОВ: scope_check → recon_assets(zones) [только "
        "адреса класса owner] → recon_subdomains / recon_wayback → "
        "recon_internetdb → recon_oas / recon_sourcemaps → vuln_scan"
        "(mode=passive) → cve_intel / cve_lookup → exploit_match(report="
        "report_file) → shotgun_check(finding={host, port, service}) — только "
        "check-only (сервер принудительно; на пульте в bb — по RoE) → "
        "scan_report.\n"
        "4. " + _LIFECYCLE + "\n"
        "5. " + _EVIDENCE_STD + "\n"
        "6. КУДА ПИСАТЬ: " + where + "\n"
        "7. " + _STATUSES + "\n"
        "ЧЕГО НЕ ДЕЛАТЬ: не эксплуатировать (нет записи, доставки, брута), не "
        "обходить PDP, не менять режим без приказа, не подавать отчёт "
        "самостоятельно, не сохранять секреты и PII, не тратить бюджет на "
        "out_of_scope_classes, не возвращаться к закрытым гипотезам без новых "
        "данных (не более 2 попыток одной формы пробы)."
    )


# ---------------------------------------------------------------------------
# combat_engagement: Combat
# ---------------------------------------------------------------------------

def _t_combat_engagement(plan: str, args: dict, owner: bool = False) -> str:
    target = (args.get("target") or "").strip()
    title = (f"COMBAT-ENGAGEMENT по {target}" if target else "COMBAT-ENGAGEMENT")
    consent = (
        "1. СОГЛАСИЕ СО СРОКОМ (targets.json): запись цели — zone "
        "(public / private / onion), назначение (purpose), consent.given=true, "
        "expires — конец окна работ; для своих активов — owner_override=true "
        "или purpose=own_asset (только на пульте владельца). Подписчик: "
        "scope_create → scope_add_target (действует сразу) → scope_status. "
        "Истёк срок — consent_expired: стоп; продлевает только владелец."
    )
    flash = ""
    if owner:
        flash = (
            "4. «ВСПЫШКА» T0→T6 (flash_run; только combat + allowlist + прямое "
            "поручение; на цели IMPLANT_LAB=1): T0 базлайн — forensics_snap без "
            "approve → T1 steal_sim + snap (контроль при работающей защите) → "
            "T3 defender status → exclude → snap (ВСПЫШКА) → T4 steal_sim при "
            "слепом Defender + snap → T5 EICAR: обычная папка (детект) против "
            "excluded (тишина) → T6 restore + финальный snap. Правила: T0 ДО "
            "T3, T6 ПОСЛЕ T3; EICAR — безвредный эталон; никогда не оставлять "
            "T3 без T6; forensics-снимки не удалять (доказательная база AAR).\n"
            "5. EVIDENCE PIPELINE: flash_snaps(target) → evidence_build(target) "
            "→ evidence_latest.tar.gz → нода-родитель → Mac; run_id / sig / "
            "evidence_sha — из build_report. Маскирование всегда: пароли "
            "первые3***, кошельки 46TSXF…uRqp, TASK_KEY никогда.\n"
        )
    rollback = (
        "6. ОТКАТ СОСТОЯНИЯ: "
        + ("sim_defender mode=restore (T6) после T3; brute_control / "
           "fleet_control stop и stalking_stop — по поручению; " if owner else "")
        + "удалить свои тестовые записи, вернуть изменённые файлы "
          "(Directus-пак: скачать оригинал → md5 → проба → верификация → "
          "восстановление), снять согласие по окончании (expires/consent)."
    )
    report = (
        "7. ОТЧЁТ ЗАКАЗЧИКУ: build_report(run_id, format=md|csv|html|json) и "
        "scan_report(target); состав: основание (RoE), методика и режимы, "
        "находки с evidence (маркеры, run_id/sig), ограничения (что не "
        "проверялось и почему), рекомендации с приоритетом; без токенов, "
        "паролей, cookies, PII."
        + (" Отчёт и досье — в Combat/, журнал — в оперативной карточке, "
           "пересборка обзоров (refresh_operational_views.py, "
           "refresh_focus_views.py --write)." if owner else "")
    )
    fix = (
        "8. ПРОВЕРКА ИСПРАВЛЕНИЙ (fix_verification из скилл базы знаний, "
        "references/analysis/fix_verification.md): находка → патч заказчика → "
        "повторный прогон тем же инструментом (vuln_scan passive; "
        "shotgun_check — check-only или по allowlist) → confirmed closed / "
        "still open / partial; результат — в карточку находки с датой и "
        "evidence; серьёзность — по severity_calibration («downgrade, don't "
        "delete»)."
    )
    return (
        f"{title}: полный цикл по согласованной цели. ТРИ ГЕЙТА перед каждым "
        "активным действием: 1) прицел — режим engagement.json = combat (стенды "
        "— own; в bb лаб-модули запрещены); 2) реестр — цель в targets.json с "
        "согласием и сроком / в allowlist подписки; 3) approve — человек "
        "подтвердил (окно работ + прямое поручение; авто-approve — не "
        "разрешение). Чек-лист: combat? → allowlist? → approve? → маскирую? → "
        "аудит?\n"
        "0. КАРТОЧКА ENGAGEMENT ДО ПЕРВОГО ЗАПРОСА"
        + (" (досье в 10_Wiki/Кибербезопасность/Combat/)" if owner else "")
        + ": RoE (что можно и что нельзя), скоуп и deny, окно работ (даты и "
          "время), критерии приёмки (что заказчик считает результатом), "
          "разрешённые классы и exploit_allowed, pace и бюджет, контакты, план "
          "отката; строка в реестр главной заметки ветки; задача на доску "
          "lab-board со ссылкой на досье.\n"
        + consent + "\n"
        "2. РАЗВЕДКА И СКАН: recon_assets / recon_subdomains / recon_wayback → "
        "recon_internetdb → recon_oas / recon_sourcemaps → vuln_scan"
        "(mode=passive) → cve_intel / cve_lookup → exploit_match.\n"
        "3. ПРОВЕРКА И УДАР: shotgun_check(finding={host, port(целое), "
        "service}, tenant) — боевая фаза только по цели из allowlist (вне — "
        "target_not_in_allowlist). Вердикт по маркеру (id, echo, созданный "
        "файл), не по сигнатуре. "
        + ("CVE-паки: M1–M4, M6–M8 — read-only/пассивные; M5 php2shell, M9 "
           "Directus и onion debug-console — активные, только combat + "
           "allowlist + поручение; неудача — вернуться к скану, пополнить "
           "векторы (exploit_match), повторять до delivered или исчерпания "
           "векторов." if owner else
           "Не удалось — вернуться к скану, пополнить векторы (exploit_match), "
           "повторить до delivered или исчерпания векторов.") + "\n"
        + flash + rollback + "\n"
        + report + "\n"
        + fix + "\n"
        "9. МОНИТОРИНГ: schedule_add(tenant, target, every_hours) → "
        "schedule_results(tenant, job_id).\n"
        "ЧЕГО НЕ ДЕЛАТЬ: не менять режим без приказа; не обходить PDP и "
        "approve; не запускать T3 без T0; не оставлять T3 без T6; не удалять "
        "forensic-снимки; не спамить SSH на ноды."
    )


# ---------------------------------------------------------------------------
# lab_own: свои активы и стенды
# ---------------------------------------------------------------------------

def _t_lab_own(plan: str, args: dict, owner: bool = False) -> str:
    target = (args.get("target") or "").strip()
    title = (f"СВОИ АКТИВЫ И СТЕНДЫ (режим own): {target}" if target
             else "СВОИ АКТИВЫ И СТЕНДЫ (режим own)")
    if not owner:
        return (
            title + ". В подписке режим own недоступен: приватные диапазоны "
            "(127/8, 10/8, 172.16/12, 192.168/16, 169.254/16) и loopback не "
            "могут быть целями — PDP отказывает (private_no_consent, "
            "metadata_denied). Свои активы проверяйте в combat: письменное "
            "разрешение → scope_create → scope_add_target → scope_status; "
            "запись согласия в реестре targets.json ведёт платформа. DNS-PIN "
            "и явный egress обеспечивает платформа (PDP fail-closed: цель не "
            "резолвится — dns_error; маршрут выхода задаёт владелец) — не "
            "подменять резолв и не открывать обходные маршруты. onion — только "
            "по программе, в bb onion не сканируется. owner_override — "
            "инструмент владельца пульта, подписчику не доступен. Запрещено "
            "всегда: metadata 169.254.169.254, инфраструктура «Картечи», чужие "
            "активы. Сценарий — combat_engagement."
        )
    return (
        title + ". Режим engagement.json = own — для приватных сетей, "
        "loopback-стендов, своих доменов и onion-стендов; режим меняет только "
        "владелец.\n"
        "1. СОГЛАСИЕ (targets.json): private/loopback — запись zone=private, "
        "consent.given=true, expires (срок стенда), purpose (стенд/лаба); "
        "onion — zone=onion + consent; без записи PDP отвечает private_no_consent "
        "/ onion_no_consent, истёк срок — consent_expired. Согласие даётся один "
        "раз на engagement с окном и сроком — внутри окна не переспрашивать.\n"
        "2. OWNER_OVERRIDE ДЛЯ СВОИХ ДОМЕНОВ — только локально на пульте: "
        "запись owner_override=true или purpose=own_asset с согласием; на "
        "сервере и в подписке не применяется. Свои домены = защищаемые активы: "
        "без override PDP отвечает own_asset_no_override.\n"
        "3. DNS-PIN: перед запросом фиксируется резолв цели; PDP с resolve "
        "fail-closed — адреса нет → dns_error; имя, резолвящееся в приватный "
        "диапазон или metadata, — отказ. Не подменять резолв и не ходить по IP "
        "в обход имени.\n"
        "4. ЯВНЫЙ EGRESS: трафик к цели — только через заданный владельцем "
        "маршрут выхода (tor SOCKS, релей, прямой для стенда); маршрут "
        "фиксируется в конфиге egress и не меняется без поручения; "
        "обходные прямые маршруты не открывать. Этап 2 модернизации (согласие/"
        "срок, DNS-pin, явный egress) — следить за docs/SPEC-UPGRADE-STAGES.md.\n"
        "5. ЗАПРЕЩЕНО ВСЕГДА: metadata 169.254.169.254 (metadata_denied "
        "безусловно), инфраструктура «Картечи» (onion-адреса, серверы, API, "
        "внутренняя сеть), чужие активы, обход PDP/self_guard.\n"
        "6. ИНСТРУМЕНТЫ: vuln_scan → shotgun_check (боевая фаза по цели из "
        "allowlist) → лаб-модули steal_capture / sim_defender / flash_run "
        "(двойной гейт: combat|own + allowlist + поручение; IMPLANT_LAB=1 на "
        "стенде) → flash_snaps → evidence_build → build_report.\n"
        "7. ОТКАТ И ОТЧЁТ: как в combat_engagement — T6 restore, снятие "
        "наблюдения, снятие согласия, отчёт заказчику, проверка исправлений "
        "(fix_verification)."
    )


# ---------------------------------------------------------------------------
# notes_bridge: результаты в память
# ---------------------------------------------------------------------------

def _t_notes_bridge(plan: str, args: dict, owner: bool = False) -> str:
    if not owner:
        return (
            "РЕЗУЛЬТАТЫ В ПАМЯТЬ (подписка): досье программ, задачи лаборатории и "
            "регламенты скилл RoE — контур владельца платформы, туда их переносит "
            "владелец. Ваш артефакт — отчёт scan_report(target, format=md) или "
            "build_report(run_id) и вердикты с evidence: маркер или переход "
            "состояния, время UTC, версия компонента, run_id/sig, что именно не "
            "проверено. Три состояния закрытия по скилл RoE §3: подтверждено "
            "(воспроизведение + impact + evidence) / отклонено (с именованным "
            "контролем) / доказательный разрыв (open_proof_gap — не "
            "превращать в «отклонено»). В отчёт — без токенов, паролей, "
            "cookies, PII и серверных путей; секреты из recon_sourcemaps "
            "описывать по типу и расположению, без значения. Вернитесь в "
            "сценарий: bb_program / combat_engagement."
        )
    return (
        "РЕЗУЛЬТАТЫ В ПАМЯТЬ (пульт владельца): каноническая карточка — в "
        "заметки, задача — на задачи лаборатории, статус находки — по скилл RoE §3.\n"
        "1. КУДА: досье цели — 10_Wiki/Кибербезопасность/Bug Bounty/<Программа>.md "
        "(BB) или Combat/<Engagement>.md (Combat); разведка — датированные "
        "подразделы «### <дата> — <что>»; сырьё и evidence-файлы — в рабочую "
        "папку проекта (~/notes/programs, ~/notes/lab/"
        "Combat), в vault — ссылки и выводы. Пишут через скилл заметки.\n"
        "2. ФОРМАТ ЗАПИСИ (скилл журнала программы): ### <дата> — <имя> [статус] / "
        "Гипотеза / Поверхность (только свои или разрешённые объекты) / Прогон "
        "(UTC, инструмент, маркировка) / Baseline / Результат (переход "
        "состояния, не статус-код) / Evidence (путь, sha256, редакт "
        "Authorization/Cookie/PII) / Вердикт (словарь скилл RoE: confirmed / "
        "protected / not-reproduced / false-positive-risk / …) / Следующий "
        "шаг. Один прогон = одна запись.\n"
        "3. СТАТУС НАХОДКИ (скилл RoE §3): кандидат → в проверке → подтверждено "
        "(воспроизведение + impact + scope + evidence) / отклонено (только с "
        "именованным контролем) / не воспроизвелось / доказательный разрыв "
        "(open_proof_gap — needs_follow_up, легальный итог, не стирать и не "
        "превращать в «отклонено»). Подтверждённые переносятся в «Доказанные "
        "уязвимости» с сохранением истории; кандидаты живут в «Находки, "
        "требующие доказательств».\n"
        "4. РЕЕСТР ВЕКТОРОВ: векторы и гипотезы по цели — в её досье, реестр "
        "гипотез OPEN/CLOSED с решающим доказательством; кросс-целевые "
        "паттерны (класс, решающее условие, программы, ссылка на досье) — в "
        "«Реестр векторов» хаба BB (Bug Bounty — программы и выплаты); вектор "
        "по одной цели остаётся в её досье.\n"
        "5. ЗАДАЧА НА ДОСКЕ lab-board: kanban_create(board=\"lab-board\", "
        "tenant=\"lab-board\", assignee=<профиль с лабораторными скиллами>); в "
        "теле — ссылка на досье/оперативку и краткий критерий готовности. "
        "Статусы находок и триажа в канбан не переносить; задачи лабы — только "
        "на lab-board.\n"
        "6. ОПЕРАТИВНАЯ КАРТОЧКА: 20_Operational/Задачи/Активные/<…> — "
        "исследование.md — журнал этапов, блокеры, ожидание триажа, решения "
        "владельца; записи старше 7 дней уплотнять (заметки-log-compaction), "
        "подтверждённые находки и evidence-ссылки не сжимать. После записи — "
        "перечитать, refresh_operational_views.py + refresh_focus_views.py "
        "--write.\n"
        "7. ОДИН ПИСЕЦ: субагенты в заметки не пишут — сдают результат "
        "файлом или ответом; родитель дедуплицирует, сверяет с "
        "вердикт-матрицей и вносит сам.\n"
        "8. ЧТО НЕ ПИШУТ В ХРАНИЛИЩЕ: секреты (токены, пароли, cookies, ключи, "
        "TASK_KEY, bearer лицензии) — только файлы 0600 вне vault; чужие PII — "
        "редактировать (токены, телефоны, email); маски: пароли первые3***, "
        "кошельки 46TSXF…uRqp. Не писать «подтверждено» без evidence; "
        "ожидание триажа не превращать в результат."
    )


# ---------------------------------------------------------------------------
# incident_stop: когда остановиться немедленно
# ---------------------------------------------------------------------------

def _t_incident_stop(plan: str, args: dict, owner: bool = False) -> str:
    rollback = (
        "sim_defender mode=restore (T6), если была T3; brute_control / "
        "fleet_control stop и stalking_stop — по поручению; " if owner else "")
    return (
        "НЕМЕДЛЕННЫЙ СТОП: когда остановиться и что делать (любой сигнал — "
        "стоп, а не «проверить ещё раз»). Сигналы:\n"
        "1. ВЫХОД ЗА SCOPE: ответ или редирект увёл на актив вне разрешения "
        "(поддомен, соседний IP, CDN/хостинг не в scope); цель вне allowlist — "
        "target_not_in_allowlist; актив вне scope_domains профиля — "
        "out_of_scope.\n"
        "2. СЛУЖЕБНЫЕ АДРЕСА: цель резолвится в приватный диапазон (127/8, "
        "10/8, 172.16/12, 192.168/16, 169.254/16) или metadata "
        "169.254.169.254; ответ похож на облачный metadata (учётные данные, "
        "instance-id); цель — инфраструктура «Картечи».\n"
        "3. ПРИЗНАК DoS: рост 5xx и таймаутов, деградация, ошибки доступности, "
        "тяжёлые ответы; memory-corruption эксплойт с непрерывным потоком — "
        "не пытаться (сегфолт цели = DoS = провал Zero Harm).\n"
        "4. ЧУЖИЕ PII И СЕКРЕТЫ: в ответе реальные персональные, платёжные "
        "данные или чужие креды — не копировать, не выводить, не сохранять.\n"
        "5. ОТКАЗ PDP / SELF_GUARD: любой ответ «цель запрещена: …» — не "
        "повторять и не обходить (другое имя, IP или маршрут = обход).\n"
        "6. ВЫХОД ЗА ОКНО: истёк expires (consent_expired), исчерпан бюджет "
        "запросов, класс вне разрешённых, запрос вне окна работ.\n"
        "ДЕЙСТВИЯ:\n"
        "- СТОП: прекратить запросы к цели немедленно; не повторять вызов, не "
        "менять режим и аргументы «для проверки».\n"
        "- ОТКАТ: " + rollback + "вернуть изменённые файлы (Directus-пак — "
        "restore оригинала), удалить свои тестовые записи; из evidence и "
        "forensics ничего не удалять.\n"
        "- ЗАПИСАТЬ: время UTC, цель, инструмент, аргументы без секретов, код "
        "решения PDP (decision_id, reason), что увидели; аудит "
        "audit/decisions.jsonl пишется автоматически — не редактировать.\n"
        "- ДОЛОЖИТЬ ВЛАДЕЛЬЦУ: что произошло, что остановлено, в каком "
        "состоянии цель, decision_id / run_id, что предлагаете дальше. "
        "Дальше — только по прямому указанию владельца.\n"
        "НИКОГДА: не обходить PDP (fail-closed), не менять engagement mode без "
        "приказа, не запускать T3 без T0, не оставлять T3 без T6, не удалять "
        "forensic-снимки, не продолжать «чтобы подтвердить»."
    )


# ---------------------------------------------------------------------------
# Реестр промтов
# ---------------------------------------------------------------------------

def _t_scope_onboarding(plan: str, args: dict, owner: bool = False) -> str:
    tenant = (args.get("tenant") or "").strip()
    return (
        "Допуск целей доступен только в тарифе combat. Удар возможен только "
        "по цели из allowlist подписки; цель вносится вами и действует сразу.\n"
        "Порядок:\n"
        "1. scope_create(tenant) — открыть список целей. "
        "tenant = идентификатор подписчика из ответа initialize"
        + (f" ({tenant})." if tenant else ".") +
        " Другой tenant шлюз отклонит.\n"
        "2. Статус операций — scope_status(tenant).\n"
        "3. scope_add_target(tenant, node_id, target=<числовой "
        "IP или строгая сеть>) — внести цель. Сеть /0 не принимается.\n"
        "4. Сразу после внесения цель доступна shotgun_check(tenant=<ваш "
        "tenant>); по цели вне allowlist вызовы возвращают "
        "target_not_in_allowlist и ничего не выполняют.\n"
        "5. Регулярная перепроверка подтверждённой цели — schedule_add(tenant, "
        "target=<одиночный IP>, every_hours=24): сервер сам запускает пассивный "
        "vuln_scan по расписанию; что изменилось — schedule_results(tenant, "
        "job_id).\n"
        "Инфраструктура платформы и приватные диапазоны — запрещённые цели. "
        "Только цели с письменным разрешением владельца или свои активы.\n"
    )


PROMPTS = [
    {
        "name": "orient",
        "description": "Подключился к «Картечи»: что доступно на тарифе и с чего начать.",
        "min_plan": "passive",
        "arguments": [],
        "build": _t_orient,
    },
    {
        "name": "scope_check",
        "description": "Проверка допустимости цели: разрешение, запрещённые цели, приватные диапазоны.",
        "min_plan": "passive",
        "arguments": [
            {"name": "target", "description": "Цель: домен, URL или IP.", "required": True},
        ],
        "build": _t_scope_check,
    },
    {
        "name": "recon_passive",
        "description": "Пассивная разведка: internetdb → субдомены и wayback → sourcemaps → oas → карточки CVE.",
        "min_plan": "passive",
        "arguments": [
            {"name": "target", "description": "Цель: домен, URL или IP.", "required": True},
        ],
        "build": _t_recon_passive,
    },
    {
        "name": "vuln_triage",
        "description": "Найти и приоритизировать уязвимости (bb+): vuln_scan → cve_intel/cve_lookup → KEV/EPSS.",
        "min_plan": "bb",
        "arguments": [
            {"name": "target", "description": "Цель: домен, URL или IP.", "required": True},
        ],
        "build": _t_vuln_triage,
    },
    {
        "name": "verify_finding",
        "description": "Проверка находки через shotgun_check: на bb — check-only, на combat — с боевой фазой по allowlist (bb+).",
        "min_plan": "bb",
        "arguments": [
            {"name": "target", "description": "Цель: домен, URL или IP.", "required": True},
            {"name": "finding_id", "description": "Идентификатор находки из результатов vuln_scan (опционально).", "required": False},
        ],
        "build": _t_verify_finding,
    },
    {
        "name": "build_report",
        "description": "Итоговый отчёт по run_id удара через build_report (combat).",
        "min_plan": "combat",
        "arguments": [
            {"name": "target", "description": "Цель: домен, URL или IP.", "required": True},
        ],
        "build": _t_build_report,
    },
    {
        "name": "limits_and_billing",
        "description": "Лимиты тарифа, поведение при 429/403 и порядок продления подписки.",
        "min_plan": "passive",
        "arguments": [],
        "build": _t_limits_and_billing,
    },
    {
        "name": "scope_onboarding",
        "description": "Допуск целей подписчика: список целей, внесение и подтверждение (combat).",
        "min_plan": "combat",
        "arguments": [
            {"name": "tenant", "description": "Идентификатор списка целей подписчика (из ответа initialize).", "required": False},
        ],
        "build": _t_scope_onboarding,
    },
    # --- навигационный слой ---
    {
        "name": "start_here",
        "description": "Ориентация: что такое «Картечь», режимы passive|bb|own|combat, что решает PDP, правила approve, скиллы, память, окно работ, первый шаг по цели.",
        "min_plan": "passive",
        "arguments": [],
        "build": _t_start_here,
    },
    {
        "name": "tool_map",
        "description": "Карта инструментов по фазам: разведка → скан → проверка → допуск/расписание → отчёты (на пульте — и приватный контур): что, когда, режим, гейт, что дальше.",
        "min_plan": "passive",
        "arguments": [],
        "build": _t_tool_map,
    },
    {
        "name": "bb_program",
        "description": "BB-кампания: профиль программы, вердикт-матрица до зонда, RoE, порядок инструментов, check-only, evidence, куда писать, статусы находок (bb+).",
        "min_plan": "bb",
        "arguments": [
            {"name": "target", "description": "Программа/домен (опционально).", "required": False},
        ],
        "build": _t_bb_program,
    },
    {
        "name": "combat_engagement",
        "description": "Combat: карточка engagement до первого запроса, согласие со сроком, три гейта, удар по allowlist, «Вспышка» T0→T6, evidence, откат, отчёт, fix_verification (combat).",
        "min_plan": "combat",
        "arguments": [
            {"name": "target", "description": "Цель engagement (опционально).", "required": False},
        ],
        "build": _t_combat_engagement,
    },
    {
        "name": "lab_own",
        "description": "Свои активы и стенды (режим own): consent для private/loopback/onion, owner_override, DNS-pin, явный egress, что запрещено всегда (combat).",
        "min_plan": "combat",
        "arguments": [
            {"name": "target", "description": "Стенд/актив (опционально).", "required": False},
        ],
        "build": _t_lab_own,
    },
    {
        "name": "notes_bridge",
        "description": "Как результаты попадают в память: карточка в заметки, задача на задачи лаборатории, реестр векторов, статус находки по скилл RoE §3, что в хранилище не пишут.",
        "min_plan": "passive",
        "arguments": [],
        "build": _t_notes_bridge,
    },
    {
        "name": "incident_stop",
        "description": "Когда остановиться немедленно (выход за scope, metadata/приватный IP, DoS, чужие PII, отказ PDP) и что делать: стоп, откат, запись, доклад владельцу.",
        "min_plan": "passive",
        "arguments": [],
        "build": _t_incident_stop,
    },
]

# Темы инструмента guide = навигационные промты (для клиентов без prompts/get).
GUIDE_TOPICS = ["start_here", "tool_map", "bb_program", "combat_engagement",
                "lab_own", "notes_bridge", "incident_stop"]


def guide_text(topic: str, plan: str, owner: bool = False) -> str:
    """Текст навигационного промта по topic — тот же, что prompt_get.

    Неизвестная тема — UnknownPromptError со списком допустимых; тема,
    недоступная на тарифе, — PromptNotAvailableError (как prompts/get)."""
    topic = str(topic or "").strip()
    if topic not in GUIDE_TOPICS:
        raise UnknownPromptError(
            f"Неизвестный topic {topic!r}. Допустимы: " + ", ".join(GUIDE_TOPICS) + ".")
    return prompt_get(topic, plan, {}, owner=owner)["messages"][0]["content"]["text"]


def _find_prompt(name: str) -> dict:
    for p in PROMPTS:
        if p["name"] == name:
            return p
    raise UnknownPromptError(
        f"Промт {name!r} не найден. Доступные: "
        f"{', '.join(p['name'] for p in PROMPTS)}.")


def prompts_list(plan: str) -> list[dict]:
    """Список промтов по MCP-спеке, отфильтрованный по тарифу."""
    rank = _rank(plan)
    out = []
    for p in PROMPTS:
        if PLAN_RANK[p["min_plan"]] > rank:
            continue
        out.append({
            "name": p["name"],
            "description": p["description"],
            "arguments": [dict(a) for a in p["arguments"]],
        })
    return out


def prompt_get(name: str, plan: str, args: dict | None = None,
               owner: bool = False) -> dict:
    """Текст промта по MCP-спеке. Ошибки — понятные исключения.

    owner=True — текст для пульта владельца (приватный контур включён):
    добавляются разделы о приватных инструментах, скиллах агента и заметках.
    Шлюз подписчиков вызывает без флага."""
    if not isinstance(owner, bool):
        owner = bool(owner)
    rank = _rank(plan)
    p = _find_prompt(name)
    if PLAN_RANK[p["min_plan"]] > rank:
        raise PromptNotAvailableError(
            f"Промт {name!r} требует тариф {p['min_plan']} и выше; "
            f"ваш тариф: {plan}. Оформите повышение у оператора «Картечи».")
    args = dict(args or {})
    missing = [a["name"] for a in p["arguments"]
               if a["required"] and not args.get(a["name"])]
    if missing:
        raise MissingArgumentError(
            f"Промт {name!r}: не переданы обязательные аргументы: "
            f"{', '.join(missing)}.")
    text = p["build"](plan, args, owner=owner)
    return {
        "description": p["description"],
        "messages": [
            {"role": "user", "content": {"type": "text", "text": text}},
        ],
    }


# ---------------------------------------------------------------------------
# Дополнения к описаниям инструментов
# ---------------------------------------------------------------------------

def tool_hints() -> dict[str, str]:
    """Что делает инструмент, чего НЕ делает, нужен ли approve, следующий шаг.

    Покрывает все инструменты подписки (объединение тарифов passive/bb/combat).
    Формулировки — по фактическому поведению сервера, а не по замыслу.
    """
    return {
        "guide": (
            "Делает: возвращает текст навигационного промта по topic "
            "(start_here, tool_map, bb_program, combat_engagement, lab_own, "
            "notes_bridge, incident_stop) — тот же, что prompts/get, для "
            "клиентов без prompts/get. НЕ делает: ничего не запускает, цели "
            "нет, сети нет. approve не нужен; доступен на всех тарифах. "
            "Следующий шаг: действовать по выбранному сценарию."
        ),
        "recon_internetdb": (
            "Делает: порты, CPE и CVE по IP из InternetDB/Shodan (напрямую, "
            "через хоп или приватный релей), geo/ASN из ip-api, известные "
            "хосты из HackerTarget — без запросов к цели и без ключа. НЕ "
            "делает: не сканирует порты сам, не подтверждает уязвимость. "
            "approve не нужен (read-only). Следующий шаг: cve_lookup/cve_intel "
            "по найденным CVE."
        ),
        "recon_sourcemaps": (
            "Делает: собирает .js.map со страниц цели, извлекает исходники, "
            "эндпоинты и опубликованные секреты (read-only GET к цели). НЕ "
            "делает: не использует найденные секреты для входа, не "
            "эксплуатирует. approve не нужен. Следующий шаг: recon_oas, "
            "фиксация секретов как находки без полного значения в отчёте."
        ),
        "recon_oas": (
            "Делает: карта API по /openapi.json и 422-схемам, DB-liveness "
            "дифференциал (read-only). НЕ делает: не вызывает методы API и не "
            "меняет данные. Отличает «спеки нет» (перечисляет проверенные "
            "пути) от ошибки сети. approve не нужен. Следующий шаг: триаж "
            "эндпоинтов, vuln_scan на тарифе bb и выше."
        ),
        "window_detect": (
            "Делает: детектор периодических окон активности по готовому логу "
            "(read-only). Работает только с файлом, который уже лежит в "
            "findings/ на сервере; загрузка своих логов через MCP не "
            "поддерживается. approve не нужен. Для удалённого подписчика без "
            "готового файла на сервере шаг пропускается."
        ),
        "cve_lookup": (
            "Делает: карточка CVE — EPSS, KEV, PoC-флаги, описание из "
            "локальной базы; при промахе — живой запрос NVD с пометкой NVD "
            "(live). НЕ делает: не проверяет применимость к цели и не "
            "обновляет базу. approve не нужен (read-only). Следующий шаг: "
            "приоритизация KEV > EPSS ≥ 0.5 > PoC > CVSS."
        ),
        "cve_intel": (
            "Делает: сверка с NVD, CISA KEV и OSV.dev — карточка CVE, CVSS, "
            "known-exploited статус, EPSS; поиск по пакету (ecosystem/package/"
            "version); свежие записи source=kev|nvd. НЕ делает: не проверяет "
            "цель и не запускает проверок; холодный запрос занимает секунды. "
            "approve не нужен. Следующий шаг: verify_finding через "
            "shotgun_check (bb+)."
        ),
        "exploit_match": (
            "Делает: read-only очередь кандидатов по отчёту сканера — "
            "report=<report_file из ответа vuln_scan>; сортировка "
            "KEV > EPSS ≥ 0.5 > PoC > CVSS, флаг needs_config_check у "
            "кандидатов с жёсткими условиями окружения. НЕ делает: ничего не "
            "запускает; очередь — только план. approve не нужен. Следующий "
            "шаг: проверка кандидатов через shotgun_check."
        ),
        "recon_subdomains": (
            "Делает: субдомены через crt.sh (certificate transparency, "
            "ретраи, фолбэк RapidDNS) и резолв живых имён. Пассивно: запросы "
            "только к публичным базам и DNS, самой цели — ноль пакетов. "
            "approve не нужен. Следующий шаг: recon_wayback, выбор живых "
            "хостов для дальнейшей разведки."
        ),
        "recon_wayback": (
            "Делает: исторические URL цели из Wayback Machine (CDX), только "
            "ответы 200; помечает интересное: admin/backup/config/api/login/"
            "dev. Пассивно: запрос только к web.archive.org. approve не нужен. "
            "Следующий шаг: проверять помеченные пути в рамках scope."
        ),
        "recon_assets": (
            "Делает: для 1-10 зон собирает субдомены из публичных источников "
            "(crt.sh/certspotter/hackertarget/rapiddns — по очереди до "
            "первого непустого), резолвит их (wildcard-фильтр) и определяет "
            "владельца каждого уникального IPv4 через RIPEstat: ASN, holder, "
            "класс owner (ASN владельца программы или его имя в holder) / "
            "cdn_cloud (известные CDN и облака) / other. Полный отчёт — "
            "findings/recon_assets/, в ответе — компактная сводка "
            "(hosts_owner, счётчики классов, top_holders). Пассивно: запросы "
            "только к публичным базам и DNS, самой цели — ноль пакетов. "
            "approve не нужен. Следующий шаг: работать только с адресами "
            "класса owner; прочее — чужая инфраструктура."
        ),
        "vuln_scan": (
            "Делает: единый сканер — InternetDB + активный header-probe "
            "веб-портов + спецэтап (устаревшая PHP, открытые sourcemaps); "
            "найденные CVE обогащаются через cve_intel (NVD CVSS, KEV, OSV). "
            "mode=passive по умолчанию, без PoC; mode=aggressive включает "
            "маркер-подтверждения — только когда это разрешено договором или "
            "правилами программы. В ответе: findings, report_file, cve_intel, "
            "path (direct/waw-hop), partial=true — бюджет времени исчерпан. "
            "Порты — только пересечение списка веб-портов с данными "
            "InternetDB: нестандартный порт проверяйте probe_http. Доступен с "
            "тарифа bb."
        ),
        "shotgun_check": (
            "Делает: прогон CVE-ядра по находке finding={host, port(целое), "
            "service} — принимаются только эти поля. На bb — только проверка "
            "(check-only, сервер принудительно), exploit не выполняется. На "
            "combat — по цели из allowlist подписки (scope_add_target) "
            "выполняется и боевая фаза; "
            "цель вне allowlist отклоняется до запросов к ней "
            "(target_not_in_allowlist). tenant=<ваш tenant из initialize> (combat). "
            "Ответ: summary {result, winner, run_id, sig, metrics}, "
            "allowlist_hit, full_report. Следующий шаг: build_report(run_id)."
        ),
        "probe_http": (
            "Делает: один GET к цели через платформу — статус, Server, "
            "X-Powered-By, размер, probe_sig (в аудите). Только чтение; цель "
            "проходит self_guard и учитывается в лимите целей. approve не "
            "нужен. Следующий шаг: передать найденные порт и заголовки в "
            "shotgun_check."
        ),
        "build_report": (
            "Делает: черновик отчёта по run_id удара — result, winner-модуль "
            "и CVE, metrics, evidence_sha, sig, рекомендация по закрытию; "
            "format=md — тот же черновик в Markdown под формат площадки (Summary, "
            "Steps to Reproduce, Impact, Remediation, Evidence); csv — стадии "
            "таблицей; html — документ без скриптов. НЕ делает: не "
            "выполняет проверок и не собирает улики; черновик перед подачей нужно "
            "проверить. approve не нужен (read-only). Доступен только на тарифе "
            "combat."
        ),
        "scan_report": (
            "Делает: отчёт по последнему скану цели (данные vuln_scan) — "
            "находки по критичности, живые службы, открытые порты, CVE "
            "(InternetDB), CPE; format=md|csv|html|json (по умолчанию md). НЕ "
            "делает: ничего не выполняет и не сканирует — только читает готовый "
            "результат; если скана не было, вернёт отказ. approve не нужен "
            "(read-only). Следующий шаг: передать отчёт клиенту или включить в "
            "итоговый отчёт."
        ),
        "schedule_add": (
            "Делает: задание регулярной перепроверки своей цели — сервер сам "
            "запускает пассивный vuln_scan раз в every_hours (1, 6, 12, 24 или "
            "168 ч; по умолчанию 24), до 10 заданий. Цель — одиночный IP из "
            "подтверждённого allowlist (scope_add_target + подтверждение "
            "владельцем платформы). approve не нужен: по расписанию выполняется "
            "только пассивный скан, без PoC и удара. Первый запуск — в "
            "следующие минуты. Следующий шаг: schedule_results(tenant, job_id)."
        ),
        "schedule_list": (
            "Делает: задания перепроверок подписки — цель, интервал, число "
            "запусков, последний результат и время следующего запуска "
            "(read-only). approve не нужен. Следующий шаг: schedule_results по "
            "нужному job_id или schedule_remove."
        ),
        "schedule_remove": (
            "Делает: удаляет задание перепроверки по job_id вместе с историей "
            "запусков. НЕ делает: не отменяет уже идущий запуск. approve не "
            "нужен (влияет только на задания подписки). Следующий шаг: "
            "schedule_list для проверки."
        ),
        "schedule_results": (
            "Делает: результаты запусков задания (свежие первыми; last — "
            "сколько показать, по умолчанию 3): CVE, порты, находки и отличие "
            "от прошлого запуска — новые и ушедшие CVE, новые и закрытые порты, "
            "новые находки; поле headline — итог одной строкой. НЕ делает: "
            "ничего не запускает. approve не нужен (read-only). Следующий шаг: "
            "по новым CVE — cve_intel/cve_lookup, по находкам — verify_finding."
        ),
        "scope_create": (
            "Делает: открывает список целей подписки. Выполняется сразу. "
            "tenant = идентификатор подписчика "
            "из ответа initialize. Следующий шаг: scope_add_target."
        ),
        "scope_add_target": (
            "Делает: вносит цель в allowlist подписки — target обязателен "
            "(числовой IP или строгая сеть, без /0); после подтверждения "
            "владельцем платформы цель доступна ударным инструментам. "
            "approve=true создаёт операцию pending. ОПАСНО: операция меняет "
            "allowlist. Следующий шаг: дождаться подтверждения "
            "(scope_status), затем shotgun_check с tenant."
        ),
        "scope_status": (
            "Делает: цели подписки и статус подтверждений (read-only). НЕ "
            "делает: ничего не меняет. approve не нужен. Следующий шаг: "
            "дождаться подтверждения pending-операций."
        ),
    }
