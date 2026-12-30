# -*- coding: utf-8 -*-
"""report_formats.py — отчёты в Markdown / HTML / CSV.

Один и тот же прогон (удар по run_id) или скан (findings/report_<target>.json)
рендерится в md | csv | html (json — исходные данные, его отдаёт ядро).

Все значения — данные инструмента (заголовки цели, заметки стадий), поэтому:
  - HTML: каждое значение экранируется, скриптов в документе нет (CSP default-src 'none');
  - CSV: ячейка, начинающаяся с = + - @, гасится апострофом (формула в Excel);
  - Markdown: убираются вертикальные черты и переводы строк внутри ячеек.
"""
from __future__ import annotations

import csv
import html
import io

FORMATS = ("json", "md", "csv", "html")
TEXT_FORMATS = ("md", "csv", "html")


def normalize_format(fmt, default="json") -> str:
    f = str(fmt or default).strip().lower()
    if f not in FORMATS:
        raise ValueError("format: json | md | csv | html")
    return f


# --- экранирование ------------------------------------------------------------

def _s(v) -> str:
    if v is None:
        return ""
    if isinstance(v, (list, tuple)):
        return ", ".join(_s(x) for x in v)
    return str(v)


def _md(v, cap: int = 240) -> str:
    return _s(v).replace("\\", "\\\\").replace("|", "\\|") \
        .replace("\r", " ").replace("\n", " ")[:cap]


def _csv_cell(v) -> str:
    s = _s(v)
    # формула в табличном редакторе: гасим ведущие = + - @ и управляющие символы
    if s[:1] in ("=", "+", "-", "@", "\t", "\r"):
        s = "'" + s
    return s


def _csv(header, rows) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(header)
    for r in rows:
        w.writerow([_csv_cell(c) for c in r])
    return buf.getvalue()


_HTML_HEAD = (
    "<!doctype html>\n<html lang=\"ru\">\n<head>\n<meta charset=\"utf-8\">\n"
    "<meta http-equiv=\"Content-Security-Policy\" "
    "content=\"default-src 'none'; style-src 'unsafe-inline'\">\n"
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
    "<title>__TITLE__</title>\n<style>\n"
    "body{font:14px/1.5 -apple-system,'Segoe UI',Roboto,sans-serif;"
    "max-width:960px;margin:32px auto;padding:0 20px;color:#1c1c1e}\n"
    "table{border-collapse:collapse;width:100%;margin:12px 0}\n"
    "th,td{border:1px solid #d9d9de;padding:6px 8px;text-align:left;"
    "vertical-align:top;word-break:break-word}\n"
    "th{background:#f3f3f6}\n"
    ".Critical{color:#a4000f;font-weight:600}.High{color:#b25e00;font-weight:600}"
    ".Medium{color:#7a5b00}.Info{color:#555}\n"
    "code{background:#f3f3f6;padding:1px 4px}h1{font-size:22px}"
    "h2{font-size:17px;margin-top:24px}li{margin:2px 0}\n"
    ".note{color:#555}\n"
    "</style>\n</head>\n<body>\n")


def _e(v) -> str:
    return html.escape(_s(v), quote=True)


def _h(level: int, text: str) -> str:
    return "<h%d>%s</h%d>\n" % (level, _e(text), level)


def _p(text: str, cls: str = "") -> str:
    return "<p%s>%s</p>\n" % ((" class=\"%s\"" % cls) if cls else "", _e(text))


def _table(header, rows, class_col=None) -> str:
    out = ["<table>\n<tr>" + "".join("<th>%s</th>" % _e(h) for h in header) + "</tr>\n"]
    for r in rows:
        cells = []
        for i, c in enumerate(r):
            cls = ""
            if class_col is not None and i == class_col and _s(c) in (
                    "Critical", "High", "Medium", "Info"):
                cls = " class=\"%s\"" % _s(c)
            cells.append("<td%s>%s</td>" % (cls, _e(c)))
        out.append("<tr>" + "".join(cells) + "</tr>\n")
    out.append("</table>\n")
    return "".join(out)


def _ul(items) -> str:
    return "<ul>\n" + "".join("<li><code>%s</code></li>\n" % _e(i) for i in items) + "</ul>\n"


def _document(title: str, body: str) -> str:
    # не %-форматирование: в CSS есть свои «%»
    return (_HTML_HEAD.replace("__TITLE__", _e(title))) \
        + body + "\n</body>\n</html>\n"


# --- скан ---------------------------------------------------------------------

def scan_view(report: dict) -> dict:
    """Нормализованные данные отчёта скана — общие для всех форматов."""
    report = report if isinstance(report, dict) else {}
    passive = (report.get("stages") or {}).get("passive") or {}
    active = (report.get("stages") or {}).get("active") or []
    findings = [f for f in report.get("findings") or [] if isinstance(f, dict)]

    def _lst(key, cap=400):
        v = passive.get(key)
        return [str(x) for x in v if x][:cap] if isinstance(v, list) else []

    ports = []
    raw_ports = passive.get("ports")
    for p in raw_ports if isinstance(raw_ports, list) else []:
        try:
            ports.append(int(p))
        except (TypeError, ValueError):
            continue

    sev_rank = {"Critical": 0, "High": 1, "Medium": 2, "Info": 3}
    findings = sorted(findings, key=lambda f: sev_rank.get(f.get("severity"), 9))
    return {
        "target": _s(report.get("target")),
        "mode": _s(report.get("mode")),
        "ts": _s(report.get("ts")),
        "source": _s(passive.get("source")),
        "passive_ok": bool(passive.get("ok", bool(passive))),
        "passive_note": _s(passive.get("note") or passive.get("detail")),
        "ports": sorted(set(ports))[:200],
        "vulns": _lst("vulns"),
        "cpes": _lst("cpes"),
        "hostnames": _lst("hostnames"),
        "tags": _lst("tags"),
        "services": [s for s in active if isinstance(s, dict)][:50],
        "findings": findings[:200],
        "partial": bool(report.get("partial")),
        "partial_note": _s(report.get("partial_note")),
    }


_SEV = ("Critical", "High", "Medium", "Info")


def _counts(v: dict) -> dict:
    c = {s: 0 for s in _SEV}
    for f in v["findings"]:
        s = _s(f.get("severity")) or "Info"
        c[s if s in c else "Info"] += 1
    return c


def _scan_rows(v: dict) -> list:
    rows = []
    for f in v["findings"]:
        rows.append([_s(f.get("port")), _s(f.get("tech")),
                     _s(f.get("severity")) or "Info", _s(f.get("class")),
                     _s(f.get("cves")), _s(f.get("version")),
                     _s(f.get("note"))])
    for s in v["services"]:
        rows.append([_s(s.get("port")), "service", "Info", "observed", "",
                      _s(s.get("scheme")),
                      "server=%s; x-powered-by=%s" % (
                          _s(s.get("server")) or "—", _s(s.get("powered_by")) or "—")])
    return rows


_SCAN_HEADER = ("port", "tech", "severity", "class", "cves", "version", "note")
# строк находок в текстовых форматах: ответ инструмента ограничен по длине,
# и обрезанный посередине документ хуже короткого полного списка
_ROW_CAP = {"html": 40, "md": 50, "csv": 150}


def _cap_rows(v: dict, fmt: str):
    rows = _scan_rows(v)
    cap = _ROW_CAP[fmt]
    note = ""
    if len(rows) > cap:
        note = ("Показаны первые %d из %d строк; полный набор — format=json "
                "или уточните запрос." % (cap, len(rows)))
        rows = rows[:cap]
    return rows, note


def render_scan(report: dict, fmt: str) -> str:
    """Отчёт по скану цели: md | csv | html."""
    fmt = normalize_format(fmt, "md")
    if fmt == "json":
        raise ValueError("json отдаёт ядро")
    v = scan_view(report)
    c = _counts(v)
    rows, cap_note = _cap_rows(v, fmt)
    title = "Скан %s — %s" % (v["target"] or "—", v["ts"] or "без отметки времени")
    if fmt == "csv":
        return _csv(_SCAN_HEADER, rows) + (
            ("# " + cap_note + "\n") if cap_note else "")
    warn = list([cap_note] if cap_note else [])
    if v["partial"]:
        warn.append("Неполный прогон: " + (v["partial_note"] or "бюджет сети исчерпан"))
    if not v["passive_ok"]:
        # без служебной детали (имена хопов и релея) — её даёт только vuln_scan
        warn.append("Пассивная разведка была недоступна во время этого скана — "
                    "данные InternetDB неполные")
    if fmt == "md":
        out = ["# " + title, "",
               "- Цель: `%s` · режим: %s · источник разведки: %s" % (
                   _md(v["target"]), _md(v["mode"]) or "—", _md(v["source"]) or "—"),
               "- Находки: Critical %d · High %d · Medium %d · Info %d" % (
                   c["Critical"], c["High"], c["Medium"], c["Info"]),
               "- CVE по данным InternetDB: %d · открытые порты: %d · живые службы: %d" % (
                   len(v["vulns"]), len(v["ports"]), len(v["services"])), ""]
        for w in warn:
            out += ["> ⚠ " + _md(w, 400), ""]
        out += ["## Находки", "",
                "| Порт | Технология | Критичность | Класс | CVE | Версия | Заметка |",
                "|---|---|---|---|---|---|---|"]
        for r in rows:
            out.append("| " + " | ".join(_md(x) for x in r) + " |")
        out += ["", "## Открытые порты", "", ", ".join(_md(p) for p in v["ports"]) or "—", ""]
        if v["vulns"]:
            out += ["## CVE (InternetDB)", ""] + ["- %s" % _md(x) for x in v["vulns"]] + [""]
        if v["cpes"]:
            out += ["## CPE", ""] + ["- %s" % _md(x) for x in v["cpes"][:40]] + [""]
        if v["hostnames"]:
            out += ["## Имена хоста", ""] + ["- %s" % _md(x) for x in v["hostnames"][:40]] + [""]
        out += ["## Ограничения", "",
                "- Пассивные CVE — данные InternetDB: подтвердите reachable-поверхность перед выводом.",
                "- mode=passive: PoC не выполнялся."]
        return "\n".join(out) + "\n"
    # html
    body = _h(1, title)
    body += _p("Цель: %s · режим: %s · источник разведки: %s" % (
        v["target"] or "—", v["mode"] or "—", v["source"] or "—"))
    body += _p("Находки: Critical %d · High %d · Medium %d · Info %d · CVE (InternetDB): %d · "
               "открытые порты: %d · живые службы: %d" % (
                   c["Critical"], c["High"], c["Medium"], c["Info"],
                   len(v["vulns"]), len(v["ports"]), len(v["services"])))
    for w in warn:
        body += _p("⚠ " + w, "note")
    body += _h(2, "Находки") + _table(_SCAN_HEADER, rows, class_col=2)
    body += _h(2, "Открытые порты") + _p(
        ", ".join(_s(p) for p in v["ports"]) or "—")
    if v["vulns"]:
        body += _h(2, "CVE (InternetDB)") + _ul(v["vulns"][:40])
    if v["cpes"]:
        body += _h(2, "CPE") + _ul(v["cpes"][:25])
    if v["hostnames"]:
        body += _h(2, "Имена хоста") + _ul(v["hostnames"][:15])
    body += _h(2, "Ограничения") + _p(
        "Пассивные CVE — данные InternetDB: подтвердите reachable-поверхность перед "
        "выводом. mode=passive: PoC не выполнялся.", "note")
    return _document(title, body)


# --- прогон удара ---------------------------------------------------------------

_RUN_HEADER = ("stage", "module", "result", "cve", "note")


def render_run(res: dict, run_id: str, fmt: str, impact: str = "", fix: str = "") -> str:
    """Черновик отчёта по прогону: csv | html (md — отдельный шаблон ядра)."""
    fmt = normalize_format(fmt, "html")
    if fmt not in ("csv", "html"):
        raise ValueError("format прогона: csv | html")
    res = res if isinstance(res, dict) else {}
    w = res.get("winner") if isinstance(res.get("winner"), dict) else {}
    tgt = res.get("target") if isinstance(res.get("target"), dict) else {}
    module, cve = _s(w.get("module")), _s(w.get("cve"))
    result = _s(res.get("result")) or "—"
    stages = [s for s in (res.get("stages") or []) if isinstance(s, dict)][-40:]

    def rows():
        return [[_s(s.get("stage")), _s(s.get("module")), result if i == 0 else "",
                 cve if i == 0 else "", _s(s.get("note"))]
                for i, s in enumerate(stages)]

    if fmt == "csv":
        return _csv(_RUN_HEADER, rows())
    title = "%s:%s — %s%s — %s" % (
        _s(tgt.get("host")), _s(tgt.get("port")), module or "check",
        " (%s)" % cve if cve else "", result)
    body = _h(1, title)
    body += _p("Target: %s:%s (service: %s) · Module: %s%s · Result: %s" % (
        _s(tgt.get("host")), _s(tgt.get("port")), _s(tgt.get("service")) or "—",
        module or "—", ", CVE: " + cve if cve else "", result))
    body += _p("Run: %s · signature: %s · evidence sha: %s" % (
        run_id, _s(res.get("sig")) or "—", _s(res.get("evidence_sha")) or "—"))
    if cve:
        body += _p("Reference: https://nvd.nist.gov/vuln/detail/%s" % cve)
    body += _h(2, "Impact") + _p(impact or "See stages below.")
    body += _h(2, "Remediation") + _p(fix or "Analyse the stages below.")
    body += _h(2, "Evidence — stages") + _table(_RUN_HEADER, rows())
    body += _h(2, "Metrics") + _p(
        "\n".join("%s: %s" % (k, v) for k, v in (res.get("metrics") or {}).items())
        if isinstance(res.get("metrics"), dict) else "")
    body += _h(2, "Limitations") + _p(
        "Draft generated from a single run; the reporter must verify scope and "
        "impact. The target belongs to the reporter or is covered by written "
        "permission.", "note")
    return _document(title, body)
