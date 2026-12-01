"""Executive reporting: Power BI / Grafana-friendly datasets, the Excel workbook and the HTML board pack."""

import csv
import io
from datetime import UTC, datetime
from html import escape
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from app import __version__
from app.services.scoring import SEVERITY_LABELS, TenantData, _hours, risk_row
from app.services.scoring import security_trend as security_trend_rows

Row = dict[str, Any]


# --------------------------------------------------------------------------------------------- datasets


def datasets(a: dict[str, Any], data: TenantData) -> dict[str, list[Row]]:
    """Flat, typed tables. Column names are stable so Power BI models and Grafana panels do not break."""
    sec, risk = a["security"], a["risk"]
    scores = [
        {
            "as_of": a["as_of"],
            "tenant": a["tenant"]["name"],
            "is_sample": a["tenant"]["is_sample"],
            "security_score": sec["score"],
            "security_band": sec["band"],
            "security_change_13w": sec.get("change_13w"),
            "risk_score": risk["score"],
            "risk_band": risk["band"],
            "audit_readiness_pct": a["audit"]["overall_pct"],
            "open_incidents": a["incidents"]["open_total"],
            "key_vendor_exposure": a["vendors"]["key_vendor_exposure"],
            "threat_forecast_change_pct": a["threats"]["total"]["change_pct"],
            "notice": a["notice"],
        }
    ]
    security_trend = security_trend_rows(data)
    risks = [
        risk_row(r, data.as_of)
        | {"inherent_likelihood": r.inherent_likelihood, "inherent_impact": r.inherent_impact}
        for r in data.risks
    ]
    heat = [
        {"kind": kind, **{k: v for k, v in cell.items() if k != "refs"}, "refs": ";".join(cell["refs"])}
        for kind in ("residual", "inherent")
        for cell in risk[f"heatmap_{kind}"]
    ]
    incidents = [
        {
            "ref": i.ref,
            "title": i.title,
            "severity": SEVERITY_LABELS[i.severity],
            "status": i.status,
            "category": i.category,
            "business_unit": i.business_unit,
            "detected_at": i.detected_at.isoformat(),
            "hours_to_acknowledge": _round(_hours(i.detected_at, i.acknowledged_at)),
            "hours_to_contain": _round(_hours(i.detected_at, i.contained_at)),
            "hours_to_resolve": _round(_hours(i.detected_at, i.resolved_at)),
        }
        for i in data.incidents
    ]
    vendors = [{k: v for k, v in row.items() if k != "id"} for row in a["vendors"]["vendors"]]
    threats: list[Row] = []
    for cat in a["threats"]["categories"]:
        for week, value in zip(a["threats"]["weeks"], cat["history"], strict=True):
            threats.append(
                {
                    "week_start": week,
                    "category": cat["category"],
                    "kind": "actual",
                    "count": value,
                    "lower": None,
                    "upper": None,
                }
            )
        for p in cat["forecast"]["points"]:
            threats.append(
                {
                    "week_start": p["week_start"],
                    "category": cat["category"],
                    "kind": "forecast",
                    "count": p["value"],
                    "lower": p["lower"],
                    "upper": p["upper"],
                }
            )
    compliance = [dict(fw) for fw in a["audit"]["frameworks"]]
    tracking = [
        {
            "month": point["month"],
            "framework": t["label"],
            "readiness_pct": point["readiness_pct"],
            "live": bool(point.get("live")),
        }
        for t in a["compliance"]["tracking"]
        for point in t["series"]
    ]
    controls = [
        {
            "framework": c.framework,
            "ref": c.ref,
            "title": c.title,
            "domain": c.domain,
            "owner": c.owner,
            "status": c.status,
            "evidence_fresh": c.evidence_fresh,
            "last_tested": c.last_tested.isoformat() if c.last_tested else None,
        }
        for c in data.controls
    ]
    recs = [
        {k: r[k] for k in ("rank", "priority", "area", "title", "rationale", "expected_effect")}
        | {"actions": " | ".join(r["actions"])}
        for r in a["recommendations"]
    ]
    return {
        "scores": scores,
        "security_trend": security_trend,
        "risks": risks,
        "risk_heatmap": heat,
        "incidents": incidents,
        "vendors": vendors,
        "vulnerabilities": a["vulnerabilities"]["series"],
        "secops_metrics": a["secops"]["series"],
        "threat_signals": threats,
        "compliance": compliance,
        "compliance_tracking": tracking,
        "controls": controls,
        "recommendations": recs,
    }


def _round(value: float | None) -> float | None:
    return round(value, 2) if value is not None else None


def to_csv(rows: list[Row]) -> str:
    buf = io.StringIO()
    if not rows:
        return ""
    writer = csv.DictWriter(buf, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({k: _csv_value(v) for k, v in row.items()})
    return buf.getvalue()


def _csv_value(value: Any) -> Any:
    if isinstance(value, list):
        return ";".join(map(str, value))
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@") and not _is_number(value):
        return "'" + value  # neutralize spreadsheet formula injection
    return value


def _is_number(value: str) -> bool:
    try:
        float(value)
    except ValueError:
        return False
    return True


# --------------------------------------------------------------------------------------------- Excel

HEADER_FILL = PatternFill("solid", fgColor="0F2742")
HEAT_COLORS = {0: "E8F5E9", 1: "C8E6C9", 2: "FFF59D", 3: "FFCC80", 4: "EF9A9A"}


def heat_level(score: int) -> int:
    return 4 if score >= 15 else 3 if score >= 10 else 2 if score >= 5 else 1 if score >= 3 else 0


def excel_report(a: dict[str, Any], data: TenantData) -> bytes:
    wb = Workbook()
    wb.properties.creator = "SecurityPulse"
    wb.properties.lastModifiedBy = "SecurityPulse"
    wb.properties.title = f"SecurityPulse executive report - {a['tenant']['name']}"
    ws = wb.active
    assert ws is not None
    ws.title = "Summary"
    ws["A1"] = "SecurityPulse executive report"
    ws["A1"].font = Font(size=16, bold=True)
    ws["A2"] = f"{a['tenant']['name']} - as of {a['as_of']}"
    ws["A3"] = a["notice"]
    ws["A3"].font = Font(italic=True, color="7A4B00")
    headline = [
        ("Security Score (0-100, higher is better)", a["security"]["score"], a["security"]["band"]),
        ("Enterprise Risk Score (0-100, lower is better)", a["risk"]["score"], a["risk"]["band"]),
        ("Audit readiness (%)", a["audit"]["overall_pct"], a["audit"]["status"]),
        ("Open incidents", a["incidents"]["open_total"], f"{a['incidents']['open_by_severity']}"),
        (
            "Key-vendor exposure (0-100)",
            a["vendors"]["key_vendor_exposure"],
            f"{a['vendors']['by_rating']['high']} high-risk vendors",
        ),
        ("Threat volume forecast, next 4 weeks (%)", a["threats"]["total"]["change_pct"], "vs last 4 weeks"),
    ]
    ws.append([])
    ws.append(["Measure", "Value", "Status"])
    _style_header(ws, 5)
    for row in headline:
        ws.append(list(row))
    ws.append([])
    ws.append(["Framework", "Readiness %", "Status"])
    _style_header(ws, ws.max_row)
    for fw in a["audit"]["frameworks"]:
        ws.append([fw["label"], fw["readiness_pct"], fw["status"]])
    ws.column_dimensions["A"].width = 48
    ws.column_dimensions["B"].width = 14
    ws.column_dimensions["C"].width = 40

    heat = wb.create_sheet("Risk heat map")
    heat["A1"] = "Residual risk heat map (count of active risks)"
    heat["A1"].font = Font(bold=True)
    heat["A2"] = "Likelihood (rows) x Impact (columns)"
    for col_idx, imp in enumerate(range(1, 6), start=2):
        heat.cell(row=3, column=col_idx, value=f"Impact {imp}").font = Font(bold=True)
    for cell in a["risk"]["heatmap_residual"]:
        row = 4 + (5 - cell["likelihood"])
        heat.cell(row=row, column=1, value=f"Likelihood {cell['likelihood']}").font = Font(bold=True)
        target = heat.cell(row=row, column=1 + cell["impact"], value=cell["count"] or None)
        target.fill = PatternFill("solid", fgColor=HEAT_COLORS[heat_level(cell["score"])])
        target.alignment = Alignment(horizontal="center")
    heat.cell(row=10, column=1, value="Cell contents").font = Font(bold=True)
    line = 11
    for cell in a["risk"]["heatmap_residual"]:
        if cell["refs"]:
            heat.cell(row=line, column=1, value=f"L{cell['likelihood']} x I{cell['impact']}")
            heat.cell(row=line, column=2, value=", ".join(cell["refs"]))
            line += 1
    heat.column_dimensions["A"].width = 16

    for name, rows in datasets(a, data).items():
        if name == "scores" or not rows:
            continue
        sheet = wb.create_sheet(name.replace("_", " ").title()[:31])
        cols = list(rows[0])
        sheet.append(cols)
        _style_header(sheet, 1)
        for r in rows:
            sheet.append([_cell(r[c]) for c in cols])
        for idx, col in enumerate(cols, start=1):
            width = max(len(col), *(len(str(r[col])) for r in rows[:50]))
            sheet.column_dimensions[get_column_letter(idx)].width = min(60, width + 2)
        sheet.freeze_panes = "A2"
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _cell(value: Any) -> Any:
    if isinstance(value, list):
        return ";".join(map(str, value))
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@") and not _is_number(value):
        return "'" + value
    return value


def _style_header(ws: Any, row: int) -> None:
    for cell in ws[row]:
        if cell.value is not None:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = HEADER_FILL


# --------------------------------------------------------------------------------------------- board pack (HTML)


def _sparkline(points: list[float], width: int = 520, height: int = 120) -> str:
    if len(points) < 2:
        return ""
    lo, hi = min(points) - 2, max(points) + 2
    step = width / (len(points) - 1)
    coords = " ".join(
        f"{i * step:.1f},{height - (p - lo) / (hi - lo) * height:.1f}" for i, p in enumerate(points)
    )
    return (
        f'<svg viewBox="0 0 {width} {height}" width="100%" height="{height}" role="img" aria-label="Security Score trend">'
        f'<polyline fill="none" stroke="#1f6feb" stroke-width="3" points="{coords}"/></svg>'
    )


def board_html(board: dict[str, Any]) -> str:
    h = board["headline"]
    heat_rows = []
    for lik in range(5, 0, -1):
        cells = []
        for imp in range(1, 6):
            cell = next(c for c in board["heatmap"] if c["likelihood"] == lik and c["impact"] == imp)
            color = "#" + HEAT_COLORS[heat_level(cell["score"])]
            cells.append(f'<td style="background:{color}">{cell["count"] or ""}</td>')
        heat_rows.append(f"<tr><th>L{lik}</th>{''.join(cells)}</tr>")
    readiness = "".join(
        f'<div class="bar"><span>{escape(r["label"])}</span><div><i style="width:{r["readiness_pct"]}%"></i></div><b>{r["readiness_pct"]:.1f}%</b></div>'
        for r in board["readiness"]
    )
    risks = "".join(
        f"<tr><td>{escape(r['ref'])}</td><td>{escape(r['title'])}</td><td>{r['residual_score']}</td><td>{'Overdue' if r['overdue'] else escape(r['status'])}</td></tr>"
        for r in board["top_risks"]
    )
    decisions = "".join(
        f"<li><b>{escape(d['title'])}</b><br><small>{escape(d['area'])} - {escape(d['expected_effect'])}</small></li>"
        for d in board["decisions_requested"]
    )
    narrative = "".join(f"<li>{escape(n)}</li>" for n in board["narrative"])
    trend = _sparkline([t["score"] for t in board["security_trend"]])
    generated = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>SecurityPulse board pack - {escape(board["tenant"]["name"])}</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body{{font-family:Inter,Segoe UI,Arial,sans-serif;color:#0f172a;margin:32px auto;max-width:1040px;padding:0 24px}}
h1{{margin:0;font-size:26px}} h2{{font-size:16px;text-transform:uppercase;letter-spacing:.06em;color:#334155;border-bottom:1px solid #e2e8f0;padding-bottom:6px}}
.notice{{background:#fff7e6;border:1px solid #f5c26b;padding:8px 12px;border-radius:6px;font-size:13px}}
.kpis{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:18px 0}} .kpi{{border:1px solid #e2e8f0;border-radius:10px;padding:14px}}
.kpi b{{font-size:30px;display:block}} .kpi small{{color:#475569}} .grid{{display:grid;grid-template-columns:1fr 1fr;gap:24px}}
table{{border-collapse:collapse;width:100%;font-size:13px}} td,th{{border:1px solid #e2e8f0;padding:6px;text-align:left}}
.heat td{{width:48px;height:34px;text-align:center;font-weight:700}} .bar{{display:grid;grid-template-columns:120px 1fr 60px;gap:8px;align-items:center;margin:6px 0}}
.bar div{{background:#e2e8f0;height:12px;border-radius:6px}} .bar i{{display:block;height:12px;background:#1f6feb;border-radius:6px}}
footer{{margin-top:28px;font-size:12px;color:#64748b}} @media print{{body{{margin:0}} .grid{{break-inside:avoid}}}}
</style></head><body>
<h1>SecurityPulse board pack</h1>
<p>{escape(board["tenant"]["name"])} &middot; data as of {escape(board["as_of"])}</p>
<p class="notice">{escape(board["notice"])}</p>
<div class="kpis">
<div class="kpi"><small>Security Score</small><b>{h["security_score"]["value"]}</b><small>{escape(str(h["security_score"]["band"]))} &middot; {h["security_score"]["change_13w"]:+.1f} in 13 weeks</small></div>
<div class="kpi"><small>Enterprise Risk Score</small><b>{h["risk_score"]["value"]}</b><small>{escape(h["risk_score"]["band"])} (lower is better)</small></div>
<div class="kpi"><small>Audit readiness</small><b>{h["audit_readiness"]["value"]}%</b><small>{escape(h["audit_readiness"]["status"])}</small></div>
<div class="kpi"><small>Open incidents</small><b>{h["open_incidents"]["value"]}</b><small>{h["open_incidents"]["high_severity"]} high severity</small></div>
</div>
<h2>Summary</h2><ul>{narrative}</ul>
<div class="grid"><section><h2>Security Score trend (26 weeks)</h2>{trend}</section>
<section><h2>Residual risk heat map</h2><table class="heat"><tr><th></th><th>I1</th><th>I2</th><th>I3</th><th>I4</th><th>I5</th></tr>{"".join(heat_rows)}</table></section></div>
<div class="grid"><section><h2>Audit readiness by framework</h2>{readiness}</section>
<section><h2>Top residual risks</h2><table><tr><th>Ref</th><th>Risk</th><th>Score</th><th>Status</th></tr>{risks}</table></section></div>
<h2>Decisions requested</h2><ol>{decisions}</ol>
<footer>SecurityPulse {__version__} &middot; {generated}. Print or save as PDF from the browser.</footer>
</body></html>"""
