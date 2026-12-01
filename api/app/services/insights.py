"""Composes the scoring models into the Executive Overview and the board-level summary."""

from typing import Any

from app.config import get_settings
from app.services import scoring
from app.services.recommendations import recommend
from app.services.scoring import TenantData

METRICS_NOTICE = (
    "Scores are internal management metrics calculated by SecurityPulse from the data shown. "
    "They are not an audit opinion, a certification, or an external security rating."
)
SAMPLE_NOTICE = "Sample data for a fictional organization. " + METRICS_NOTICE


def notice(data: TenantData) -> str:
    return SAMPLE_NOTICE if data.tenant.is_sample else METRICS_NOTICE


def analyze(data: TenantData) -> dict[str, Any]:
    """Run every model once; dashboards, reports and BI datasets all read from this result."""
    horizon = get_settings().forecast_horizon_weeks
    threats = scoring.threat_outlook(data, horizon)
    vendors = scoring.vendor_risk(data)
    readiness = scoring.audit_readiness(data.controls)
    incidents = scoring.incident_metrics(data)
    ctx = {"threats": threats, "vendors": vendors, "readiness": readiness, "incidents": incidents}
    return {
        "tenant": {"name": data.tenant.name, "slug": data.tenant.slug, "is_sample": data.tenant.is_sample},
        "as_of": data.as_of.isoformat(),
        "notice": notice(data),
        "security": scoring.security_score(data),
        "risk": scoring.risk_score(data, threats=threats, vendors=vendors),
        "audit": readiness,
        "compliance": scoring.compliance_status(data, readiness),
        "incidents": incidents,
        "vendors": vendors,
        "vulnerabilities": scoring.vulnerability_trends(data, horizon),
        "secops": scoring.secops_metrics(data),
        "threats": threats,
        "recommendations": recommend(data, ctx),
    }


def overview(a: dict[str, Any]) -> dict[str, Any]:
    recs = a["recommendations"]
    vuln = a["vulnerabilities"]
    top_threat = a["threats"]["categories"][0] if a["threats"]["categories"] else None
    return {
        "tenant": a["tenant"],
        "as_of": a["as_of"],
        "notice": a["notice"],
        "security_score": {
            k: a["security"].get(k) for k in ("score", "band", "change_4w", "change_13w", "trend")
        },
        "risk_score": {
            k: a["risk"][k] for k in ("score", "band", "components", "active_risks", "high_residual_risks")
        },
        "audit_readiness": {
            "overall_pct": a["audit"]["overall_pct"],
            "status": a["audit"]["status"],
            "frameworks": [
                {"label": f["label"], "readiness_pct": f["readiness_pct"], "status": f["status"]}
                for f in a["audit"]["frameworks"]
            ],
        },
        "incidents": {
            k: a["incidents"][k] for k in ("open_total", "open_by_severity", "mttr_hours", "mtta_minutes")
        },
        "vendors": {
            "key_vendor_exposure": a["vendors"]["key_vendor_exposure"],
            "by_rating": a["vendors"]["by_rating"],
            "assessments_overdue": a["vendors"]["assessments_overdue"],
            "top": a["vendors"]["vendors"][:3],
        },
        "vulnerabilities": {
            "latest": vuln["latest"],
            "change_4w": vuln.get("change_4w"),
            "forecast_critical_high": vuln.get("forecast_critical_high"),
        },
        "secops": {
            "targets_met": a["secops"].get("targets_met"),
            "targets_total": a["secops"].get("targets_total"),
            "kpis": a["secops"].get("kpis", []),
        },
        "threats": {
            "change_pct": a["threats"]["total"]["change_pct"],
            "top_rising": {"category": top_threat["category"], "change_pct": top_threat["change_pct"]}
            if top_threat
            else None,
        },
        "heatmap": a["risk"]["heatmap_residual"],
        "recommendations": {
            "total": len(recs),
            "by_priority": {p: sum(r["priority"] == p for r in recs) for p in ("P1", "P2", "P3")},
            "top": recs[:5],
        },
    }


def board_summary(a: dict[str, Any]) -> dict[str, Any]:
    """Board-level view: four headline measures, plain-language narrative and the decisions requested."""
    sec, risk, audit, inc, ven = a["security"], a["risk"], a["audit"], a["incidents"], a["vendors"]
    threats = a["threats"]
    weakest = min(audit["frameworks"], key=lambda f: f["readiness_pct"]) if audit["frameworks"] else None
    strongest = max(audit["frameworks"], key=lambda f: f["readiness_pct"]) if audit["frameworks"] else None
    sev12 = inc["open_by_severity"].get("SEV1", 0) + inc["open_by_severity"].get("SEV2", 0)
    narrative = []
    if sec["score"] is not None:
        direction = (
            "improved" if sec["change_13w"] > 0 else "declined" if sec["change_13w"] < 0 else "held steady"
        )
        narrative.append(
            f"Security posture {direction} over the quarter: the Security Score is {sec['score']:.1f} ({sec['band']}), "
            f"{sec['change_13w']:+.1f} points in 13 weeks."
        )
    narrative.append(
        f"Enterprise Risk Score is {risk['score']:.1f} ({risk['band']}), with {risk['high_residual_risks']} of "
        f"{risk['active_risks']} active risks rated high after controls and {risk['overdue_treatments']} treatment plans overdue."
    )
    if weakest and strongest:
        narrative.append(
            f"Audit readiness is {audit['overall_pct']:.1f}% overall; {strongest['label']} is strongest at "
            f"{strongest['readiness_pct']:.1f}% and {weakest['label']} needs attention at {weakest['readiness_pct']:.1f}%."
        )
    narrative.append(
        f"{inc['open_total']} incidents are open ({sev12} high severity); mean time to resolve over 90 days is "
        f"{inc['mttr_hours']} hours."
    )
    if threats["categories"]:
        top = threats["categories"][0]
        narrative.append(
            f"Threat volume is forecast to change {threats['total']['change_pct']:+.1f}% over the next "
            f"{threats['horizon_weeks']} weeks, led by {top['category'].replace('_', ' ')} ({top['change_pct']:+.1f}%)."
        )
    narrative.append(
        f"{ven['by_rating']['high']} of {ven['total']} third parties carry high residual risk; "
        f"{ven['assessments_overdue']} assessments are overdue."
    )
    decisions = [
        {
            "title": r["title"],
            "area": r["area"],
            "expected_effect": r["expected_effect"],
            "priority": r["priority"],
        }
        for r in a["recommendations"]
        if r["priority"] == "P1"
    ][:4]
    return {
        "tenant": a["tenant"],
        "as_of": a["as_of"],
        "notice": a["notice"],
        "headline": {
            "security_score": {
                "value": sec["score"],
                "band": sec["band"],
                "change_13w": sec.get("change_13w"),
            },
            "risk_score": {"value": risk["score"], "band": risk["band"]},
            "audit_readiness": {"value": audit["overall_pct"], "status": audit["status"]},
            "open_incidents": {"value": inc["open_total"], "high_severity": sev12},
        },
        "narrative": narrative,
        "security_trend": sec["trend"],
        "readiness": [
            {"label": f["label"], "readiness_pct": f["readiness_pct"], "status": f["status"]}
            for f in audit["frameworks"]
        ],
        "compliance_tracking": a["compliance"]["tracking"],
        "heatmap": risk["heatmap_residual"],
        "top_risks": risk["top_risks"][:5],
        "threat_forecast": threats["total"],
        "threat_weeks": threats["weeks"],
        "vendor_highlights": [
            {"name": v["name"], "tier": v["tier"], "residual": v["residual"], "rating": v["rating"]}
            for v in ven["vendors"][:5]
        ],
        "decisions_requested": decisions,
    }
