"""Scoring models behind every SecurityPulse dashboard.

All scores are internal management metrics computed from the tenant's own data. They are designed to
be explainable (each returns its components and weights) and are NOT an audit opinion, a
certification, or an external rating. Methods are documented in docs/architecture.md.
"""

from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from statistics import mean
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import (
    ComplianceSnapshot,
    Control,
    Incident,
    Risk,
    SecOpsMetric,
    Tenant,
    ThreatSignal,
    Vendor,
    VulnerabilitySnapshot,
)
from app.services.forecast import holt_forecast, percent_change

FRAMEWORKS = {"soc2": "SOC 2", "iso27001": "ISO 27001", "nist_csf": "NIST CSF 2.0", "gdpr": "GDPR"}
SEVERITY_LABELS = {1: "SEV1", 2: "SEV2", 3: "SEV3", 4: "SEV4"}

SECURITY_WEIGHTS = {
    "vulnerability_hygiene": 0.30,
    "detection_response": 0.25,
    "control_coverage": 0.30,
    "human_risk": 0.15,
}
SECOPS_TARGETS = {
    "mttd_hours": 4.0,
    "mttr_hours": 24.0,
    "patch_compliance_pct": 95.0,
    "edr_coverage_pct": 98.0,
    "mfa_coverage_pct": 99.0,
    "phishing_click_pct": 3.0,
    "backup_success_pct": 99.0,
    "false_positive_pct": 25.0,
}
RISK_WEIGHTS = {
    "risk_register": 0.45,
    "open_incidents": 0.20,
    "vendor_exposure": 0.20,
    "threat_momentum": 0.15,
}
INCIDENT_PRESSURE = {1: 40, 2: 15, 3: 5, 4: 1}
CONTROL_CREDIT = {"implemented": 1.0, "partial": 0.5, "missing": 0.0}
STALE_EVIDENCE_FACTOR = 0.8
TIER_WEIGHT = {"critical": 1.0, "high": 0.75, "moderate": 0.5, "low": 0.25}
DATA_WEIGHT = {"restricted": 1.0, "confidential": 0.8, "internal": 0.5, "none": 0.3}
REASSESS_DAYS = {"critical": 365, "high": 365, "moderate": 730, "low": 730}
OPEN_INCIDENT_STATUSES = ("open", "investigating", "contained")


def clamp(value: float, low: float = 0.0, high: float = 100.0) -> float:
    return max(low, min(high, value))


def r1(value: float) -> float:
    return round(value, 1)


def as_utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


@dataclass
class TenantData:
    tenant: Tenant
    as_of: date
    risks: list[Risk]
    controls: list[Control]
    compliance_history: list[ComplianceSnapshot]
    incidents: list[Incident]
    vendors: list[Vendor]
    vulnerabilities: list[VulnerabilitySnapshot]
    secops: list[SecOpsMetric]
    threats: list[ThreatSignal]

    @property
    def now(self) -> datetime:
        return datetime.combine(self.as_of, datetime.max.time().replace(microsecond=0), tzinfo=UTC)


def load_tenant_data(db: Session, tenant: Tenant, as_of: date | None = None) -> TenantData:
    tid = tenant.id

    def rows[T](model: type[T], *order: Any) -> list[T]:
        return list(db.scalars(select(model).where(model.tenant_id == tid).order_by(*order)))  # type: ignore[attr-defined]

    return TenantData(
        tenant=tenant,
        as_of=as_of or datetime.now(UTC).date(),
        risks=rows(Risk, Risk.ref),
        controls=rows(Control, Control.framework, Control.ref),
        compliance_history=rows(ComplianceSnapshot, ComplianceSnapshot.month, ComplianceSnapshot.framework),
        incidents=rows(Incident, Incident.detected_at.desc()),
        vendors=rows(Vendor, Vendor.name),
        vulnerabilities=rows(VulnerabilitySnapshot, VulnerabilitySnapshot.week_start),
        secops=rows(SecOpsMetric, SecOpsMetric.week_start),
        threats=rows(ThreatSignal, ThreatSignal.week_start, ThreatSignal.category),
    )


# --------------------------------------------------------------------------------------------- security


def security_components(vuln: VulnerabilitySnapshot, ops: SecOpsMetric) -> dict[str, float]:
    """Four 0-100 sub-scores (higher is better) for one week."""
    hygiene = clamp(100 - (vuln.critical_open * 3 + vuln.high_open * 0.4 + vuln.sla_breaches * 1.0))
    detect = mean(
        [
            min(100.0, 100 * SECOPS_TARGETS["mttd_hours"] / max(ops.mttd_hours, 0.1)),
            min(100.0, 100 * SECOPS_TARGETS["mttr_hours"] / max(ops.mttr_hours, 0.1)),
        ]
    )
    coverage = mean(
        [ops.edr_coverage_pct, ops.mfa_coverage_pct, ops.patch_compliance_pct, ops.backup_success_pct]
    )
    human = clamp(100 - ops.phishing_click_pct * 8)
    return {
        "vulnerability_hygiene": r1(hygiene),
        "detection_response": r1(detect),
        "control_coverage": r1(coverage),
        "human_risk": r1(human),
    }


def weighted(components: dict[str, float], weights: dict[str, float]) -> float:
    return r1(sum(components[k] * w for k, w in weights.items()))


def security_trend(data: TenantData) -> list[dict[str, Any]]:
    ops_by_week = {m.week_start: m for m in data.secops}
    trend = []
    for vuln in data.vulnerabilities:
        ops = ops_by_week.get(vuln.week_start)
        if ops is None:
            continue
        comps = security_components(vuln, ops)
        trend.append(
            {"week_start": vuln.week_start.isoformat(), "score": weighted(comps, SECURITY_WEIGHTS), **comps}
        )
    return trend


def security_score(data: TenantData) -> dict[str, Any]:
    trend = security_trend(data)
    if not trend:
        return {"score": None, "components": {}, "weights": SECURITY_WEIGHTS, "trend": [], "band": "No data"}
    latest = trend[-1]
    quarter_ago = trend[-14] if len(trend) >= 14 else trend[0]
    month_ago = trend[-5] if len(trend) >= 5 else trend[0]
    return {
        "score": latest["score"],
        "band": score_band(latest["score"]),
        "components": {k: latest[k] for k in SECURITY_WEIGHTS},
        "weights": SECURITY_WEIGHTS,
        "change_4w": r1(latest["score"] - month_ago["score"]),
        "change_13w": r1(latest["score"] - quarter_ago["score"]),
        "trend": [{"week_start": t["week_start"], "score": t["score"]} for t in trend],
    }


def score_band(score: float) -> str:
    if score >= 85:
        return "Strong"
    if score >= 70:
        return "Good"
    if score >= 55:
        return "Fair"
    return "Weak"


# --------------------------------------------------------------------------------------------- vendors


def vendor_assessment_overdue(vendor: Vendor, as_of: date) -> bool:
    if vendor.last_assessed is None:
        return True
    return (as_of - vendor.last_assessed).days > REASSESS_DAYS[vendor.tier]


def vendor_residual_risk(vendor: Vendor, as_of: date) -> dict[str, Any]:
    """0-100, higher is riskier: inherent exposure, reduced by assessed control strength, plus findings."""
    inherent = 100 * TIER_WEIGHT[vendor.tier] * DATA_WEIGHT[vendor.data_access]
    control_gap = (100 - vendor.assessment_score) / 100
    findings = min(15, vendor.critical_findings * 5 + vendor.open_findings)
    overdue = vendor_assessment_overdue(vendor, as_of)
    residual = clamp(
        inherent * (0.35 + 0.65 * control_gap)
        + findings
        + (10 if overdue else 0)
        - (5 if vendor.has_soc2_report else 0)
    )
    return {
        "inherent": r1(inherent),
        "residual": r1(residual),
        "rating": "high" if residual >= 50 else "medium" if residual >= 30 else "low",
        "assessment_overdue": overdue,
    }


def vendor_risk(data: TenantData) -> dict[str, Any]:
    rows = []
    for v in data.vendors:
        scored = vendor_residual_risk(v, data.as_of)
        renewal_days = (v.contract_renewal - data.as_of).days if v.contract_renewal else None
        rows.append(
            {
                "id": str(v.id),
                "name": v.name,
                "service": v.service,
                "tier": v.tier,
                "data_access": v.data_access,
                "assessment_score": v.assessment_score,
                "last_assessed": v.last_assessed.isoformat() if v.last_assessed else None,
                "has_soc2_report": v.has_soc2_report,
                "open_findings": v.open_findings,
                "critical_findings": v.critical_findings,
                "contract_renewal": v.contract_renewal.isoformat() if v.contract_renewal else None,
                "renewal_in_days": renewal_days,
                **scored,
            }
        )
    rows.sort(key=lambda r: -r["residual"])
    key = [r for r in rows if r["tier"] in ("critical", "high")] or rows
    ratings = Counter(r["rating"] for r in rows)
    return {
        "vendors": rows,
        "total": len(rows),
        "by_rating": {k: ratings.get(k, 0) for k in ("high", "medium", "low")},
        "by_tier": dict(Counter(r["tier"] for r in rows)),
        "key_vendor_exposure": r1(mean(r["residual"] for r in key)) if key else 0.0,
        "assessments_overdue": sum(r["assessment_overdue"] for r in rows),
        "renewals_next_90_days": sum(
            1 for r in rows if r["renewal_in_days"] is not None and 0 <= r["renewal_in_days"] <= 90
        ),
    }


# --------------------------------------------------------------------------------------------- risks


def active_risks(risks: Iterable[Risk]) -> list[Risk]:
    return [r for r in risks if r.status != "closed"]


def heatmap(risks: Iterable[Risk], kind: str = "residual") -> list[dict[str, Any]]:
    """5x5 likelihood x impact grid of active risks. ``kind`` is 'residual' or 'inherent'."""
    if kind not in ("residual", "inherent"):
        raise ValueError("kind must be 'residual' or 'inherent'")
    cells: dict[tuple[int, int], list[str]] = defaultdict(list)
    for risk in active_risks(risks):
        lik = risk.residual_likelihood if kind == "residual" else risk.inherent_likelihood
        imp = risk.residual_impact if kind == "residual" else risk.inherent_impact
        cells[(lik, imp)].append(risk.ref)
    return [
        {
            "likelihood": lik,
            "impact": imp,
            "score": lik * imp,
            "count": len(cells[(lik, imp)]),
            "refs": cells[(lik, imp)],
        }
        for lik in range(5, 0, -1)
        for imp in range(1, 6)
    ]


def register_exposure(risks: Iterable[Risk]) -> float:
    active = active_risks(risks)
    if not active:
        return 0.0
    mean_norm = mean(r.residual_score / 25 for r in active)
    share_high = sum(r.residual_score >= 15 for r in active) / len(active)
    return r1(100 * (0.6 * mean_norm + 0.4 * share_high))


def incident_pressure(incidents: Iterable[Incident]) -> float:
    return r1(
        clamp(sum(INCIDENT_PRESSURE[i.severity] for i in incidents if i.status in OPEN_INCIDENT_STATUSES))
    )


def threat_momentum(threat_change_pct: float) -> float:
    """50 means flat; every +1% forecast change in threat volume adds 2 points."""
    return r1(clamp(50 + 2 * threat_change_pct))


def risk_band(score: float) -> str:
    if score < 25:
        return "Low"
    if score < 45:
        return "Moderate"
    if score < 65:
        return "Elevated"
    return "High"


def risk_score(
    data: TenantData, threats: dict[str, Any] | None = None, vendors: dict[str, Any] | None = None
) -> dict[str, Any]:
    threats = threats or threat_outlook(data)
    vendors = vendors or vendor_risk(data)
    components = {
        "risk_register": register_exposure(data.risks),
        "open_incidents": incident_pressure(data.incidents),
        "vendor_exposure": vendors["key_vendor_exposure"],
        "threat_momentum": threat_momentum(threats["total"]["change_pct"]),
    }
    score = weighted(components, RISK_WEIGHTS)
    active = active_risks(data.risks)
    today = data.as_of
    top = sorted(active, key=lambda r: (-r.residual_score, r.ref))[:8]
    return {
        "score": score,
        "band": risk_band(score),
        "components": components,
        "weights": RISK_WEIGHTS,
        "active_risks": len(active),
        "high_residual_risks": sum(r.residual_score >= 15 for r in active),
        "overdue_treatments": sum(1 for r in active if r.due_date and r.due_date < today),
        "by_category": dict(Counter(r.category for r in active)),
        "heatmap_residual": heatmap(data.risks, "residual"),
        "heatmap_inherent": heatmap(data.risks, "inherent"),
        "top_risks": [risk_row(r, today) for r in top],
    }


def risk_row(r: Risk, today: date) -> dict[str, Any]:
    return {
        "id": str(r.id),
        "ref": r.ref,
        "title": r.title,
        "category": r.category,
        "owner": r.owner,
        "inherent_score": r.inherent_score,
        "residual_score": r.residual_score,
        "residual_likelihood": r.residual_likelihood,
        "residual_impact": r.residual_impact,
        "treatment": r.treatment,
        "status": r.status,
        "due_date": r.due_date.isoformat() if r.due_date else None,
        "overdue": bool(r.due_date and r.due_date < today and r.status != "closed"),
    }


# --------------------------------------------------------------------------------------------- compliance


def readiness_label(pct: float) -> str:
    if pct >= 85:
        return "Audit ready"
    if pct >= 70:
        return "Minor gaps"
    return "Significant gaps"


def control_credit(control: Control) -> float:
    credit = CONTROL_CREDIT[control.status]
    if control.status != "missing" and not control.evidence_fresh:
        credit *= STALE_EVIDENCE_FACTOR
    return credit


def audit_readiness(controls: Iterable[Control]) -> dict[str, Any]:
    by_fw: dict[str, list[Control]] = defaultdict(list)
    for c in controls:
        if c.status != "not_applicable":
            by_fw[c.framework].append(c)
    frameworks = []
    total_credit = 0.0
    total = 0
    for key, label in FRAMEWORKS.items():
        items = by_fw.get(key, [])
        if not items:
            continue
        credit = sum(control_credit(c) for c in items)
        pct = r1(100 * credit / len(items))
        total_credit += credit
        total += len(items)
        frameworks.append(
            {
                "framework": key,
                "label": label,
                "readiness_pct": pct,
                "status": readiness_label(pct),
                "applicable_controls": len(items),
                "implemented": sum(c.status == "implemented" for c in items),
                "partial": sum(c.status == "partial" for c in items),
                "missing": sum(c.status == "missing" for c in items),
                "stale_evidence": sum(c.status != "missing" and not c.evidence_fresh for c in items),
            }
        )
    gaps: list[dict[str, Any]] = [
        {
            "id": str(c.id),
            "framework": FRAMEWORKS.get(c.framework, c.framework),
            "ref": c.ref,
            "title": c.title,
            "domain": c.domain,
            "owner": c.owner,
            "status": c.status,
            "evidence_fresh": c.evidence_fresh,
            "issue": "Control missing"
            if c.status == "missing"
            else "Partially implemented"
            if c.status == "partial"
            else "Evidence out of date",
        }
        for items in by_fw.values()
        for c in items
        if c.status != "implemented" or not c.evidence_fresh
    ]
    gaps.sort(key=lambda g: ({"missing": 0, "partial": 1}.get(g["status"], 2), g["framework"], g["ref"]))
    overall = r1(100 * total_credit / total) if total else 0.0
    return {
        "overall_pct": overall,
        "status": readiness_label(overall),
        "frameworks": frameworks,
        "gaps": gaps,
        "method": "implemented = 1, partial = 0.5, missing = 0; stale evidence x 0.8; not-applicable excluded",
    }


def compliance_status(data: TenantData, readiness: dict[str, Any] | None = None) -> dict[str, Any]:
    readiness = readiness or audit_readiness(data.controls)
    history: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for snap in data.compliance_history:
        history[snap.framework].append({"month": snap.month.isoformat(), "readiness_pct": snap.readiness_pct})
    current_month = data.as_of.replace(day=1).isoformat()
    for fw in readiness["frameworks"]:
        series = history[fw["framework"]]
        if not series or series[-1]["month"] != current_month:
            series.append({"month": current_month, "readiness_pct": fw["readiness_pct"], "live": True})
    tracking = []
    for fw in readiness["frameworks"]:
        series = history[fw["framework"]]
        start = series[0]["readiness_pct"] if series else fw["readiness_pct"]
        tracking.append(
            {
                "framework": fw["framework"],
                "label": fw["label"],
                "series": series,
                "change_since_start": r1(fw["readiness_pct"] - start),
            }
        )
    status_counts = {
        fw["label"]: {"implemented": fw["implemented"], "partial": fw["partial"], "missing": fw["missing"]}
        for fw in readiness["frameworks"]
    }
    return {"frameworks": readiness["frameworks"], "status_counts": status_counts, "tracking": tracking}


# --------------------------------------------------------------------------------------------- incidents


def _hours(start: datetime | None, end: datetime | None) -> float | None:
    if start is None or end is None:
        return None
    return (as_utc(end) - as_utc(start)).total_seconds() / 3600


def incident_metrics(data: TenantData) -> dict[str, Any]:
    now = data.now
    window_start = now - timedelta(days=90)
    open_items = [i for i in data.incidents if i.status in OPEN_INCIDENT_STATUSES]
    recent = [i for i in data.incidents if as_utc(i.detected_at) >= window_start]

    def avg(values: list[float | None]) -> float | None:
        vals = [v for v in values if v is not None]
        return r1(mean(vals)) if vals else None

    mtta_hours = avg([_hours(i.detected_at, i.acknowledged_at) for i in recent])
    weekly: list[dict[str, Any]] = []
    monday = data.as_of - timedelta(days=data.as_of.weekday())
    for w in range(11, -1, -1):
        start = monday - timedelta(weeks=w)
        end = start + timedelta(days=7)
        weekly.append(
            {
                "week_start": start.isoformat(),
                "opened": sum(1 for i in data.incidents if start <= as_utc(i.detected_at).date() < end),
            }
        )
    return {
        "open_total": len(open_items),
        "open_by_severity": {
            SEVERITY_LABELS[s]: sum(i.severity == s for i in open_items) for s in SEVERITY_LABELS
        },
        "open_by_status": {s: sum(i.status == s for i in open_items) for s in OPEN_INCIDENT_STATUSES},
        "last_90_days": len(recent),
        "mtta_minutes": r1(mtta_hours * 60) if mtta_hours is not None else None,
        "mttc_hours": avg([_hours(i.detected_at, i.contained_at) for i in recent]),
        "mttr_hours": avg([_hours(i.detected_at, i.resolved_at) for i in recent]),
        "by_category_90d": dict(Counter(i.category for i in recent).most_common()),
        "weekly_opened": weekly,
        "open": [
            {
                "id": str(i.id),
                "ref": i.ref,
                "title": i.title,
                "severity": SEVERITY_LABELS[i.severity],
                "status": i.status,
                "category": i.category,
                "business_unit": i.business_unit,
                "age_days": r1((now - as_utc(i.detected_at)).total_seconds() / 86400),
            }
            for i in sorted(open_items, key=lambda i: (i.severity, i.detected_at))
        ],
    }


# --------------------------------------------------------------------------------------------- vulnerabilities, secops, threats


def vulnerability_trends(data: TenantData, horizon: int = 4) -> dict[str, Any]:
    series: list[dict[str, Any]] = [
        {
            "week_start": v.week_start.isoformat(),
            "critical": v.critical_open,
            "high": v.high_open,
            "medium": v.medium_open,
            "low": v.low_open,
            "new_found": v.new_found,
            "remediated": v.remediated,
            "sla_breaches": v.sla_breaches,
            "mean_age_days": v.mean_age_days,
        }
        for v in data.vulnerabilities
    ]
    if not series:
        return {"series": [], "latest": None, "forecast_critical_high": None}
    latest, prior = series[-1], series[-5] if len(series) >= 5 else series[0]
    crit_high = [s["critical"] + s["high"] for s in series]
    forecast = forecast_payload(crit_high, series[-1]["week_start"], horizon) if len(crit_high) >= 4 else None
    return {
        "series": series,
        "latest": latest,
        "change_4w": {k: latest[k] - prior[k] for k in ("critical", "high", "medium", "low", "sla_breaches")},
        "remediation_rate_pct": r1(
            100 * sum(s["remediated"] for s in series[-4:]) / max(1, sum(s["new_found"] for s in series[-4:]))
        ),
        "forecast_critical_high": forecast,
    }


def secops_metrics(data: TenantData) -> dict[str, Any]:
    if not data.secops:
        return {"latest": None, "series": [], "targets": SECOPS_TARGETS}
    fields = [*SECOPS_TARGETS, "alerts_triaged"]
    series = [
        {"week_start": m.week_start.isoformat(), **{f: getattr(m, f) for f in fields}} for m in data.secops
    ]
    latest, prior = series[-1], series[-5] if len(series) >= 5 else series[0]
    lower_is_better = {"mttd_hours", "mttr_hours", "phishing_click_pct", "false_positive_pct"}
    kpis = []
    for f, target in SECOPS_TARGETS.items():
        value = latest[f]
        met = value <= target if f in lower_is_better else value >= target
        kpis.append(
            {
                "metric": f,
                "value": value,
                "target": target,
                "met": met,
                "change_4w": r1(value - prior[f]),
                "direction": "lower_is_better" if f in lower_is_better else "higher_is_better",
            }
        )
    return {
        "latest": latest,
        "kpis": kpis,
        "targets_met": sum(k["met"] for k in kpis),
        "targets_total": len(kpis),
        "series": series,
    }


def _week_after(week_start: str, steps: int) -> str:
    return (date.fromisoformat(week_start) + timedelta(weeks=steps)).isoformat()


def forecast_payload(history: list[float], last_week: str, horizon: int) -> dict[str, Any]:
    result = holt_forecast(history, horizon)
    last4 = sum(history[-horizon:])
    next4 = sum(p.value for p in result.points)
    return {
        "method": result.method,
        "parameters": {"alpha": result.alpha, "beta": result.beta, "phi": result.phi},
        "sigma": result.sigma,
        "backtest_mape_pct": result.backtest_mape_pct,
        "points": [
            {
                "week_start": _week_after(last_week, p.step),
                "value": p.value,
                "lower": p.lower,
                "upper": p.upper,
            }
            for p in result.points
        ],
        "last_period_total": r1(last4),
        "next_period_total": r1(next4),
        "change_pct": percent_change(last4, next4),
    }


def threat_outlook(data: TenantData, horizon: int = 4) -> dict[str, Any]:
    by_cat: dict[str, dict[str, int]] = defaultdict(dict)
    for t in data.threats:
        by_cat[t.category][t.week_start.isoformat()] = t.count
    weeks = sorted({t.week_start.isoformat() for t in data.threats})
    empty = {"change_pct": 0.0, "history": [], "forecast": None}
    if len(weeks) < 4:
        return {"weeks": weeks, "categories": [], "total": empty, "horizon_weeks": horizon}
    categories = []
    for cat in sorted(by_cat):
        hist = [float(by_cat[cat].get(w, 0)) for w in weeks]
        fc = forecast_payload(hist, weeks[-1], horizon)
        categories.append({"category": cat, "history": hist, "forecast": fc, "change_pct": fc["change_pct"]})
    total_hist = [float(sum(by_cat[c].get(w, 0) for c in by_cat)) for w in weeks]
    total_fc = forecast_payload(total_hist, weeks[-1], horizon)
    categories.sort(key=lambda c: -c["change_pct"])
    return {
        "weeks": weeks,
        "horizon_weeks": horizon,
        "categories": categories,
        "total": {"history": total_hist, "forecast": total_fc, "change_pct": total_fc["change_pct"]},
    }
