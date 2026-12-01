"""Explainable recommendation engine (the dashboard's "AI Recommendations" area).

Each rule reads the tenant's own metrics, fires only when a documented threshold is crossed, cites the
numbers that triggered it, and where possible estimates the score effect by re-running the scoring
model with the issue resolved ("what-if" simulation). No external model or API key is involved, so
every recommendation is reproducible and auditable.
"""

from collections.abc import Callable
from typing import Any

from app.models import SecOpsMetric, VulnerabilitySnapshot
from app.services import scoring
from app.services.scoring import SECOPS_TARGETS, TenantData

PRIORITY_ORDER = {"P1": 0, "P2": 1, "P3": 2}
Rec = dict[str, Any]


def _clone_vuln(v: VulnerabilitySnapshot, **changes: Any) -> VulnerabilitySnapshot:
    cols = (
        "critical_open",
        "high_open",
        "medium_open",
        "low_open",
        "new_found",
        "remediated",
        "sla_breaches",
        "mean_age_days",
    )
    return VulnerabilitySnapshot(**{c: getattr(v, c) for c in cols} | changes)


def _clone_ops(m: SecOpsMetric, **changes: Any) -> SecOpsMetric:
    return SecOpsMetric(**{c: getattr(m, c) for c in (*SECOPS_TARGETS, "alerts_triaged")} | changes)


def _security_delta(
    data: TenantData, vuln_changes: dict[str, Any] | None = None, ops_changes: dict[str, Any] | None = None
) -> float:
    v, m = data.vulnerabilities[-1], data.secops[-1]
    before = scoring.weighted(scoring.security_components(v, m), scoring.SECURITY_WEIGHTS)
    after = scoring.weighted(
        scoring.security_components(
            _clone_vuln(v, **(vuln_changes or {})), _clone_ops(m, **(ops_changes or {}))
        ),
        scoring.SECURITY_WEIGHTS,
    )
    return round(after - before, 1)


def _rec(
    rid: str,
    priority: str,
    area: str,
    title: str,
    rationale: str,
    actions: list[str],
    effect: str,
    evidence: dict[str, Any],
    impact: float = 0.0,
) -> Rec:
    return {
        "id": rid,
        "priority": priority,
        "area": area,
        "title": title,
        "rationale": rationale,
        "actions": actions,
        "expected_effect": effect,
        "evidence": evidence,
        "impact_points": impact,
    }


def _vulnerabilities(data: TenantData, ctx: dict[str, Any]) -> list[Rec]:
    if not data.vulnerabilities or not data.secops:
        return []
    v = data.vulnerabilities[-1]
    if v.sla_breaches == 0 and v.critical_open == 0:
        return []
    target_crit = v.critical_open // 2
    delta = _security_delta(data, {"sla_breaches": 0, "critical_open": target_crit})
    return [
        _rec(
            "vuln-sla",
            "P1" if v.critical_open >= 5 or v.sla_breaches >= 5 else "P2",
            "Vulnerability Trends",
            f"Clear {v.sla_breaches} remediation-SLA breaches and halve open critical vulnerabilities",
            f"{v.critical_open} critical and {v.high_open} high vulnerabilities are open; {v.sla_breaches} are past "
            f"their remediation SLA and the mean open age is {v.mean_age_days:.0f} days.",
            [
                "Run a two-week remediation sprint on internet-facing critical findings first",
                "Require a risk acceptance signed by the asset owner for any critical past SLA",
            ],
            f"Security Score +{delta} (simulated: SLA breaches to 0, critical open {v.critical_open} to {target_crit})",
            {"critical_open": v.critical_open, "high_open": v.high_open, "sla_breaches": v.sla_breaches},
            delta,
        )
    ]


def _coverage(data: TenantData, ctx: dict[str, Any]) -> list[Rec]:
    if not data.secops or not data.vulnerabilities:
        return []
    m = data.secops[-1]
    out: list[Rec] = []
    checks = [
        (
            "mfa_coverage_pct",
            "MFA coverage",
            "Identity",
            "P2",
            95.0,
            [
                "Enforce phishing-resistant MFA through conditional access for all workforce and admin accounts",
                "Report exceptions weekly to the security steering group",
            ],
        ),
        (
            "edr_coverage_pct",
            "EDR coverage",
            "Endpoint",
            "P2",
            92.0,
            [
                "Reconcile the asset inventory against EDR enrolment and block unenrolled devices from production",
                "Add EDR enrolment to the server build pipeline",
            ],
        ),
        (
            "patch_compliance_pct",
            "Patch compliance",
            "Hygiene",
            "P3",
            90.0,
            [
                "Move OS patching to automated rings with a 14-day ceiling",
                "Escalate repeat exceptions to system owners",
            ],
        ),
    ]
    for field, label, _area, base_priority, urgent_below, actions in checks:
        value, target = getattr(m, field), SECOPS_TARGETS[field]
        if value >= target:
            continue
        delta = _security_delta(data, ops_changes={field: target})
        out.append(
            _rec(
                f"coverage-{field}",
                "P1" if value < urgent_below else base_priority,
                "Security Score",
                f"Raise {label} from {value:.1f}% to the {target:.0f}% target",
                f"{label} is {value:.1f}% against a {target:.0f}% target ({target - value:.1f} points short).",
                actions,
                f"Security Score +{delta} (simulated at target)",
                {field: value, "target": target},
                delta,
            )
        )
    return out


def _detection(data: TenantData, ctx: dict[str, Any]) -> list[Rec]:
    if not data.secops or not data.vulnerabilities:
        return []
    m = data.secops[-1]
    target = SECOPS_TARGETS["mttd_hours"]
    if m.mttd_hours <= target:
        return []
    delta = _security_delta(data, ops_changes={"mttd_hours": target})
    return [
        _rec(
            "secops-mttd",
            "P2",
            "Security Operations Metrics",
            f"Cut mean time to detect from {m.mttd_hours:.1f}h to {target:.0f}h",
            f"MTTD is {m.mttd_hours:.1f}h against a {target:.0f}h target; false-positive rate is {m.false_positive_pct:.1f}%.",
            [
                "Tune the noisiest detection rules to lower false positives and analyst queue time",
                "Add identity-provider and cloud control-plane logs to the detection pipeline",
            ],
            f"Security Score +{delta} (simulated MTTD at target)",
            {"mttd_hours": m.mttd_hours, "false_positive_pct": m.false_positive_pct},
            delta,
        )
    ]


def _threats(data: TenantData, ctx: dict[str, Any]) -> list[Rec]:
    out: list[Rec] = []
    click = data.secops[-1].phishing_click_pct if data.secops else None
    for cat in ctx["threats"]["categories"]:
        change = cat["change_pct"]
        if change < 10:
            continue
        fc = cat["forecast"]
        label = cat["category"].replace("_", " ")
        rationale = (
            f"Forecast {label} volume for the next {ctx['threats']['horizon_weeks']} weeks is {fc['next_period_total']:.0f} "
            f"versus {fc['last_period_total']:.0f} in the last {ctx['threats']['horizon_weeks']} ({change:+.1f}%, "
            f"backtest MAPE {fc['backtest_mape_pct']}%)."
        )
        actions = ["Brief the SOC on the rising category and pre-stage response playbooks"]
        if cat["category"] == "phishing" and click is not None:
            rationale += f" Phishing click rate is {click:.1f}% against a {SECOPS_TARGETS['phishing_click_pct']:.0f}% target."
            actions = [
                "Run targeted simulations for the departments with the highest click rates",
                "Enable external-sender banners and one-click reporting in the mail client",
            ]
        out.append(
            _rec(
                f"threat-{cat['category']}",
                "P1" if change >= 20 else "P2",
                "Threat Forecast",
                f"Prepare for a forecast {change:+.0f}% rise in {label}",
                rationale,
                actions,
                "Lower Risk Score threat-momentum component as the trend flattens",
                {
                    "category": cat["category"],
                    "change_pct": change,
                    "next_period_total": fc["next_period_total"],
                },
                round(change * 2 * scoring.RISK_WEIGHTS["threat_momentum"], 1),
            )
        )
    return out


def _vendors(data: TenantData, ctx: dict[str, Any]) -> list[Rec]:
    vendors = ctx["vendors"]
    flagged = [
        v
        for v in vendors["vendors"]
        if v["rating"] == "high" or (v["assessment_overdue"] and v["tier"] in ("critical", "high"))
    ]
    if not flagged:
        return []
    names = ", ".join(v["name"] for v in flagged[:4])
    critical = any(v["tier"] == "critical" and v["rating"] == "high" for v in flagged)
    return [
        _rec(
            "vendor-reassess",
            "P1" if critical else "P2",
            "Vendor Risk",
            f"Reassess {len(flagged)} high-exposure vendor{'s' if len(flagged) != 1 else ''}",
            f"{names} carry high residual risk or an overdue assessment. Key-vendor exposure is "
            f"{vendors['key_vendor_exposure']:.1f}/100 and {vendors['assessments_overdue']} assessments are overdue.",
            [
                "Request current SOC 2 Type II or ISO 27001 certificates and close critical findings before renewal",
                "Add contractual breach-notification and right-to-audit clauses at the next renewal",
            ],
            "Lower Risk Score vendor-exposure component",
            {"vendors": [v["name"] for v in flagged], "key_vendor_exposure": vendors["key_vendor_exposure"]},
            round(vendors["key_vendor_exposure"] * 0.3 * scoring.RISK_WEIGHTS["vendor_exposure"], 1),
        )
    ]


def _risk_register(data: TenantData, ctx: dict[str, Any]) -> list[Rec]:
    overdue = [
        r
        for r in scoring.active_risks(data.risks)
        if r.residual_score >= 15 and r.due_date and r.due_date < data.as_of
    ]
    if not overdue:
        return []
    refs = ", ".join(
        f"{r.ref} ({r.residual_score})" for r in sorted(overdue, key=lambda r: -r.residual_score)
    )
    return [
        _rec(
            "risk-overdue",
            "P1",
            "Risk Score",
            f"Escalate {len(overdue)} high residual risk{'s' if len(overdue) != 1 else ''} with overdue treatment plans",
            f"Residual score 15 or above and past due: {refs}.",
            [
                "Re-baseline each treatment plan with a dated milestone and an executive sponsor",
                "Record formal risk acceptance where mitigation is not funded",
            ],
            "Lower Risk Score risk-register component",
            {"risks": [r.ref for r in overdue]},
            float(len(overdue)),
        )
    ]


def _compliance(data: TenantData, ctx: dict[str, Any]) -> list[Rec]:
    readiness = ctx["readiness"]
    out: list[Rec] = []
    for fw in readiness["frameworks"]:
        if fw["readiness_pct"] >= 70:
            continue
        controls = [
            c for c in data.controls if c.framework == fw["framework"] and c.status != "not_applicable"
        ]
        simulated = sum(1.0 if c.status == "missing" else scoring.control_credit(c) for c in controls)
        gain = round(100 * simulated / len(controls) - fw["readiness_pct"], 1)
        missing = [
            f"{g['ref']} {g['title']}"
            for g in readiness["gaps"]
            if g["framework"] == fw["label"] and g["status"] == "missing"
        ][:3]
        out.append(
            _rec(
                f"compliance-{fw['framework']}",
                "P1",
                "Audit Readiness",
                f"Close {fw['missing']} missing {fw['label']} controls before the next assessment",
                f"{fw['label']} readiness is {fw['readiness_pct']:.1f}% ({fw['status']}). Missing: {'; '.join(missing)}.",
                [
                    "Assign each missing control an owner and a 60-day implementation date",
                    "Collect evidence as controls go live, not at audit time",
                ],
                f"{fw['label']} readiness +{gain} points (simulated: missing controls implemented)",
                {
                    "framework": fw["framework"],
                    "readiness_pct": fw["readiness_pct"],
                    "missing": fw["missing"],
                },
                gain / 2,
            )
        )
    stale = sum(fw["stale_evidence"] for fw in readiness["frameworks"])
    if stale:
        applicable = [c for c in data.controls if c.status != "not_applicable"]
        after = 100 * sum(scoring.CONTROL_CREDIT[c.status] for c in applicable) / max(1, len(applicable))
        gain = round(after - readiness["overall_pct"], 1)
        out.append(
            _rec(
                "compliance-evidence",
                "P3",
                "Compliance Status",
                f"Refresh {stale} out-of-date evidence items",
                f"{stale} implemented or partial controls have evidence older than the collection cycle.",
                ["Automate evidence pulls from identity, cloud and ticketing systems on a monthly schedule"],
                f"Overall audit readiness +{gain} points (simulated: evidence refreshed)",
                {"stale_evidence": stale},
                gain,
            )
        )
    return out


def _incidents(data: TenantData, ctx: dict[str, Any]) -> list[Rec]:
    aged = [i for i in ctx["incidents"]["open"] if i["severity"] in ("SEV1", "SEV2") and i["age_days"] > 3]
    if not aged:
        return []
    refs = ", ".join(f"{i['ref']} ({i['severity']}, {i['age_days']:.0f}d)" for i in aged)
    return [
        _rec(
            "incident-aging",
            "P1",
            "Open Incidents",
            f"Drive {len(aged)} aging high-severity incident{'s' if len(aged) != 1 else ''} to closure",
            f"Open longer than 3 days: {refs}.",
            [
                "Hold a daily incident review until contained",
                "Confirm regulatory and customer notification decisions are recorded",
            ],
            "Lower Risk Score open-incident component",
            {"incidents": [i["ref"] for i in aged]},
            round(
                sum(scoring.INCIDENT_PRESSURE[int(i["severity"][-1])] for i in aged)
                * scoring.RISK_WEIGHTS["open_incidents"],
                1,
            ),
        )
    ]


RULES: tuple[Callable[[TenantData, dict[str, Any]], list[Rec]], ...] = (
    _incidents,
    _risk_register,
    _vulnerabilities,
    _coverage,
    _detection,
    _threats,
    _vendors,
    _compliance,
)


def recommend(data: TenantData, ctx: dict[str, Any]) -> list[Rec]:
    """``ctx`` holds precomputed ``threats``, ``vendors``, ``readiness`` and ``incidents`` payloads."""
    recs = [rec for rule in RULES for rec in rule(data, ctx)]
    recs.sort(key=lambda r: (PRIORITY_ORDER[r["priority"]], -r["impact_points"]))
    for rank, rec in enumerate(recs, start=1):
        rec["rank"] = rank
    return recs
