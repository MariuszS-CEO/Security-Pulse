from datetime import date

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import create_engine

from app.db import Base
from app.models import Control, Risk, SecOpsMetric, Vendor, VulnerabilitySnapshot
from app.services import scoring
from app.services.insights import analyze, board_summary


def _ops(**kw):
    base = {
        "mttd_hours": 4.0,
        "mttr_hours": 24.0,
        "alerts_triaged": 0,
        "false_positive_pct": 20.0,
        "patch_compliance_pct": 100.0,
        "edr_coverage_pct": 100.0,
        "mfa_coverage_pct": 100.0,
        "phishing_click_pct": 0.0,
        "backup_success_pct": 100.0,
    }
    return SecOpsMetric(**(base | kw))


def _vuln(**kw):
    base = {
        "critical_open": 0,
        "high_open": 0,
        "medium_open": 0,
        "low_open": 0,
        "new_found": 0,
        "remediated": 0,
        "sla_breaches": 0,
        "mean_age_days": 0.0,
    }
    return VulnerabilitySnapshot(**(base | kw))


def test_perfect_week_scores_100():
    comps = scoring.security_components(_vuln(), _ops())
    assert scoring.weighted(comps, scoring.SECURITY_WEIGHTS) == 100.0


def test_security_components_follow_documented_formula():
    comps = scoring.security_components(
        _vuln(critical_open=5, high_open=20, sla_breaches=4), _ops(mttd_hours=8.0, phishing_click_pct=5.0)
    )
    assert comps["vulnerability_hygiene"] == 100 - (15 + 8 + 4)
    assert comps["detection_response"] == 75.0  # mean(50, 100)
    assert comps["human_risk"] == 60.0


def test_vendor_residual_risk():
    as_of = date(2026, 12, 1)
    strong = Vendor(
        tier="critical",
        data_access="restricted",
        assessment_score=100,
        last_assessed=date(2026, 6, 1),
        has_soc2_report=True,
        open_findings=0,
        critical_findings=0,
    )
    weak = Vendor(
        tier="critical",
        data_access="restricted",
        assessment_score=40,
        last_assessed=date(2024, 1, 1),
        has_soc2_report=False,
        open_findings=3,
        critical_findings=2,
    )
    s, w = scoring.vendor_residual_risk(strong, as_of), scoring.vendor_residual_risk(weak, as_of)
    assert s["residual"] == 30.0 and s["rating"] == "medium"
    assert w["assessment_overdue"] and w["residual"] == 97.0 and w["rating"] == "high"


def test_heatmap_counts_active_risks_only():
    risks = [
        Risk(
            ref="A",
            residual_likelihood=5,
            residual_impact=5,
            inherent_likelihood=5,
            inherent_impact=5,
            status="open",
        ),
        Risk(
            ref="B",
            residual_likelihood=5,
            residual_impact=5,
            inherent_likelihood=5,
            inherent_impact=5,
            status="monitoring",
        ),
        Risk(
            ref="C",
            residual_likelihood=1,
            residual_impact=1,
            inherent_likelihood=2,
            inherent_impact=2,
            status="closed",
        ),
    ]
    cells = scoring.heatmap(risks)
    assert len(cells) == 25 and sum(c["count"] for c in cells) == 2
    assert next(c for c in cells if c["likelihood"] == 5 and c["impact"] == 5)["refs"] == ["A", "B"]
    with pytest.raises(ValueError):
        scoring.heatmap(risks, "bogus")


def test_audit_readiness_credits_and_stale_evidence():
    controls = [
        Control(
            framework="soc2",
            ref="1",
            title="t",
            domain="d",
            owner="o",
            status="implemented",
            evidence_fresh=True,
        ),
        Control(
            framework="soc2",
            ref="2",
            title="t",
            domain="d",
            owner="o",
            status="implemented",
            evidence_fresh=False,
        ),
        Control(
            framework="soc2", ref="3", title="t", domain="d", owner="o", status="partial", evidence_fresh=True
        ),
        Control(
            framework="soc2", ref="4", title="t", domain="d", owner="o", status="missing", evidence_fresh=True
        ),
        Control(
            framework="soc2",
            ref="5",
            title="t",
            domain="d",
            owner="o",
            status="not_applicable",
            evidence_fresh=True,
        ),
    ]
    result = scoring.audit_readiness(controls)
    assert result["frameworks"][0]["readiness_pct"] == round(100 * (1 + 0.8 + 0.5) / 4, 1)
    assert [g["ref"] for g in result["gaps"]] == ["4", "3", "2"]


def test_bands():
    assert scoring.risk_band(20) == "Low" and scoring.risk_band(70) == "High"
    assert scoring.score_band(90) == "Strong" and scoring.score_band(50) == "Weak"
    assert scoring.threat_momentum(0) == 50 and scoring.threat_momentum(40) == 100


def test_sample_tenant_figures_are_reproducible(fixed_data):
    a = analyze(fixed_data)
    assert a["security"]["score"] == 78.5
    assert a["security"]["change_13w"] == 17.6
    assert a["risk"]["score"] == 39.7 and a["risk"]["band"] == "Moderate"
    assert a["audit"]["overall_pct"] == 77.7
    assert {f["label"]: f["readiness_pct"] for f in a["audit"]["frameworks"]}["GDPR"] == 58.9
    assert a["incidents"]["open_total"] == 6
    assert a["incidents"]["open_by_severity"] == {"SEV1": 0, "SEV2": 2, "SEV3": 3, "SEV4": 1}
    assert a["vendors"]["by_rating"] == {"high": 2, "medium": 4, "low": 6}
    assert sum(c["count"] for c in a["risk"]["heatmap_residual"]) == 15
    assert a["threats"]["categories"][0]["category"] == "phishing"
    assert a["tenant"]["is_sample"] and "not an audit opinion" in a["notice"]


def test_recommendations_are_explainable_and_ordered(fixed_data):
    recs = analyze(fixed_data)["recommendations"]
    assert recs, "sample data should trigger recommendations"
    order = [r["priority"] for r in recs]
    assert order == sorted(order)
    for r in recs:
        assert r["rationale"] and r["actions"] and r["evidence"] and r["expected_effect"]
    ids = {r["id"] for r in recs}
    assert {"compliance-gdpr", "vuln-sla", "risk-overdue", "vendor-reassess"} <= ids


def test_board_summary_has_narrative_and_decisions(fixed_data):
    board = board_summary(analyze(fixed_data))
    assert board["headline"]["security_score"]["value"] == 78.5
    assert len(board["narrative"]) >= 5
    assert board["decisions_requested"] and all(d["priority"] == "P1" for d in board["decisions_requested"])


def test_migration_matches_models(tmp_path):
    from app.cli import migrate

    url = f"sqlite:///{tmp_path / 'm.db'}"
    import os

    from app.config import get_settings

    old = os.environ["SP_DATABASE_URL"]
    os.environ["SP_DATABASE_URL"] = url
    get_settings.cache_clear()
    try:
        migrate()
        with create_engine(url).connect() as conn:
            diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
        assert diff == []
    finally:
        os.environ["SP_DATABASE_URL"] = old
        get_settings.cache_clear()
