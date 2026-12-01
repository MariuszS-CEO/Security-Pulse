"""Loads the fictional sample tenant (Brightpath Cloud) used by demos, screenshots and tests.

Sample dates are stored relative to the load date (``days_ago`` / weekly offsets), so the dashboards
always show a current-looking quarter. Nothing in the sample refers to a real organization or person.
"""

import json
from datetime import UTC, date, datetime, time, timedelta
from importlib import resources
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.db import Base
from app.models import (
    ApiToken,
    AuditLog,
    ComplianceSnapshot,
    Control,
    Incident,
    Risk,
    SecOpsMetric,
    Tenant,
    ThreatSignal,
    User,
    Vendor,
    VulnerabilitySnapshot,
)
from app.security import hash_password

TENANT_TABLES: tuple[type[Base], ...] = (
    AuditLog,
    ApiToken,
    User,
    Risk,
    Control,
    ComplianceSnapshot,
    Incident,
    Vendor,
    VulnerabilitySnapshot,
    SecOpsMetric,
    ThreatSignal,
)


def sample_document() -> dict[str, Any]:
    raw = resources.files("app").joinpath("data/sample_tenant.json").read_text(encoding="utf-8")
    doc: dict[str, Any] = json.loads(raw)
    return doc


def _months_back(anchor: date, n: int) -> date:
    year, month = anchor.year, anchor.month - n
    while month <= 0:
        month += 12
        year -= 1
    return date(year, month, 1)


def delete_tenant(db: Session, tenant: Tenant) -> None:
    for model in TENANT_TABLES:
        db.execute(delete(model).where(model.tenant_id == tenant.id))  # type: ignore[attr-defined]
    db.delete(tenant)
    db.flush()


def load_sample(db: Session, *, as_of: date | None = None, replace: bool = False) -> Tenant:
    doc = sample_document()
    as_of = as_of or datetime.now(UTC).date()
    ref_time = datetime.combine(as_of, time(12, 0), tzinfo=UTC)
    existing = db.scalar(select(Tenant).where(Tenant.slug == doc["tenant"]["slug"]))
    if existing is not None:
        if not replace:
            raise ValueError(f"Tenant '{existing.slug}' already exists")
        delete_tenant(db, existing)

    tenant = Tenant(slug=doc["tenant"]["slug"], name=doc["tenant"]["name"], is_sample=True)
    db.add(tenant)
    db.flush()
    tid = tenant.id
    pw_hash = hash_password(doc["sample_password"])
    for u in doc["users"]:
        db.add(
            User(
                tenant_id=tid,
                email=u["email"],
                display_name=u["display_name"],
                role=u["role"],
                password_hash=pw_hash,
            )
        )

    weekly = doc["weekly"]
    count = len(weekly["vulnerabilities"])
    monday = as_of - timedelta(days=as_of.weekday())
    weeks = [monday - timedelta(weeks=count - 1 - i) for i in range(count)]
    for wk, row in zip(weeks, weekly["vulnerabilities"], strict=True):
        db.add(VulnerabilitySnapshot(tenant_id=tid, week_start=wk, **row))
    for wk, row in zip(weeks, weekly["secops"], strict=True):
        db.add(SecOpsMetric(tenant_id=tid, week_start=wk, **row))
    for category, counts in weekly["threats"].items():
        for wk, value in zip(weeks, counts, strict=True):
            db.add(ThreatSignal(tenant_id=tid, week_start=wk, category=category, count=value))

    this_month = as_of.replace(day=1)
    for framework, values in doc["compliance_history"].items():
        for i, value in enumerate(values):
            month = _months_back(this_month, len(values) - i)
            db.add(ComplianceSnapshot(tenant_id=tid, month=month, framework=framework, readiness_pct=value))

    for r in doc["risks"]:
        db.add(
            Risk(
                tenant_id=tid,
                ref=r["ref"],
                title=r["title"],
                category=r["category"],
                owner=r["owner"],
                inherent_likelihood=r["inherent"][0],
                inherent_impact=r["inherent"][1],
                residual_likelihood=r["residual"][0],
                residual_impact=r["residual"][1],
                treatment=r["treatment"],
                status=r["status"],
                due_date=as_of + timedelta(days=r["due_in_days"]) if r["due_in_days"] is not None else None,
            )
        )
    for c in doc["controls"]:
        db.add(
            Control(
                tenant_id=tid,
                framework=c["framework"],
                ref=c["ref"],
                title=c["title"],
                domain=c["domain"],
                owner=c["owner"],
                status=c["status"],
                evidence_fresh=c["evidence_fresh"],
                last_tested=as_of - timedelta(days=c["tested_days_ago"]),
            )
        )
    for i in doc["incidents"]:
        detected = ref_time - timedelta(days=i["detected_days_ago"])

        def after(hours: float | None, start: datetime = detected) -> datetime | None:
            return start + timedelta(hours=hours) if hours is not None else None

        db.add(
            Incident(
                tenant_id=tid,
                ref=i["ref"],
                title=i["title"],
                severity=i["severity"],
                category=i["category"],
                business_unit=i["business_unit"],
                status=i["status"],
                detected_at=detected,
                acknowledged_at=after(i["ack_minutes"] / 60),
                contained_at=after(i["contained_hours"]),
                resolved_at=after(i["resolved_hours"]),
            )
        )
    for v in doc["vendors"]:
        db.add(
            Vendor(
                tenant_id=tid,
                name=v["name"],
                service=v["service"],
                tier=v["tier"],
                data_access=v["data_access"],
                assessment_score=v["assessment_score"],
                last_assessed=as_of - timedelta(days=v["assessed_days_ago"])
                if v["assessed_days_ago"] is not None
                else None,
                has_soc2_report=v["has_soc2_report"],
                open_findings=v["open_findings"],
                critical_findings=v["critical_findings"],
                contract_renewal=as_of + timedelta(days=v["renewal_in_days"])
                if v["renewal_in_days"] is not None
                else None,
            )
        )
    db.add(
        AuditLog(
            tenant_id=tid,
            action="sample.loaded",
            entity="tenant",
            entity_id=str(tid),
            detail={"as_of": as_of.isoformat()},
        )
    )
    db.commit()
    return tenant
