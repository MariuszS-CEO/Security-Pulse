"""SQLAlchemy ORM models. Every business table is scoped by ``tenant_id``.

Weekly series (vulnerabilities, security operations, threat signals) are stored as one row per
tenant per ISO week so dashboards, Grafana and Power BI read the same numbers.
"""

import uuid
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


def _id() -> Mapped[uuid.UUID]:
    return mapped_column(Uuid, primary_key=True, default=uuid.uuid4)


def _tenant() -> Mapped[uuid.UUID]:
    return mapped_column(Uuid, ForeignKey("tenants.id", ondelete="CASCADE"), index=True)


class Tenant(Base):
    __tablename__ = "tenants"
    id: Mapped[uuid.UUID] = _id()
    slug: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    is_sample: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("tenant_id", "email"),
        CheckConstraint(
            "role IN ('admin','security_lead','executive','board_member','analyst')", name="role"
        ),
    )
    id: Mapped[uuid.UUID] = _id()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    email: Mapped[str] = mapped_column(String(254))
    display_name: Mapped[str] = mapped_column(String(120))
    role: Mapped[str] = mapped_column(String(32))
    password_hash: Mapped[str] = mapped_column(String(100))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ApiToken(Base):
    __tablename__ = "api_tokens"
    id: Mapped[uuid.UUID] = _id()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    label: Mapped[str] = mapped_column(String(64), default="session")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Risk(Base):
    __tablename__ = "risks"
    __table_args__ = (
        UniqueConstraint("tenant_id", "ref"),
        CheckConstraint(
            "inherent_likelihood BETWEEN 1 AND 5 AND inherent_impact BETWEEN 1 AND 5 "
            "AND residual_likelihood BETWEEN 1 AND 5 AND residual_impact BETWEEN 1 AND 5",
            name="scales",
        ),
        CheckConstraint("status IN ('open','monitoring','closed')", name="status"),
    )
    id: Mapped[uuid.UUID] = _id()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    ref: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(240))
    category: Mapped[str] = mapped_column(String(64))
    owner: Mapped[str] = mapped_column(String(120))
    inherent_likelihood: Mapped[int] = mapped_column(Integer)
    inherent_impact: Mapped[int] = mapped_column(Integer)
    residual_likelihood: Mapped[int] = mapped_column(Integer)
    residual_impact: Mapped[int] = mapped_column(Integer)
    treatment: Mapped[str] = mapped_column(String(16), default="mitigate")
    status: Mapped[str] = mapped_column(String(16), default="open")
    due_date: Mapped[date | None] = mapped_column(Date)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    @property
    def inherent_score(self) -> int:
        return self.inherent_likelihood * self.inherent_impact

    @property
    def residual_score(self) -> int:
        return self.residual_likelihood * self.residual_impact


class Control(Base):
    __tablename__ = "controls"
    __table_args__ = (
        UniqueConstraint("tenant_id", "framework", "ref"),
        CheckConstraint("status IN ('implemented','partial','missing','not_applicable')", name="status"),
    )
    id: Mapped[uuid.UUID] = _id()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    framework: Mapped[str] = mapped_column(String(32), index=True)
    ref: Mapped[str] = mapped_column(String(32))
    title: Mapped[str] = mapped_column(String(240))
    domain: Mapped[str] = mapped_column(String(80))
    owner: Mapped[str] = mapped_column(String(120))
    status: Mapped[str] = mapped_column(String(16))
    evidence_fresh: Mapped[bool] = mapped_column(Boolean, default=True)
    last_tested: Mapped[date | None] = mapped_column(Date)


class ComplianceSnapshot(Base):
    """Month-end readiness per framework, used for compliance tracking trends."""

    __tablename__ = "compliance_snapshots"
    __table_args__ = (UniqueConstraint("tenant_id", "month", "framework"),)
    id: Mapped[uuid.UUID] = _id()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    month: Mapped[date] = mapped_column(Date)
    framework: Mapped[str] = mapped_column(String(32))
    readiness_pct: Mapped[float] = mapped_column(Float)


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        UniqueConstraint("tenant_id", "ref"),
        CheckConstraint("severity BETWEEN 1 AND 4", name="severity"),
        CheckConstraint("status IN ('open','investigating','contained','resolved')", name="status"),
    )
    id: Mapped[uuid.UUID] = _id()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    ref: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(240))
    severity: Mapped[int] = mapped_column(Integer)
    category: Mapped[str] = mapped_column(String(64))
    business_unit: Mapped[str] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(16), default="open")
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    contained_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Vendor(Base):
    __tablename__ = "vendors"
    __table_args__ = (
        UniqueConstraint("tenant_id", "name"),
        CheckConstraint("tier IN ('critical','high','moderate','low')", name="tier"),
        CheckConstraint("data_access IN ('restricted','confidential','internal','none')", name="data_access"),
        CheckConstraint("assessment_score BETWEEN 0 AND 100", name="assessment"),
    )
    id: Mapped[uuid.UUID] = _id()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    name: Mapped[str] = mapped_column(String(160))
    service: Mapped[str] = mapped_column(String(160))
    tier: Mapped[str] = mapped_column(String(16))
    data_access: Mapped[str] = mapped_column(String(16))
    assessment_score: Mapped[int] = mapped_column(Integer)
    last_assessed: Mapped[date | None] = mapped_column(Date)
    has_soc2_report: Mapped[bool] = mapped_column(Boolean, default=False)
    open_findings: Mapped[int] = mapped_column(Integer, default=0)
    critical_findings: Mapped[int] = mapped_column(Integer, default=0)
    contract_renewal: Mapped[date | None] = mapped_column(Date)


class VulnerabilitySnapshot(Base):
    __tablename__ = "vulnerability_snapshots"
    __table_args__ = (UniqueConstraint("tenant_id", "week_start"),)
    id: Mapped[uuid.UUID] = _id()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    week_start: Mapped[date] = mapped_column(Date)
    critical_open: Mapped[int] = mapped_column(Integer)
    high_open: Mapped[int] = mapped_column(Integer)
    medium_open: Mapped[int] = mapped_column(Integer)
    low_open: Mapped[int] = mapped_column(Integer)
    new_found: Mapped[int] = mapped_column(Integer)
    remediated: Mapped[int] = mapped_column(Integer)
    sla_breaches: Mapped[int] = mapped_column(Integer)
    mean_age_days: Mapped[float] = mapped_column(Float)


class SecOpsMetric(Base):
    __tablename__ = "secops_metrics"
    __table_args__ = (UniqueConstraint("tenant_id", "week_start"),)
    id: Mapped[uuid.UUID] = _id()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    week_start: Mapped[date] = mapped_column(Date)
    mttd_hours: Mapped[float] = mapped_column(Float)
    mttr_hours: Mapped[float] = mapped_column(Float)
    alerts_triaged: Mapped[int] = mapped_column(Integer)
    false_positive_pct: Mapped[float] = mapped_column(Float)
    patch_compliance_pct: Mapped[float] = mapped_column(Float)
    edr_coverage_pct: Mapped[float] = mapped_column(Float)
    mfa_coverage_pct: Mapped[float] = mapped_column(Float)
    phishing_click_pct: Mapped[float] = mapped_column(Float)
    backup_success_pct: Mapped[float] = mapped_column(Float)


class ThreatSignal(Base):
    __tablename__ = "threat_signals"
    __table_args__ = (UniqueConstraint("tenant_id", "week_start", "category"),)
    id: Mapped[uuid.UUID] = _id()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    week_start: Mapped[date] = mapped_column(Date)
    category: Mapped[str] = mapped_column(String(48))
    count: Mapped[int] = mapped_column(Integer)


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[uuid.UUID] = _id()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    user_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id", ondelete="SET NULL"))
    action: Mapped[str] = mapped_column(String(64))
    entity: Mapped[str] = mapped_column(String(48))
    entity_id: Mapped[str | None] = mapped_column(String(64))
    detail: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    ip_address: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
