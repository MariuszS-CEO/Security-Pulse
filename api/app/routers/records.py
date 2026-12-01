"""Editable registers (incidents, risks, vendors, controls) and the audit log. Every change is audited."""

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Query, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import Base
from app.deps import AuditViewer, DbSession, DetailViewer, Principal, RecordEditor, get_scoped, record_audit
from app.models import AuditLog, Control, Incident, Risk, Vendor
from app.schemas import (
    AuditEventOut,
    ControlOut,
    ControlUpdate,
    IncidentCreate,
    IncidentOut,
    IncidentUpdate,
    RiskOut,
    RiskUpdate,
    VendorOut,
    VendorUpdate,
)

router = APIRouter(prefix="/api/v1", tags=["registers"])


def _apply(db: Session, principal: Principal, obj: Base, body: BaseModel, entity: str) -> None:
    changes: dict[str, Any] = {}
    for field, value in body.model_dump(exclude_unset=True).items():
        old = getattr(obj, field)
        if old != value:
            changes[field] = {
                "from": str(old) if old is not None else None,
                "to": str(value) if value is not None else None,
            }
            setattr(obj, field, value)
    if changes:
        record_audit(db, principal, f"{entity}.updated", entity, str(getattr(obj, "id", "")), changes)
    db.commit()


@router.get("/incidents", response_model=list[IncidentOut])
def list_incidents(
    db: DbSession, principal: DetailViewer, open_only: bool = Query(default=False)
) -> list[Incident]:
    q = select(Incident).where(Incident.tenant_id == principal.tenant_id)
    if open_only:
        q = q.where(Incident.status != "resolved")
    return list(db.scalars(q.order_by(Incident.detected_at.desc())))


@router.post("/incidents", response_model=IncidentOut, status_code=status.HTTP_201_CREATED)
def create_incident(body: IncidentCreate, db: DbSession, principal: RecordEditor) -> Incident:
    seq = (
        db.scalar(select(func.count()).select_from(Incident).where(Incident.tenant_id == principal.tenant_id))
        or 0
    )
    ref = f"INC-{3000 + seq + 1}"
    while db.scalar(
        select(Incident.id).where(Incident.tenant_id == principal.tenant_id, Incident.ref == ref)
    ):
        seq += 1
        ref = f"INC-{3000 + seq + 1}"
    incident = Incident(
        tenant_id=principal.tenant_id,
        ref=ref,
        title=body.title,
        severity=body.severity,
        category=body.category,
        business_unit=body.business_unit,
        detected_at=body.detected_at or datetime.now(UTC),
    )
    db.add(incident)
    db.flush()
    record_audit(
        db,
        principal,
        "incident.created",
        "incident",
        str(incident.id),
        {"ref": ref, "severity": body.severity},
    )
    db.commit()
    return incident


@router.patch("/incidents/{incident_id}", response_model=IncidentOut)
def update_incident(
    incident_id: uuid.UUID, body: IncidentUpdate, db: DbSession, principal: RecordEditor
) -> Incident:
    incident = get_scoped(db, Incident, incident_id, principal.tenant_id)
    now = datetime.now(UTC)
    if body.status and body.status != incident.status:
        if body.status != "open" and incident.acknowledged_at is None:
            incident.acknowledged_at = now
        if body.status in ("contained", "resolved") and incident.contained_at is None:
            incident.contained_at = now
        if body.status == "resolved":
            incident.resolved_at = now
        elif incident.resolved_at is not None:
            incident.resolved_at = None  # reopened
    _apply(db, principal, incident, body, "incident")
    return incident


@router.get("/risks", response_model=list[RiskOut])
def list_risks(db: DbSession, principal: DetailViewer) -> list[Risk]:
    return list(db.scalars(select(Risk).where(Risk.tenant_id == principal.tenant_id).order_by(Risk.ref)))


@router.patch("/risks/{risk_id}", response_model=RiskOut)
def update_risk(risk_id: uuid.UUID, body: RiskUpdate, db: DbSession, principal: RecordEditor) -> Risk:
    risk = get_scoped(db, Risk, risk_id, principal.tenant_id)
    _apply(db, principal, risk, body, "risk")
    return risk


@router.get("/vendors", response_model=list[VendorOut])
def list_vendors(db: DbSession, principal: DetailViewer) -> list[Vendor]:
    return list(
        db.scalars(select(Vendor).where(Vendor.tenant_id == principal.tenant_id).order_by(Vendor.name))
    )


@router.patch("/vendors/{vendor_id}", response_model=VendorOut)
def update_vendor(vendor_id: uuid.UUID, body: VendorUpdate, db: DbSession, principal: RecordEditor) -> Vendor:
    vendor = get_scoped(db, Vendor, vendor_id, principal.tenant_id)
    _apply(db, principal, vendor, body, "vendor")
    return vendor


@router.get("/controls", response_model=list[ControlOut])
def list_controls(db: DbSession, principal: DetailViewer, framework: str | None = None) -> list[Control]:
    q = select(Control).where(Control.tenant_id == principal.tenant_id)
    if framework:
        q = q.where(Control.framework == framework)
    return list(db.scalars(q.order_by(Control.framework, Control.ref)))


@router.patch("/controls/{control_id}", response_model=ControlOut)
def update_control(
    control_id: uuid.UUID, body: ControlUpdate, db: DbSession, principal: RecordEditor
) -> Control:
    control = get_scoped(db, Control, control_id, principal.tenant_id)
    _apply(db, principal, control, body, "control")
    return control


@router.get("/audit-log", response_model=list[AuditEventOut])
def audit_log(
    db: DbSession, principal: AuditViewer, limit: int = Query(default=100, ge=1, le=1000)
) -> list[AuditLog]:
    q = (
        select(AuditLog)
        .where(AuditLog.tenant_id == principal.tenant_id)
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
    )
    return list(db.scalars(q))
