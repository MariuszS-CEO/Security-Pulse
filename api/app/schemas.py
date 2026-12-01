"""Pydantic request/response models for authentication and the editable registers."""

import uuid
from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field

IncidentStatus = Literal["open", "investigating", "contained", "resolved"]
RiskStatus = Literal["open", "monitoring", "closed"]
Treatment = Literal["mitigate", "accept", "transfer", "avoid"]
ControlStatus = Literal["implemented", "partial", "missing", "not_applicable"]


class LoginRequest(BaseModel):
    tenant: str = Field(min_length=1, max_length=64)
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    email: str
    display_name: str
    role: str


class LoginResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105 - OAuth token type, not a secret
    expires_at: datetime
    user: UserOut
    tenant_name: str
    is_sample: bool
    permissions: list[str]


class MeResponse(BaseModel):
    user: UserOut
    tenant_name: str
    is_sample: bool
    permissions: list[str]


class TokenRequest(BaseModel):
    email: EmailStr
    label: str = Field(default="powerbi", min_length=1, max_length=64)
    days: int = Field(default=90, ge=1, le=365)


class TokenResponse(BaseModel):
    token: str
    label: str
    expires_at: datetime


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    ref: str
    title: str
    severity: int
    category: str
    business_unit: str
    status: IncidentStatus
    detected_at: datetime
    acknowledged_at: datetime | None
    contained_at: datetime | None
    resolved_at: datetime | None


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=240)
    severity: int = Field(ge=1, le=4)
    category: str = Field(min_length=2, max_length=64)
    business_unit: str = Field(min_length=2, max_length=80)
    detected_at: datetime | None = None


class IncidentUpdate(BaseModel):
    status: IncidentStatus | None = None
    severity: int | None = Field(default=None, ge=1, le=4)
    title: str | None = Field(default=None, min_length=3, max_length=240)


class RiskOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    ref: str
    title: str
    category: str
    owner: str
    inherent_likelihood: int
    inherent_impact: int
    residual_likelihood: int
    residual_impact: int
    inherent_score: int
    residual_score: int
    treatment: Treatment
    status: RiskStatus
    due_date: date | None


class RiskUpdate(BaseModel):
    residual_likelihood: int | None = Field(default=None, ge=1, le=5)
    residual_impact: int | None = Field(default=None, ge=1, le=5)
    treatment: Treatment | None = None
    status: RiskStatus | None = None
    due_date: date | None = None
    owner: str | None = Field(default=None, min_length=2, max_length=120)


class VendorOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    service: str
    tier: str
    data_access: str
    assessment_score: int
    last_assessed: date | None
    has_soc2_report: bool
    open_findings: int
    critical_findings: int
    contract_renewal: date | None


class VendorUpdate(BaseModel):
    assessment_score: int | None = Field(default=None, ge=0, le=100)
    last_assessed: date | None = None
    has_soc2_report: bool | None = None
    open_findings: int | None = Field(default=None, ge=0)
    critical_findings: int | None = Field(default=None, ge=0)


class ControlOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    framework: str
    ref: str
    title: str
    domain: str
    owner: str
    status: ControlStatus
    evidence_fresh: bool
    last_tested: date | None


class ControlUpdate(BaseModel):
    status: ControlStatus | None = None
    evidence_fresh: bool | None = None
    last_tested: date | None = None


class AuditEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    user_id: uuid.UUID | None
    action: str
    entity: str
    entity_id: str | None
    detail: dict[str, object]
    created_at: datetime
