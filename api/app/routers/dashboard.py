"""Read-only analytics for every dashboard area, plus the board summary."""

from typing import Any

from fastapi import APIRouter
from sqlalchemy.orm import Session

from app.deps import BoardViewer, DbSession, DetailViewer, Principal
from app.services.insights import analyze, board_summary, overview
from app.services.scoring import load_tenant_data

router = APIRouter(prefix="/api/v1", tags=["dashboards"])


def tenant_analysis(db: Session, principal: Principal) -> dict[str, Any]:
    return analyze(load_tenant_data(db, principal.tenant))


def _area(a: dict[str, Any], key: str) -> dict[str, Any]:
    return {"tenant": a["tenant"], "as_of": a["as_of"], "notice": a["notice"], **a[key]}


@router.get(
    "/dashboard/overview", summary="Executive Overview: headline scores, trends and top recommendations"
)
def get_overview(db: DbSession, principal: BoardViewer) -> dict[str, Any]:
    return overview(tenant_analysis(db, principal))


@router.get("/board", summary="Board-ready summary with narrative and decisions requested")
def get_board(db: DbSession, principal: BoardViewer) -> dict[str, Any]:
    return board_summary(tenant_analysis(db, principal))


@router.get("/dashboard/risk", summary="Enterprise Risk Score, components, heat maps and top risks")
def get_risk(db: DbSession, principal: DetailViewer) -> dict[str, Any]:
    return _area(tenant_analysis(db, principal), "risk")


@router.get("/dashboard/security", summary="Security Score, components and weekly trend")
def get_security(db: DbSession, principal: DetailViewer) -> dict[str, Any]:
    return _area(tenant_analysis(db, principal), "security")


@router.get("/dashboard/audit-readiness", summary="Audit readiness per framework and the gap list")
def get_audit(db: DbSession, principal: DetailViewer) -> dict[str, Any]:
    return _area(tenant_analysis(db, principal), "audit")


@router.get("/dashboard/compliance", summary="Compliance status and month-by-month tracking")
def get_compliance(db: DbSession, principal: DetailViewer) -> dict[str, Any]:
    return _area(tenant_analysis(db, principal), "compliance")


@router.get("/dashboard/incidents", summary="Open incidents, response times and weekly volume")
def get_incidents(db: DbSession, principal: DetailViewer) -> dict[str, Any]:
    return _area(tenant_analysis(db, principal), "incidents")


@router.get("/dashboard/vendors", summary="Third-party residual risk")
def get_vendors(db: DbSession, principal: DetailViewer) -> dict[str, Any]:
    return _area(tenant_analysis(db, principal), "vendors")


@router.get("/dashboard/vulnerabilities", summary="Vulnerability trends and critical/high forecast")
def get_vulnerabilities(db: DbSession, principal: DetailViewer) -> dict[str, Any]:
    return _area(tenant_analysis(db, principal), "vulnerabilities")


@router.get("/dashboard/secops", summary="Security operations KPIs against targets")
def get_secops(db: DbSession, principal: DetailViewer) -> dict[str, Any]:
    return _area(tenant_analysis(db, principal), "secops")


@router.get("/dashboard/threats", summary="Threat signal trends and forecast by category")
def get_threats(db: DbSession, principal: DetailViewer) -> dict[str, Any]:
    return _area(tenant_analysis(db, principal), "threats")


@router.get("/dashboard/recommendations", summary="Explainable, prioritized recommendations")
def get_recommendations(db: DbSession, principal: DetailViewer) -> dict[str, Any]:
    a = tenant_analysis(db, principal)
    return {
        "tenant": a["tenant"],
        "as_of": a["as_of"],
        "notice": a["notice"],
        "engine": "rules-v1: documented thresholds over tenant metrics with what-if score simulation; no external model",
        "items": a["recommendations"],
    }
