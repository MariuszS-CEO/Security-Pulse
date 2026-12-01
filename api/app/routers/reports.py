"""Executive reporting (Excel, HTML board pack) and BI datasets for Power BI and Grafana."""

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response, status

from app.deps import BoardViewer, DbSession, Exporter, Principal, record_audit, require
from app.security import Permission
from app.services import reporting
from app.services.insights import analyze, board_summary
from app.services.scoring import load_tenant_data

router = APIRouter(prefix="/api/v1", tags=["reports & BI"])
XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
DATASETS = (
    "scores",
    "security_trend",
    "risks",
    "risk_heatmap",
    "incidents",
    "vendors",
    "vulnerabilities",
    "secops_metrics",
    "threat_signals",
    "compliance",
    "compliance_tracking",
    "controls",
    "recommendations",
)


def _stamp(principal: Principal) -> str:
    return f"{principal.tenant.slug}-{datetime.now(UTC):%Y%m%d}"


@router.get("/reports/executive.xlsx", summary="Executive workbook: summary, heat map and every dataset")
def executive_workbook(
    db: DbSession,
    principal: Exporter,
    _detail: Principal = Depends(require(Permission.VIEW_DETAIL)),
) -> Response:
    data = load_tenant_data(db, principal.tenant)
    body = reporting.excel_report(analyze(data), data)
    record_audit(db, principal, "report.exported", "report", "executive.xlsx")
    db.commit()
    return Response(
        body,
        media_type=XLSX,
        headers={
            "Content-Disposition": f'attachment; filename="securitypulse-executive-{_stamp(principal)}.xlsx"'
        },
    )


@router.get("/reports/board.html", summary="Print-ready board pack (save as PDF from the browser)")
def board_pack(db: DbSession, principal: Exporter, _board: BoardViewer) -> Response:
    html = reporting.board_html(board_summary(analyze(load_tenant_data(db, principal.tenant))))
    record_audit(db, principal, "report.exported", "report", "board.html")
    db.commit()
    return Response(
        html,
        media_type="text/html; charset=utf-8",
        headers={
            "Content-Disposition": f'inline; filename="securitypulse-board-{_stamp(principal)}.html"',
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:",
        },
    )


@router.get("/bi/datasets", summary="Catalog of BI datasets (Power BI Web connector, Grafana, scripts)")
def bi_catalog(principal: Principal = Depends(require(Permission.VIEW_DETAIL))) -> dict[str, Any]:
    return {
        "datasets": [
            {"name": n, "csv": f"/api/v1/bi/{n}.csv", "json": f"/api/v1/bi/{n}.json"} for n in DATASETS
        ],
        "auth": "Authorization: Bearer <token>; issue a long-lived read-only token with POST /api/v1/auth/tokens",
    }


def _dataset(db: DbSession, principal: Principal, name: str) -> list[dict[str, Any]]:
    if name not in DATASETS:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Unknown dataset '{name}'")
    data = load_tenant_data(db, principal.tenant)
    return reporting.datasets(analyze(data), data)[name]


@router.get("/bi/{name}.csv", summary="One BI dataset as CSV")
def bi_csv(
    name: str, db: DbSession, principal: Principal = Depends(require(Permission.VIEW_DETAIL))
) -> Response:
    return Response(reporting.to_csv(_dataset(db, principal, name)), media_type="text/csv; charset=utf-8")


@router.get("/bi/{name}.json", summary="One BI dataset as a JSON array of rows")
def bi_json(
    name: str, db: DbSession, principal: Principal = Depends(require(Permission.VIEW_DETAIL))
) -> list[dict[str, Any]]:
    return _dataset(db, principal, name)
