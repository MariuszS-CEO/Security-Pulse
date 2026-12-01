import csv
import io

from conftest import login
from openpyxl import load_workbook

from app.routers.reports import DATASETS
from app.services import reporting
from app.services.insights import analyze, board_summary


def test_every_bi_dataset_is_served_as_csv_and_json(client, sample):
    headers = login(client, "executive@brightpath.example")
    catalog = client.get("/api/v1/bi/datasets", headers=headers).json()
    assert [d["name"] for d in catalog["datasets"]] == list(DATASETS)
    for name in DATASETS:
        res = client.get(f"/api/v1/bi/{name}.csv", headers=headers)
        assert res.status_code == 200 and res.headers["content-type"].startswith("text/csv")
        rows = list(csv.DictReader(io.StringIO(res.text)))
        assert rows, name
        assert client.get(f"/api/v1/bi/{name}.json", headers=headers).json()
    assert client.get("/api/v1/bi/unknown.csv", headers=headers).status_code == 404


def test_threat_dataset_contains_actuals_and_forecast(fixed_data):
    rows = reporting.datasets(analyze(fixed_data), fixed_data)["threat_signals"]
    kinds = {r["kind"] for r in rows}
    assert kinds == {"actual", "forecast"}
    assert all(r["lower"] <= r["count"] <= r["upper"] for r in rows if r["kind"] == "forecast")


def test_security_trend_dataset_has_components(fixed_data):
    rows = reporting.datasets(analyze(fixed_data), fixed_data)["security_trend"]
    assert len(rows) == 26 and rows[-1]["score"] == 78.5
    assert {"vulnerability_hygiene", "detection_response", "control_coverage", "human_risk"} <= set(rows[0])


def test_csv_neutralizes_formula_injection():
    out = reporting.to_csv([{"title": '=HYPERLINK("x")', "delta": "-4.5", "tags": ["a", "b"]}])
    assert "'=HYPERLINK" in out and ",-4.5," in out and "a;b" in out


def test_excel_report(client, sample):
    headers = login(client, "executive@brightpath.example")
    res = client.get("/api/v1/reports/executive.xlsx", headers=headers)
    assert res.status_code == 200 and "attachment" in res.headers["content-disposition"]
    wb = load_workbook(io.BytesIO(res.content))
    assert {"Summary", "Risk heat map", "Incidents", "Vendors", "Recommendations"} <= set(wb.sheetnames)
    assert wb.properties.creator == "SecurityPulse"
    summary = wb["Summary"]
    assert "not an audit opinion" in summary["A3"].value


def test_board_pack_html(fixed_data):
    board = board_summary(analyze(fixed_data))
    html = reporting.board_html(board)
    assert "SecurityPulse board pack" in html and "78.5" in html and "not an audit opinion" in html
    assert "<script" not in html
    assert html.count("<li><b>") == len(board["decisions_requested"])
