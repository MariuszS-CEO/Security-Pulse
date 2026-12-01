from conftest import PASSWORD, login

AREAS = [
    "risk",
    "security",
    "audit-readiness",
    "compliance",
    "incidents",
    "vendors",
    "vulnerabilities",
    "secops",
    "threats",
    "recommendations",
]


def test_health(client):
    assert client.get("/healthz").json() == {"status": "ok"}
    assert client.get("/readyz").status_code == 200


def test_login_me_logout(client, sample):
    headers = login(client, "security.lead@brightpath.example")
    me = client.get("/api/v1/auth/me", headers=headers).json()
    assert me["user"]["role"] == "security_lead" and me["is_sample"]
    assert "password_hash" not in me["user"]
    assert client.post("/api/v1/auth/logout", headers=headers).status_code == 204
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_bad_login_and_lockout(client, sample):
    body = {"tenant": "brightpath", "email": "analyst@brightpath.example", "password": "wrong-password"}
    for _ in range(5):
        assert client.post("/api/v1/auth/login", json=body).status_code == 401
    locked = client.post("/api/v1/auth/login", json=body | {"password": PASSWORD})
    assert locked.status_code == 429
    unknown = client.post("/api/v1/auth/login", json=body | {"email": "nobody@brightpath.example"})
    assert unknown.status_code == 401


def test_every_dashboard_area_returns_sample_numbers(client, sample):
    headers = login(client, "executive@brightpath.example")
    overview = client.get("/api/v1/dashboard/overview", headers=headers).json()
    assert overview["security_score"]["score"] > 0
    assert overview["incidents"]["open_total"] == 6
    assert "not an audit opinion" in overview["notice"]
    for area in AREAS:
        res = client.get(f"/api/v1/dashboard/{area}", headers=headers)
        assert res.status_code == 200, area
        assert res.json()["notice"]
    assert res.headers["X-Content-Type-Options"] == "nosniff"


def test_board_member_sees_board_material_only(client, sample):
    headers = login(client, "board@brightpath.example")
    assert client.get("/api/v1/board", headers=headers).status_code == 200
    assert client.get("/api/v1/dashboard/overview", headers=headers).status_code == 200
    assert client.get("/api/v1/reports/board.html", headers=headers).status_code == 200
    for path in [
        "/api/v1/dashboard/risk",
        "/api/v1/incidents",
        "/api/v1/bi/risks.csv",
        "/api/v1/reports/executive.xlsx",
    ]:
        assert client.get(path, headers=headers).status_code == 403, path


def test_unauthenticated_requests_are_rejected(client, sample):
    assert client.get("/api/v1/dashboard/overview").status_code == 401
    assert client.get("/api/v1/board", headers={"Authorization": "Bearer sp_not-a-token"}).status_code == 401


def test_incident_lifecycle_is_audited(client, sample):
    analyst = login(client, "analyst@brightpath.example")
    created = client.post(
        "/api/v1/incidents",
        headers=analyst,
        json={
            "title": "Test phishing report",
            "severity": 3,
            "category": "Phishing",
            "business_unit": "Finance",
        },
    )
    assert created.status_code == 201
    inc = created.json()
    resolved = client.patch(
        f"/api/v1/incidents/{inc['id']}", headers=analyst, json={"status": "resolved"}
    ).json()
    assert resolved["status"] == "resolved" and resolved["resolved_at"] and resolved["contained_at"]
    lead = login(client, "security.lead@brightpath.example")
    actions = [e["action"] for e in client.get("/api/v1/audit-log", headers=lead).json()]
    assert "incident.created" in actions and "incident.updated" in actions
    exec_headers = login(client, "executive@brightpath.example")
    assert (
        client.patch(
            f"/api/v1/incidents/{inc['id']}", headers=exec_headers, json={"status": "open"}
        ).status_code
        == 403
    )


def test_risk_update_changes_score(client, sample):
    lead = login(client, "security.lead@brightpath.example")
    before = client.get("/api/v1/dashboard/risk", headers=lead).json()
    risk = next(r for r in client.get("/api/v1/risks", headers=lead).json() if r["ref"] == "R-01")
    res = client.patch(
        f"/api/v1/risks/{risk['id']}", headers=lead, json={"residual_likelihood": 1, "residual_impact": 2}
    )
    assert res.status_code == 200 and res.json()["residual_score"] == 2
    after = client.get("/api/v1/dashboard/risk", headers=lead).json()
    assert after["components"]["risk_register"] < before["components"]["risk_register"]
    bad = client.patch(f"/api/v1/risks/{risk['id']}", headers=lead, json={"residual_impact": 9})
    assert bad.status_code == 422


def test_tenant_isolation(client, sample, other_tenant):
    lead = login(client, "security.lead@brightpath.example")
    risk_id = client.get("/api/v1/risks", headers=lead).json()[0]["id"]
    other = login(client, "admin@otherco.example", tenant="otherco")
    assert client.get("/api/v1/risks", headers=other).json() == []
    assert (
        client.patch(f"/api/v1/risks/{risk_id}", headers=other, json={"status": "closed"}).status_code == 404
    )
    assert client.get("/api/v1/dashboard/overview", headers=other).json()["incidents"]["open_total"] == 0


def test_integration_token_for_powerbi(client, sample):
    admin = login(client, "admin@brightpath.example")
    res = client.post(
        "/api/v1/auth/tokens", headers=admin, json={"email": "executive@brightpath.example", "days": 30}
    )
    assert res.status_code == 201
    token = {"Authorization": f"Bearer {res.json()['token']}"}
    assert client.get("/api/v1/bi/scores.json", headers=token).status_code == 200
    assert (
        client.patch("/api/v1/risks/00000000-0000-0000-0000-000000000000", headers=token, json={}).status_code
        == 403
    )
    lead = login(client, "security.lead@brightpath.example")
    assert (
        client.post(
            "/api/v1/auth/tokens", headers=lead, json={"email": "executive@brightpath.example"}
        ).status_code
        == 403
    )
