# SecurityPulse

**One executive view of cybersecurity, compliance, enterprise risk, audit readiness and third-party risk, built for CISOs and boards of large enterprises.**

[![CI](https://github.com/switamariusz-engineerandAIresearch/Security-Pulse/actions/workflows/ci.yml/badge.svg)](https://github.com/switamariusz-engineerandAIresearch/Security-Pulse/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.12-blue) ![FastAPI](https://img.shields.io/badge/FastAPI-API-009688) ![React](https://img.shields.io/badge/React-18-61dafb) ![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-336791) ![Azure](https://img.shields.io/badge/Azure-Terraform-0078d4) ![License](https://img.shields.io/badge/license-MIT-green)

> All screenshots and figures come from **Brightpath Cloud (sample)**, a fictional organization bundled for demos.
> SecurityPulse scores are internal management metrics calculated from the data shown. They are **not an audit
> opinion, a certification, or an external security rating**.

---

## Executive Summary

Boards now ask security leaders the same questions every quarter: *Are we getting more secure? What are our
biggest risks? Are we ready for the audit? Which suppliers could hurt us? What do you need from us?* The
answers usually live in a SIEM, a vulnerability scanner, a GRC tool, a vendor-risk spreadsheet and a ticketing
system, and are stitched together by hand into slides.

SecurityPulse is a platform designed for Fortune 500-scale CISOs, security operations leaders and board members.
It turns those sources into a small set of explainable measures, a security score, an enterprise risk score,
audit readiness per framework, open incidents, vendor risk, vulnerability trends and security operations KPIs,
and presents them three ways:

- **Executive Overview** for the CISO and leadership team, refreshed continuously.
- **Board Dashboard** with a plain-language narrative, a risk heat map, trends and the decisions requested, ready
  to print or save as PDF.
- **Operational dashboards** for each area, plus Excel, Power BI and Grafana outputs that show the same numbers.

Every score shows its components and weights, every forecast shows its method and backtest error, and every
recommendation cites the data that triggered it.

## Solution Overview

| Dashboard area | What it shows | Sample figure (Brightpath Cloud, sample) |
|---|---|---|
| Executive Overview | Eight headline KPIs, Security Score trend, residual heat map, compliance status, top recommendations, riskiest vendors | 8 KPIs, 11 recommendations (5 P1) |
| Risk Score | Enterprise Risk Score with four weighted components, residual / inherent heat maps, top risks | **39.7 / 100, Moderate**; 15 active risks, 3 high residual, 4 treatments overdue |
| Security Score | Weekly posture score with four components | **78.5 / 100, Good**, +17.6 over 13 weeks (48.9 at the start of the 26-week history) |
| Audit Readiness | Readiness by framework, gap list, stale evidence | **77.7%** overall; ISO 27001 85.8%, SOC 2 84.2%, NIST CSF 2.0 77.3%, GDPR 58.9% |
| Open Incidents | Live queue, severity mix, MTTA / MTTC / MTTR over 90 days | **6 open** (0 SEV1, 2 SEV2, 3 SEV3, 1 SEV4); MTTA 18 min, MTTC 3.8 h, MTTR 26.3 h |
| Vendor Risk | Residual risk per third party, overdue assessments, renewals | Key-vendor exposure **38.9 / 100**; 2 high, 4 medium, 6 low; 3 assessments overdue |
| Vulnerability Trends | Open critical / high / medium / low, SLA breaches, remediation rate, forecast | 6 critical, 39 high, 6 SLA breaches; critical + high forecast 42.9 in 4 weeks |
| Compliance Status | Status counts and month-by-month tracking per framework | GDPR +20.9 and SOC 2 +18.2 points across 12 monthly snapshots |
| Security Operations Metrics | MTTD, MTTR, MFA, EDR, patching, phishing, backup, false positives vs targets | 2 of 8 targets met (MTTR 22.1 h, backup 99.0%) |
| AI Recommendations | Prioritized, explainable actions with simulated score effect | e.g. "Clear 6 remediation-SLA breaches..." → Security Score +4.5 (simulated) |

**Advanced capabilities**

- **Threat trend forecasting**: damped Holt exponential smoothing per threat category with an 80% band and a
  holdout backtest. Sample: total threat signals forecast **+2.3%** over the next 4 weeks (3,773 → 3,860;
  backtest MAPE 3.8%), led by phishing **+10.1%** (770 → 848).
- **Risk heat maps**: 5 x 5 likelihood x impact, residual or inherent. Sample residual cells: L3 x I5 = 2
  (R-01, R-03), L4 x I4 = 1 (R-06), L3 x I4 = 3 (R-02, R-10, R-15).
- **Compliance tracking**: SOC 2, ISO 27001, NIST CSF 2.0 and GDPR from one control set, with monthly history.
- **Executive reporting**: Excel workbook (summary, colored heat map, one sheet per dataset) and a self-contained
  HTML board pack (print or save as PDF).
- **Board-ready visualizations**: a dedicated board page with print CSS.
- **Integrations**: Power BI (Web connector, Power Query and DAX included), Grafana (provisioned dashboard),
  Azure deployment (Terraform).

## Dashboard Screenshots

Real captures of the running application (headless Chrome against the API and the production web build) with
the fictional sample tenant.

**Executive Overview**
![Executive Overview](docs/screenshots/executive-overview.png)

**Board Dashboard** (print-ready)
![Board Dashboard](docs/screenshots/board-dashboard.png)

**Enterprise Risk Score and heat map**
![Risk Score and heat map](docs/screenshots/risk-heatmap.png)

**Threat trends and forecast, vulnerability trends**
![Threat forecast](docs/screenshots/threat-forecast.png)

## Product Roadmap

| Horizon | Theme | Items |
|---|---|---|
| Now (v0.1) | Executive visibility | Ten dashboard areas, board page and pack, Excel export, BI datasets, Grafana dashboard, Azure Terraform, RBAC, multi-tenant data model, audit log |
| Next | Live data connectors | Scheduled ingestion from SIEM (Microsoft Sentinel, Splunk), vulnerability scanners, Microsoft Defender, Entra ID, ServiceNow / Jira, GRC and vendor-risk tools; data freshness indicators |
| Next | Enterprise identity | OIDC / Entra ID SSO, SCIM provisioning, per-business-unit scoping |
| Later | Benchmarks and appetite | Board-approved risk appetite thresholds per category, quarter-over-quarter board pack archive, configurable scoring weights with change history |
| Later | Narrative assistance | Optional LLM-drafted board narrative from the structured recommendation output, behind a feature flag, with human approval |
| Later | Scale | Materialized score history, row-level security in PostgreSQL, Front Door + WAF, private endpoints for Key Vault |

## Architecture Diagram

```mermaid
flowchart LR
  subgraph Sources["Security and GRC sources"]
    SIEM[SIEM / SOC metrics]
    VM[Vulnerability scanner]
    GRC[Controls and evidence]
    TPRM[Vendor assessments]
    ITSM[Incident tickets]
  end
  subgraph Azure["SecurityPulse on Azure Container Apps"]
    WEB["React dashboards<br/>(nginx, strict CSP)"]
    API["FastAPI<br/>auth, RBAC, tenant scoping"]
    ENG["Analytics engine<br/>scores, heat maps,<br/>forecasts, recommendations"]
    REP["Reports<br/>Excel, board pack"]
    BI["BI datasets<br/>CSV / JSON"]
    DB[("PostgreSQL Flexible Server<br/>private, TLS")]
    KV[Key Vault]
  end
  EXEC((CISO and executives))
  BOARD((Board members))
  GRAF[Grafana]
  PBI[Power BI]
  Sources -->|ingestion| DB
  EXEC --> WEB
  BOARD --> WEB
  WEB -->|/api/v1| API
  API --> ENG --> DB
  API --> REP
  API --> BI
  KV -.->|managed identity| API
  PBI -->|read-only token| BI
  GRAF -->|SELECT-only role| DB
```

More detail, including the request sequence, ER diagram, scoring formulas, forecast method and RBAC matrix, is
in [docs/architecture.md](docs/architecture.md). Security controls are in [docs/security.md](docs/security.md).

## Business Outcomes

These are the outcomes SecurityPulse is designed to support. They are product goals, not measured customer results.

- **Board confidence through consistency.** One scoring model feeds the dashboards, the board pack, Excel and
  Power BI, so the number a director sees in the pack is the number the CISO sees in the app.
- **Less time assembling reports.** The quarterly board pack and the Excel workbook are generated from live data
  instead of being rebuilt in slides.
- **Faster, better-argued decisions.** Each recommendation states the trigger, the action and the simulated score
  effect, which turns "we need budget" into "this closes 2 GDPR controls and raises readiness by about 22 points".
- **Earlier warning.** Threat and vulnerability forecasts with stated error bands help security operations plan
  staffing and campaigns before volumes peak.
- **Third-party risk that tracks renewals.** Vendor residual risk, overdue assessments and renewals in the next 90
  days are shown together, so contract renewals become a control point.
- **Audit readiness without surprises.** Readiness by framework, stale evidence and the gap list are visible all
  year, not only in the weeks before fieldwork.

---

## Quick start

### Docker Compose (API, web, PostgreSQL, Grafana)

```bash
cp .env.example .env                                   # local-only example passwords; change them
docker compose up --build -d
docker compose run --rm api securitypulse load-sample  # fictional Brightpath Cloud tenant
```

| Service | URL |
|---|---|
| Web dashboards | http://localhost:8080 |
| API docs (OpenAPI) | http://localhost:8000/api/docs |
| Grafana | http://localhost:3000 (user `admin`, password `GRAFANA_ADMIN_PASSWORD` from `.env`) |

Requires Docker Compose v2.23 or later.

### Without Docker

```bash
make install                 # api/.venv + web/node_modules
make demo                    # SQLite database with the sample tenant
make dev-api                 # http://localhost:8000
make dev-web                 # http://localhost:5173 (proxies /api)
```

PostgreSQL works the same way: set `SP_DATABASE_URL=postgresql+psycopg://user:pass@host:5432/db`, then run
`securitypulse migrate` and `securitypulse load-sample`.

### Sample sign-in

Organization `brightpath`, password `PulseDemo-2026!` (sample only), with any of these fictional accounts:

| Email | Role | Sees |
|---|---|---|
| `admin@brightpath.example` | admin | everything, can issue integration tokens |
| `security.lead@brightpath.example` | security_lead | all dashboards, edits, exports, audit log |
| `analyst@brightpath.example` | analyst | all dashboards, edits registers |
| `executive@brightpath.example` | executive | all dashboards and exports, read-only |
| `board@brightpath.example` | board_member | Executive Overview, Board Dashboard, board pack |

The sample tenant, its vendors and its people are invented. Sample dates are relative to the load date, so the
dashboards always show a current quarter. Loading the sample is refused when `SP_ENVIRONMENT=production`.

## Integrations

### Grafana

`docker compose up` starts Grafana 11 with a provisioned **SecurityPulse PostgreSQL** data source and the
**SecurityPulse - Security Operations** dashboard (13 panels: open incidents, high-severity incidents, high
residual risks, critical vulnerabilities, MFA coverage, overdue vendor assessments, vulnerability, threat, MTTD /
MTTR, coverage and compliance trends, a residual heat-map table and a vendor table). It connects as
`securitypulse_reader`, a role created at database initialization and granted SELECT on analytics tables only by
the migration; it cannot read users, tokens or the audit log. Choose the tenant with the dashboard variable. For
Azure Managed Grafana set `enable_managed_grafana = true` and import `grafana/dashboards/securitypulse.json`.

### Power BI

See [powerbi/README.md](powerbi/README.md). In short: issue a read-only token
(`securitypulse issue-token --tenant brightpath --email executive@brightpath.example`), add the Power Query
function and tables from `powerbi/SecurityPulse.pq`, and add the measures from `powerbi/measures.dax`. Thirteen
datasets are available at `/api/v1/bi/<name>.csv` and `.json`.

### Executive reports

- `GET /api/v1/reports/executive.xlsx`: summary, colored residual heat map and one sheet per dataset.
- `GET /api/v1/reports/board.html`: self-contained, print-ready board pack (no scripts; print or save as PDF).
- Both are available from **Reports & BI** in the web app; exports are audited.

## Azure deployment (Terraform)

`infra/terraform` deploys a resource group, Log Analytics, a VNet with a delegated subnet and private DNS for
**PostgreSQL Flexible Server 16** (private access, TLS required, zone-redundant HA and geo-redundant backups in
prod), a **Container Apps** environment with the web app (external ingress), the API (internal ingress) and a
manual **migration job**, a user-assigned identity with *Key Vault Secrets User* on your existing Key Vault, and
optional Azure Managed Grafana.

```bash
cd infra/terraform
cp terraform.tfvars.example terraform.tfvars   # subscription, images, Key Vault ID (no secrets)
terraform init                                 # configure the commented azurerm backend first
terraform plan -out tfplan && terraform apply tfplan
az containerapp job start -n "$(terraform output -raw migration_job)" -g rg-securitypulse-prod
```

Before applying, create two Key Vault secrets: `securitypulse-pg-admin-password` and `securitypulse-database-url`
(`postgresql://spadmin:<password>@<postgres_fqdn>:5432/securitypulse?sslmode=require`). Terraform state holds the
admin password read from Key Vault, so use the encrypted remote backend. The configuration passes `terraform fmt`
and `terraform validate` in CI; review network, SKU and region choices for your environment before applying.

## Testing and CI

```bash
make lint test                 # ruff, mypy, TypeScript, pytest on SQLite
SP_TEST_DATABASE_URL=postgresql+psycopg://... make test-pg
```

GitHub Actions (`.github/workflows/ci.yml`) runs lint, types and tests on SQLite and PostgreSQL, applies the
migration and loads the sample on PostgreSQL, builds the web app, runs `terraform fmt` / `validate`, validates the
compose file and Grafana JSON, and builds both images.

## Repository layout

```
api/                FastAPI service, Alembic migration, scoring / forecast / recommendation engine, tests
  app/data/         fictional sample tenant (JSON)
web/                React + TypeScript dashboards (Vite), nginx config
grafana/            provisioning and dashboard JSON
powerbi/            Power Query (M), DAX measures, how-to
infra/terraform/    Azure deployment
docs/               architecture, security controls, screenshots
```

## Important notes

- Scores, forecasts and recommendations are internal management metrics computed by SecurityPulse from the data
  provided. They are not an audit opinion, a certification or an external security rating, and they are only as
  good as the source data.
- The "AI Recommendations" area is an explainable rule engine with what-if simulation; it does not call an
  external model and needs no API key.
- No customer names, logos or results are claimed. The sample organization is fictional.

## License

[MIT](LICENSE) © 2026 switamariusz-engineerandAIresearch
