# SecurityPulse architecture

## Components

```mermaid
flowchart LR
  subgraph Sources["Security and GRC sources (integration roadmap)"]
    SIEM[SIEM / SOC metrics]
    VM[Vulnerability scanner]
    GRC[Control and evidence register]
    TPRM[Vendor assessments]
    ITSM[Incident tickets]
  end
  subgraph Platform["SecurityPulse"]
    API["FastAPI service<br/>auth, RBAC, tenant scoping"]
    ENG["Analytics engine<br/>scores, heat maps, forecasts,<br/>recommendation rules"]
    REP["Reporting<br/>Excel workbook, HTML board pack"]
    BI["BI datasets<br/>CSV / JSON"]
    DB[(PostgreSQL)]
  end
  WEB["React dashboards<br/>executive, board, operational"]
  GRAF[Grafana]
  PBI[Power BI]
  Sources -->|"batch load (sample loader today)"| DB
  API --> ENG --> DB
  API --> REP
  API --> BI
  WEB -->|"/api/v1 (bearer token)"| API
  PBI -->|"Web connector + read-only token"| BI
  GRAF -->|"securitypulse_reader (SELECT only)"| DB
```

* **API (`api/`)**: FastAPI, SQLAlchemy 2, Alembic, psycopg 3. Every request resolves a principal from a
  bearer token, checks a permission from the RBAC matrix and scopes every query by `tenant_id`.
* **Analytics engine (`api/app/services/`)**: pure functions over the tenant's rows. `scoring.py` (scores,
  heat maps, readiness, vendor risk, incidents, trends), `forecast.py` (damped Holt), `recommendations.py`
  (rules with what-if simulation), `insights.py` (overview and board composition), `reporting.py` (datasets,
  Excel, board pack). One `analyze()` pass feeds dashboards, exports and BI so numbers always agree.
* **Web (`web/`)**: React 18 + TypeScript + Vite, no chart library (hand-written SVG), served by unprivileged
  nginx with a strict CSP. The board page has print CSS (A4 landscape).
* **Grafana (`grafana/`)**: provisioned PostgreSQL data source and one dashboard (13 panels) reading the same
  tables through a least-privilege role that cannot read `users`, `api_tokens` or `audit_log`.
* **Power BI (`powerbi/`)**: Power Query (M) and DAX against `/api/v1/bi/<dataset>.csv`.
* **Azure (`infra/terraform/`)**: Container Apps (api, web, migration job) on a VNet, PostgreSQL Flexible
  Server with private access and TLS required, Key Vault secret references through a user-assigned identity,
  Log Analytics, optional Azure Managed Grafana.

## Request flow

```mermaid
sequenceDiagram
  participant U as Executive (browser)
  participant W as nginx + React
  participant A as FastAPI
  participant D as PostgreSQL
  U->>W: GET /#/board
  W->>A: GET /api/v1/board (Authorization: Bearer sp_...)
  A->>D: token digest lookup, user, tenant
  A->>A: permission board:view
  A->>D: SELECT tenant rows (risks, controls, incidents, vendors, weekly series)
  A->>A: analyze(): scores, heat map, forecast, recommendations
  A-->>W: JSON with notice "not an audit opinion"
  W-->>U: board dashboard (print to PDF)
```

## Database schema

```mermaid
erDiagram
  tenants ||--o{ users : has
  tenants ||--o{ api_tokens : has
  users ||--o{ api_tokens : owns
  tenants ||--o{ risks : has
  tenants ||--o{ controls : has
  tenants ||--o{ compliance_snapshots : has
  tenants ||--o{ incidents : has
  tenants ||--o{ vendors : has
  tenants ||--o{ vulnerability_snapshots : has
  tenants ||--o{ secops_metrics : has
  tenants ||--o{ threat_signals : has
  tenants ||--o{ audit_log : has
  tenants {
    uuid id PK
    string slug UK
    string name
    bool is_sample
  }
  users {
    uuid id PK
    uuid tenant_id FK
    string email
    string role
    string password_hash
    int failed_logins
    timestamptz locked_until
  }
  api_tokens {
    uuid id PK
    uuid user_id FK
    string token_hash UK
    string label
    timestamptz expires_at
    timestamptz revoked_at
  }
  risks {
    uuid id PK
    string ref
    string category
    int inherent_likelihood
    int inherent_impact
    int residual_likelihood
    int residual_impact
    string treatment
    string status
    date due_date
  }
  controls {
    uuid id PK
    string framework
    string ref
    string domain
    string status
    bool evidence_fresh
    date last_tested
  }
  compliance_snapshots {
    uuid id PK
    date month
    string framework
    float readiness_pct
  }
  incidents {
    uuid id PK
    string ref
    int severity
    string status
    timestamptz detected_at
    timestamptz acknowledged_at
    timestamptz contained_at
    timestamptz resolved_at
  }
  vendors {
    uuid id PK
    string name
    string tier
    string data_access
    int assessment_score
    date last_assessed
    bool has_soc2_report
    int open_findings
    int critical_findings
    date contract_renewal
  }
  vulnerability_snapshots {
    uuid id PK
    date week_start
    int critical_open
    int high_open
    int sla_breaches
    float mean_age_days
  }
  secops_metrics {
    uuid id PK
    date week_start
    float mttd_hours
    float mttr_hours
    float mfa_coverage_pct
    float edr_coverage_pct
    float patch_compliance_pct
    float phishing_click_pct
  }
  threat_signals {
    uuid id PK
    date week_start
    string category
    int count
  }
  audit_log {
    uuid id PK
    uuid user_id FK
    string action
    string entity
    json detail
    timestamptz created_at
  }
```

Constraints: unique `(tenant_id, ref)` / `(tenant_id, week_start[, category])`, check constraints for
1-5 scales, severities, statuses, tiers and roles. One Alembic revision (`0001`) creates everything; a
test asserts the migration matches the ORM models.

## Scoring methods

All scores are **internal management metrics**, reproducible from the data, and not an audit opinion.

| Measure | Method |
|---|---|
| Security Score (0-100, higher is better) | Weighted weekly: vulnerability hygiene 30% (`100 - 3*critical - 0.4*high - SLA breaches`), detection and response 25% (mean of `100*4h/MTTD` and `100*24h/MTTR`, capped), control coverage 30% (mean of EDR, MFA, patch, backup %), human risk 15% (`100 - 8*phishing click %`). |
| Enterprise Risk Score (0-100, lower is better) | Register exposure 45% (`60% * mean residual/25 + 40% * share of residual >= 15`), open incidents 20% (SEV1 40, SEV2 15, SEV3 5, SEV4 1; cap 100), key-vendor exposure 20% (mean residual of critical/high tier), threat momentum 15% (`50 + 2 * forecast % change`). Bands: Low < 25, Moderate < 45, Elevated < 65, High. |
| Audit readiness | Per framework: implemented 1, partial 0.5, missing 0; implemented or partial with stale evidence x 0.8; not-applicable excluded. Ready >= 85, minor gaps >= 70. |
| Vendor residual risk | `100 * tier weight * data weight * (0.35 + 0.65 * (100 - assessment)/100) + findings (5 per critical + 1 per open, cap 15) + 10 if assessment overdue - 5 with SOC 2 report`. High >= 50, medium >= 30. |
| Heat map | 5 x 5 counts of active (non-closed) risks by residual or inherent likelihood x impact. |

## Threat trend forecasting

`forecast.py` implements Holt's linear exponential smoothing with a damped trend. Parameters
(alpha in 0.1-0.9, beta in {0.05, 0.1, 0.2, 0.3, 0.5}, phi in {0.8, 0.9, 0.98}) are chosen by grid search to
minimize one-step-ahead squared error. The 80% band is `+/- 1.2816 * sigma * sqrt(h)` from the one-step
residuals (an approximation). Counts are floored at zero. A backtest refits without the last four weeks and
reports MAPE, which the UI shows next to every forecast. Unit tests cover linear, constant, noisy and
decaying series and the minimum-history rule.

## Recommendation engine ("AI Recommendations")

Eight rule families (aging high-severity incidents, overdue high residual risks, vulnerability SLA breaches,
coverage gaps, detection time, rising threat categories, high-exposure vendors, framework gaps and stale
evidence) fire on documented thresholds. Each result carries the triggering numbers (`evidence`), concrete
actions, and an expected effect. Where possible the effect is simulated by re-running the scoring model with
the issue resolved (for example "Security Score +4.5 (simulated: SLA breaches to 0, critical open 6 to 3)").
No external model or API key is used, so results are deterministic and auditable. An LLM-written narrative
could be layered on later behind a flag, using these structured results as its only input.

## API surface

Interactive docs: `/api/docs` (OpenAPI at `/api/openapi.json`).

| Area | Endpoints |
|---|---|
| Auth | `POST /api/v1/auth/login`, `POST /auth/logout`, `GET /auth/me`, `POST /auth/tokens` (admin) |
| Dashboards | `GET /api/v1/dashboard/{overview,risk,security,audit-readiness,compliance,incidents,vendors,vulnerabilities,secops,threats,recommendations}`, `GET /api/v1/board` |
| Registers | `GET/POST /api/v1/incidents`, `PATCH /incidents/{id}`, `GET /risks`, `PATCH /risks/{id}`, `GET /vendors`, `PATCH /vendors/{id}`, `GET /controls`, `PATCH /controls/{id}`, `GET /audit-log` |
| Reports and BI | `GET /api/v1/reports/executive.xlsx`, `GET /reports/board.html`, `GET /bi/datasets`, `GET /bi/{name}.csv`, `GET /bi/{name}.json` |
| Ops | `GET /healthz`, `GET /readyz` |

## RBAC

| Role | Board and overview | Operational dashboards, registers, BI | Update records | Export reports | Audit log | Issue tokens |
|---|---|---|---|---|---|---|
| admin | yes | yes | yes | yes | yes | yes |
| security_lead | yes | yes | yes | yes | yes | no |
| analyst | yes | yes | yes | no | no | no |
| executive | yes | yes | no | yes | no | no |
| board_member | yes | no | no | board pack only | no | no |
