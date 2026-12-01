# Power BI integration

SecurityPulse publishes every dashboard number as a flat, typed dataset over HTTPS. Power BI reads them
with the built-in **Web** connector; no custom connector, gateway plugin or SecurityPulse-hosted Power BI
workspace is involved. You build and own the report in your tenant.

| Dataset | What it holds |
|---|---|
| `scores` | One row: Security Score, Risk Score, Audit Readiness, open incidents, vendor exposure, threat forecast, notice |
| `security_trend` | Weekly Security Score and its four components |
| `risks`, `risk_heatmap` | Register rows; 5 x 5 likelihood x impact cells (`kind` = residual / inherent) |
| `incidents` | Every incident with hours to acknowledge / contain / resolve |
| `vendors` | Third parties with inherent and residual risk |
| `vulnerabilities`, `secops_metrics` | Weekly operational series |
| `threat_signals` | Weekly actuals plus the 4-week forecast with 80% band (`kind` = actual / forecast) |
| `compliance`, `compliance_tracking`, `controls` | Framework readiness, monthly tracking, control status |
| `recommendations` | Ranked recommendations with rationale and expected effect |

The catalog is at `GET /api/v1/bi/datasets`; each dataset is served as `/api/v1/bi/<name>.csv` and `.json`.

## Steps

1. **Issue a read-only token.** As an admin, create one for a user with the `executive` role (it can read
   dashboards and datasets but cannot change records):

   ```bash
   # CLI (inside the API container or virtualenv)
   securitypulse issue-token --tenant brightpath --email executive@brightpath.example --days 90 --label powerbi
   # or the API
   curl -X POST "$BASE/api/v1/auth/tokens" -H "Authorization: Bearer $ADMIN_TOKEN" \
        -H "Content-Type: application/json" -d '{"email":"executive@brightpath.example","days":90,"label":"powerbi"}'
   ```

   The token is shown once and only its SHA-256 digest is stored. Revoke by letting it expire or issuing a new one.
2. **Power BI Desktop:** create the parameters `SecurityPulseBaseUrl` and `SecurityPulseToken`, then paste the
   function and table queries from [`SecurityPulse.pq`](SecurityPulse.pq). When prompted for credentials on the
   base URL choose **Anonymous** (the bearer header carries authentication).
3. **Measures:** add the measures from [`measures.dax`](measures.dax).
4. **Suggested board page:** cards for Security Score, Enterprise Risk Score, Audit Readiness %, Open Incidents;
   a line chart of `security_trend`; a matrix of `risk_heatmap` (rows likelihood descending, columns impact,
   background color by field value from `[Heat Map Color]`); a clustered line chart of `threat_signals` with
   `kind` as legend; and a text box bound to `[Metrics Notice]`.
5. **Power BI Service:** publish, then in dataset settings set the data source credential to Anonymous and
   schedule refresh. Because the queries use `RelativePath`, the base URL stays static as the Service requires.
   Some tenants require **Skip test connection** for header-authenticated web sources; test this in your
   environment before relying on scheduled refresh. Store the token as a parameter, not in the query text.

## Notes

- Datasets are tenant-scoped by the token, so one token never sees another tenant's data.
- CSV cells that start with `=`, `+`, `-` or `@` (and are not numbers) are prefixed with `'` to prevent formula
  injection when files are opened in spreadsheet tools.
- Scores are internal management metrics computed by SecurityPulse; they are not an audit opinion.
