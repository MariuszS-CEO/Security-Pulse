// SecurityPulse Power Query (M) for Power BI Desktop.
//
// 1. Home > Transform data > Manage Parameters > New:
//      SecurityPulseBaseUrl  (Text)  e.g. https://securitypulse.example.com   (no trailing slash)
//      SecurityPulseToken    (Text)  long-lived read-only token from POST /api/v1/auth/tokens
// 2. New Source > Blank Query, open Advanced Editor, paste the FUNCTION below, name it SecurityPulseDataset.
// 3. For each table below, create another Blank Query, paste its block, and name it as shown.
// RelativePath keeps the base URL static, which Power BI Service scheduled refresh requires.

// ---------------------------------------------------------------- SecurityPulseDataset (function)
(dataset as text) as table =>
let
    Source = Web.Contents(
        SecurityPulseBaseUrl,
        [
            RelativePath = "api/v1/bi/" & dataset & ".csv",
            Headers = [Authorization = "Bearer " & SecurityPulseToken, Accept = "text/csv"],
            Timeout = #duration(0, 0, 2, 0)
        ]
    ),
    Csv = Csv.Document(Source, [Delimiter = ",", Encoding = 65001, QuoteStyle = QuoteStyle.Csv]),
    Promoted = Table.PromoteHeaders(Csv, [PromoteAllScalars = true])
in
    Promoted

// ---------------------------------------------------------------- scores
let
    Source = SecurityPulseDataset("scores"),
    Typed = Table.TransformColumnTypes(Source, {
        {"as_of", type date}, {"is_sample", type logical}, {"security_score", type number},
        {"security_change_13w", type number}, {"risk_score", type number}, {"audit_readiness_pct", type number},
        {"open_incidents", Int64.Type}, {"key_vendor_exposure", type number}, {"threat_forecast_change_pct", type number}
    }, "en-US")
in
    Typed

// ---------------------------------------------------------------- security_trend
let
    Source = SecurityPulseDataset("security_trend"),
    Typed = Table.TransformColumnTypes(Source, {
        {"week_start", type date}, {"score", type number}, {"vulnerability_hygiene", type number},
        {"detection_response", type number}, {"control_coverage", type number}, {"human_risk", type number}
    }, "en-US")
in
    Typed

// ---------------------------------------------------------------- risks
let
    Source = SecurityPulseDataset("risks"),
    Typed = Table.TransformColumnTypes(Source, {
        {"inherent_score", Int64.Type}, {"residual_score", Int64.Type}, {"residual_likelihood", Int64.Type},
        {"residual_impact", Int64.Type}, {"inherent_likelihood", Int64.Type}, {"inherent_impact", Int64.Type},
        {"due_date", type date}, {"overdue", type logical}
    }, "en-US")
in
    Typed

// ---------------------------------------------------------------- risk_heatmap
let
    Source = SecurityPulseDataset("risk_heatmap"),
    Typed = Table.TransformColumnTypes(Source, {
        {"likelihood", Int64.Type}, {"impact", Int64.Type}, {"score", Int64.Type}, {"count", Int64.Type}
    }, "en-US")
in
    Typed

// ---------------------------------------------------------------- incidents
let
    Source = SecurityPulseDataset("incidents"),
    Typed = Table.TransformColumnTypes(Source, {
        {"detected_at", type datetimezone}, {"hours_to_acknowledge", type number},
        {"hours_to_contain", type number}, {"hours_to_resolve", type number}
    }, "en-US")
in
    Typed

// ---------------------------------------------------------------- vendors
let
    Source = SecurityPulseDataset("vendors"),
    Typed = Table.TransformColumnTypes(Source, {
        {"assessment_score", Int64.Type}, {"last_assessed", type date}, {"has_soc2_report", type logical},
        {"open_findings", Int64.Type}, {"critical_findings", Int64.Type}, {"contract_renewal", type date},
        {"renewal_in_days", Int64.Type}, {"inherent", type number}, {"residual", type number},
        {"assessment_overdue", type logical}
    }, "en-US")
in
    Typed

// ---------------------------------------------------------------- vulnerabilities
let
    Source = SecurityPulseDataset("vulnerabilities"),
    Typed = Table.TransformColumnTypes(Source, {
        {"week_start", type date}, {"critical", Int64.Type}, {"high", Int64.Type}, {"medium", Int64.Type},
        {"low", Int64.Type}, {"new_found", Int64.Type}, {"remediated", Int64.Type}, {"sla_breaches", Int64.Type},
        {"mean_age_days", type number}
    }, "en-US")
in
    Typed

// ---------------------------------------------------------------- threat_signals (actuals + forecast)
let
    Source = SecurityPulseDataset("threat_signals"),
    Typed = Table.TransformColumnTypes(Source, {
        {"week_start", type date}, {"count", type number}, {"lower", type number}, {"upper", type number}
    }, "en-US")
in
    Typed

// ---------------------------------------------------------------- compliance_tracking
let
    Source = SecurityPulseDataset("compliance_tracking"),
    Typed = Table.TransformColumnTypes(Source, {
        {"month", type date}, {"readiness_pct", type number}, {"live", type logical}
    }, "en-US")
in
    Typed

// Other datasets (secops_metrics, compliance, controls, recommendations) follow the same pattern:
//   = SecurityPulseDataset("secops_metrics")
