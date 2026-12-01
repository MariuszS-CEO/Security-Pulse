// Typed client for the SecurityPulse API. The bearer token lives in sessionStorage so it is dropped
// when the tab closes; see docs/security.md for the trade-offs versus cookies.

const TOKEN_KEY = "sp.token";

export type Role = "admin" | "security_lead" | "analyst" | "executive" | "board_member";
export interface User { id: string; email: string; display_name: string; role: Role }
export interface Me { user: User; tenant_name: string; is_sample: boolean; permissions: string[] }

export interface Point { week_start: string; score: number }
export interface HeatCell { likelihood: number; impact: number; score: number; count: number; refs: string[] }
export interface ForecastPoint { week_start: string; value: number; lower: number; upper: number }
export interface Forecast {
  method: string; parameters: { alpha: number; beta: number; phi: number }; sigma: number;
  backtest_mape_pct: number | null; points: ForecastPoint[]; last_period_total: number; next_period_total: number; change_pct: number;
}
export interface Recommendation {
  id: string; rank: number; priority: "P1" | "P2" | "P3"; area: string; title: string; rationale: string;
  actions: string[]; expected_effect: string; evidence: Record<string, unknown>; impact_points: number;
}
export interface RiskRow {
  id: string; ref: string; title: string; category: string; owner: string; inherent_score: number; residual_score: number;
  residual_likelihood: number; residual_impact: number; treatment: string; status: string; due_date: string | null; overdue: boolean;
}
export interface VendorRow {
  id: string; name: string; service: string; tier: string; data_access: string; assessment_score: number;
  last_assessed: string | null; has_soc2_report: boolean; open_findings: number; critical_findings: number;
  contract_renewal: string | null; renewal_in_days: number | null; inherent: number; residual: number;
  rating: "high" | "medium" | "low"; assessment_overdue: boolean;
}
export interface FrameworkReadiness {
  framework: string; label: string; readiness_pct: number; status: string; applicable_controls: number;
  implemented: number; partial: number; missing: number; stale_evidence: number;
}
export interface Kpi { metric: string; value: number; target: number; met: boolean; change_4w: number; direction: string }
interface Base { tenant: { name: string; slug: string; is_sample: boolean }; as_of: string; notice: string }

export interface Overview extends Base {
  security_score: { score: number; band: string; change_4w: number; change_13w: number; trend: Point[] };
  risk_score: { score: number; band: string; components: Record<string, number>; active_risks: number; high_residual_risks: number };
  audit_readiness: { overall_pct: number; status: string; frameworks: { label: string; readiness_pct: number; status: string }[] };
  incidents: { open_total: number; open_by_severity: Record<string, number>; mttr_hours: number | null; mtta_minutes: number | null };
  vendors: { key_vendor_exposure: number; by_rating: Record<string, number>; assessments_overdue: number; top: VendorRow[] };
  vulnerabilities: { latest: VulnWeek; change_4w: Record<string, number>; forecast_critical_high: Forecast | null };
  secops: { targets_met: number; targets_total: number; kpis: Kpi[] };
  threats: { change_pct: number; top_rising: { category: string; change_pct: number } | null };
  heatmap: HeatCell[];
  recommendations: { total: number; by_priority: Record<string, number>; top: Recommendation[] };
}
export interface RiskArea extends Base {
  score: number; band: string; components: Record<string, number>; weights: Record<string, number>; active_risks: number;
  high_residual_risks: number; overdue_treatments: number; by_category: Record<string, number>;
  heatmap_residual: HeatCell[]; heatmap_inherent: HeatCell[]; top_risks: RiskRow[];
}
export interface SecurityArea extends Base {
  score: number; band: string; components: Record<string, number>; weights: Record<string, number>;
  change_4w: number; change_13w: number; trend: Point[];
}
export interface SecOpsArea extends Base { kpis: Kpi[]; targets_met: number; targets_total: number; series: Record<string, number | string>[] }
export interface VulnWeek {
  week_start: string; critical: number; high: number; medium: number; low: number; new_found: number; remediated: number;
  sla_breaches: number; mean_age_days: number;
}
export interface VulnArea extends Base {
  series: VulnWeek[]; latest: VulnWeek; change_4w: Record<string, number>; remediation_rate_pct: number; forecast_critical_high: Forecast;
}
export interface ThreatArea extends Base {
  weeks: string[]; horizon_weeks: number;
  categories: { category: string; history: number[]; forecast: Forecast; change_pct: number }[];
  total: { history: number[]; forecast: Forecast; change_pct: number };
}
export interface IncidentArea extends Base {
  open_total: number; open_by_severity: Record<string, number>; open_by_status: Record<string, number>; last_90_days: number;
  mtta_minutes: number | null; mttc_hours: number | null; mttr_hours: number | null; by_category_90d: Record<string, number>;
  weekly_opened: { week_start: string; opened: number }[];
  open: { id: string; ref: string; title: string; severity: string; status: string; category: string; business_unit: string; age_days: number }[];
}
export interface VendorArea extends Base {
  vendors: VendorRow[]; total: number; by_rating: Record<string, number>; by_tier: Record<string, number>;
  key_vendor_exposure: number; assessments_overdue: number; renewals_next_90_days: number;
}
export interface AuditArea extends Base {
  overall_pct: number; status: string; frameworks: FrameworkReadiness[]; method: string;
  gaps: { id: string; framework: string; ref: string; title: string; domain: string; owner: string; status: string; issue: string }[];
}
export interface ComplianceArea extends Base {
  frameworks: FrameworkReadiness[];
  tracking: { framework: string; label: string; change_since_start: number; series: { month: string; readiness_pct: number; live?: boolean }[] }[];
}
export interface RecommendationsArea extends Base { engine: string; items: Recommendation[] }
export interface Board extends Base {
  headline: {
    security_score: { value: number; band: string; change_13w: number };
    risk_score: { value: number; band: string };
    audit_readiness: { value: number; status: string };
    open_incidents: { value: number; high_severity: number };
  };
  narrative: string[]; security_trend: Point[]; readiness: { label: string; readiness_pct: number; status: string }[];
  compliance_tracking: ComplianceArea["tracking"]; heatmap: HeatCell[]; top_risks: RiskRow[];
  threat_forecast: ThreatArea["total"]; threat_weeks: string[];
  vendor_highlights: { name: string; tier: string; residual: number; rating: string }[];
  decisions_requested: { title: string; area: string; expected_effect: string; priority: string }[];
}

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

export const session = {
  get: () => sessionStorage.getItem(TOKEN_KEY),
  set: (t: string) => sessionStorage.setItem(TOKEN_KEY, t),
  clear: () => sessionStorage.removeItem(TOKEN_KEY),
};

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const token = session.get();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (init.body) headers.set("Content-Type", "application/json");
  const res = await fetch(path, { ...init, headers });
  if (res.status === 401) session.clear();
  if (!res.ok) {
    let detail = res.statusText;
    try { detail = (await res.json()).detail ?? detail; } catch { /* non-JSON error body */ }
    throw new ApiError(res.status, typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  return (res.status === 204 ? undefined : await res.json()) as T;
}

export const api = {
  login: (tenant: string, email: string, password: string) =>
    request<{ access_token: string }>("/api/v1/auth/login", { method: "POST", body: JSON.stringify({ tenant, email, password }) }),
  logout: () => request<void>("/api/v1/auth/logout", { method: "POST" }),
  me: () => request<Me>("/api/v1/auth/me"),
  get: <T>(path: string) => request<T>(`/api/v1${path}`),
  async download(path: string, filename: string) {
    const res = await fetch(`/api/v1${path}`, { headers: { Authorization: `Bearer ${session.get() ?? ""}` } });
    if (!res.ok) throw new ApiError(res.status, res.statusText);
    const url = URL.createObjectURL(await res.blob());
    const a = document.createElement("a");
    a.href = url; a.download = filename; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
};
