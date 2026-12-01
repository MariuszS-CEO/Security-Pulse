import type { Overview as O } from "../api";
import { Badge, Bars, Card, Heatmap, Kpi, LineChart, Loader, Page, fmt, priorityTone, shortDate, signed, toneForRisk, toneForScore } from "../components";

export default function Overview() {
  return (
    <Loader<O> path="/dashboard/overview">
      {(d) => {
        const v = d.vulnerabilities.latest;
        const fc = d.vulnerabilities.forecast_critical_high;
        return (
          <Page title="Executive Overview" subtitle={`${d.tenant.name} · data as of ${d.as_of}`} notice={d.notice}>
            <div className="kpis">
              <Kpi name="Security Score" value={fmt(d.security_score.score)} unit="/100" tone={toneForScore(d.security_score.score)}
                sub={<>{d.security_score.band} · {signed(d.security_score.change_13w)} in 13 wks</>} />
              <Kpi name="Enterprise Risk Score" value={fmt(d.risk_score.score)} unit="/100" tone={toneForRisk(d.risk_score.score)}
                sub={<>{d.risk_score.band} · lower is better</>} />
              <Kpi name="Audit Readiness" value={fmt(d.audit_readiness.overall_pct)} unit="%" tone={toneForScore(d.audit_readiness.overall_pct)}
                sub={d.audit_readiness.status} />
              <Kpi name="Open Incidents" value={String(d.incidents.open_total)} tone={d.incidents.open_by_severity.SEV1 ? "bad" : "warn"}
                sub={<>{d.incidents.open_by_severity.SEV1} SEV1 · {d.incidents.open_by_severity.SEV2} SEV2 · MTTR {fmt(d.incidents.mttr_hours)}h</>} />
              <Kpi name="Vendor Risk" value={fmt(d.vendors.key_vendor_exposure)} unit="/100" tone={toneForRisk(d.vendors.key_vendor_exposure)}
                sub={<>{d.vendors.by_rating.high} high-risk · {d.vendors.assessments_overdue} reviews overdue</>} />
              <Kpi name="Critical + High Vulns" value={String(v.critical + v.high)} tone={v.critical > 5 ? "bad" : "warn"}
                sub={<>{v.critical} critical · forecast {fc ? fmt(fc.points[fc.points.length - 1].value, 0) : "n/a"} in 4 wks</>} />
              <Kpi name="SecOps Targets Met" value={`${d.secops.targets_met}/${d.secops.targets_total}`} tone={d.secops.targets_met >= 6 ? "good" : "warn"}
                sub="MTTD, MTTR, coverage, phishing" />
              <Kpi name="Threat Forecast" value={signed(d.threats.change_pct)} unit="%" tone={d.threats.change_pct > 10 ? "bad" : d.threats.change_pct > 0 ? "warn" : "good"}
                sub={d.threats.top_rising ? <>next 4 wks · {d.threats.top_rising.category.replace("_", " ")} {signed(d.threats.top_rising.change_pct)}%</> : "next 4 wks"} />
            </div>
            <div className="grid g-2-1">
              <Card title="Security Score trend (26 weeks)" extra={<Badge tone="good">{signed(d.security_score.change_4w)} in 4 wks</Badge>}>
                <LineChart labels={d.security_score.trend.map((p) => shortDate(p.week_start))}
                  series={[{ name: "Security Score", color: "#2563eb", values: d.security_score.trend.map((p) => p.score) }]} yMin={40} yMax={100} />
              </Card>
              <Card title="Residual risk heat map" extra={<span className="muted">{d.risk_score.high_residual_risks} high of {d.risk_score.active_risks}</span>}>
                <Heatmap cells={d.heatmap} compact />
              </Card>
            </div>
            <div className="grid g-3">
              <Card title="Compliance status">
                <Bars rows={d.audit_readiness.frameworks.map((f) => ({ label: f.label, value: f.readiness_pct, note: f.status }))} unit="%"
                  colorFor={(x) => (x >= 85 ? "#16a34a" : x >= 70 ? "#d97706" : "#dc2626")} />
              </Card>
              <Card title="AI Recommendations" extra={<a href="#/recommendations">All {d.recommendations.total} →</a>}>
                <ol className="rec-list">
                  {d.recommendations.top.map((r) => (
                    <li key={r.id}><Badge tone={priorityTone(r.priority)}>{r.priority}</Badge> {r.title}<small>{r.expected_effect}</small></li>
                  ))}
                </ol>
              </Card>
              <Card title="Highest vendor risk">
                <ul className="plain">
                  {d.vendors.top.map((x) => (
                    <li key={x.id}><b>{x.name}</b> <Badge tone={x.rating === "high" ? "bad" : "warn"}>{fmt(x.residual)}</Badge>
                      <small>{x.tier} tier · {x.service}{x.assessment_overdue ? " · assessment overdue" : ""}</small></li>
                  ))}
                </ul>
              </Card>
            </div>
          </Page>
        );
      }}
    </Loader>
  );
}
