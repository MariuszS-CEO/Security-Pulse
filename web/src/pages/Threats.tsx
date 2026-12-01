import type { ThreatArea, VulnArea } from "../api";
import { Badge, Card, Kpi, LineChart, Loader, Page, Table, fmt, shortDate, signed, withForecast } from "../components";

export default function Threats() {
  return (
    <Loader<ThreatArea> path="/dashboard/threats">
      {(t) => {
        const total = withForecast(t.total.history, t.weeks, t.total.forecast.points);
        const f = t.total.forecast;
        return (
          <Page title="Threat Trends & Vulnerabilities" subtitle={`Weekly threat signals with a ${t.horizon_weeks}-week forecast (damped Holt exponential smoothing)`} notice={t.notice}>
            <div className="grid g-2-1">
              <Card title="Total threat signals and forecast">
                <LineChart labels={total.labels} band={{ lower: total.lower, upper: total.upper, color: "#f97316" }}
                  series={[{ name: "Actual", color: "#0f172a", values: total.actual }, { name: "Forecast", color: "#f97316", values: total.forecast, dashed: true }]} />
                <p className="muted small">Next {t.horizon_weeks} weeks: {fmt(f.next_period_total, 0)} vs {fmt(f.last_period_total, 0)} in the last {t.horizon_weeks} ({signed(f.change_pct)}%).
                  Parameters α={f.parameters.alpha}, β={f.parameters.beta}, φ={f.parameters.phi}; backtest MAPE {fmt(f.backtest_mape_pct)}% on the last {t.horizon_weeks} weeks held out.</p>
              </Card>
              <Card title="Forecast by category">
                <Table head={["Category", "Last 4 wks", "Next 4 wks", "Change", "MAPE"]}
                  rows={t.categories.map((c) => [c.category.replace(/_/g, " "), fmt(c.forecast.last_period_total, 0), fmt(c.forecast.next_period_total, 0),
                    <Badge tone={c.change_pct >= 10 ? "bad" : c.change_pct > 0 ? "warn" : "good"}>{signed(c.change_pct)}%</Badge>, `${fmt(c.forecast.backtest_mape_pct)}%`])} />
              </Card>
            </div>
            <Loader<VulnArea> path="/dashboard/vulnerabilities">
              {(v) => {
                const ch = v.series.map((s) => s.critical + s.high);
                const fc = withForecast(ch, v.series.map((s) => s.week_start), v.forecast_critical_high.points);
                return (
                  <>
                    <div className="kpis k4">
                      <Kpi name="Critical open" value={String(v.latest.critical)} tone={v.latest.critical > 5 ? "bad" : "warn"} sub={`${signed(v.change_4w.critical, 0)} in 4 wks`} />
                      <Kpi name="High open" value={String(v.latest.high)} tone="warn" sub={`${signed(v.change_4w.high, 0)} in 4 wks`} />
                      <Kpi name="SLA breaches" value={String(v.latest.sla_breaches)} tone={v.latest.sla_breaches ? "bad" : "good"} sub={`mean age ${fmt(v.latest.mean_age_days, 0)} days`} />
                      <Kpi name="Remediation rate" value={fmt(v.remediation_rate_pct)} unit="%" tone={v.remediation_rate_pct >= 100 ? "good" : "warn"} sub="remediated / found, 4 wks" />
                    </div>
                    <div className="grid g-1-1">
                      <Card title="Open vulnerabilities by severity">
                        <LineChart labels={v.series.map((s) => shortDate(s.week_start))} yMin={0}
                          series={[
                            { name: "Critical", color: "#dc2626", values: v.series.map((s) => s.critical) },
                            { name: "High", color: "#f97316", values: v.series.map((s) => s.high) },
                            { name: "SLA breaches", color: "#7c3aed", values: v.series.map((s) => s.sla_breaches) },
                          ]} />
                      </Card>
                      <Card title="Critical + high: 4-week forecast">
                        <LineChart labels={fc.labels} band={{ lower: fc.lower, upper: fc.upper, color: "#dc2626" }}
                          series={[{ name: "Critical + high", color: "#0f172a", values: fc.actual }, { name: "Forecast", color: "#dc2626", values: fc.forecast, dashed: true }]} />
                      </Card>
                    </div>
                  </>
                );
              }}
            </Loader>
          </Page>
        );
      }}
    </Loader>
  );
}
