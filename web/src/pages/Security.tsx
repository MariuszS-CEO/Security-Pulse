import type { SecOpsArea, SecurityArea } from "../api";
import { Badge, Bars, Card, Gauge, LineChart, Loader, Page, Table, fmt, label, shortDate, signed } from "../components";

export default function Security() {
  return (
    <Loader<SecurityArea> path="/dashboard/security">
      {(s) => (
        <Page title="Security Score & Security Operations" subtitle="Weekly posture from vulnerability hygiene, detection and response, coverage and human risk" notice={s.notice}>
          <div className="grid g-1-2">
            <Card title="Security Score (higher is better)">
              <Gauge value={s.score} label={`${s.band} · ${signed(s.change_13w)} in 13 weeks`} />
              <Bars rows={Object.entries(s.components).map(([k, v]) => ({ label: label(k), value: v, note: `weight ${s.weights[k] * 100}%` }))}
                colorFor={(x) => (x >= 80 ? "#16a34a" : x >= 60 ? "#d97706" : "#dc2626")} />
            </Card>
            <Card title="Security Score trend">
              <LineChart labels={s.trend.map((p) => shortDate(p.week_start))} yMin={40} yMax={100}
                series={[{ name: "Security Score", color: "#2563eb", values: s.trend.map((p) => p.score) }]} />
            </Card>
          </div>
          <Loader<SecOpsArea> path="/dashboard/secops">
            {(o) => (
              <div className="grid g-1-1">
                <Card title="Security operations KPIs" extra={<Badge tone={o.targets_met >= 6 ? "good" : "warn"}>{o.targets_met}/{o.targets_total} targets met</Badge>}>
                  <Table head={["Metric", "Current", "Target", "4-week change", "Status"]}
                    rows={o.kpis.map((k) => [label(k.metric), fmt(k.value), fmt(k.target), signed(k.change_4w),
                      <Badge tone={k.met ? "good" : "warn"}>{k.met ? "on target" : "below target"}</Badge>])} />
                </Card>
                <Card title="Detection and response (hours)">
                  <LineChart labels={o.series.map((r) => shortDate(String(r.week_start)))} yMin={0}
                    series={[
                      { name: "MTTD", color: "#7c3aed", values: o.series.map((r) => Number(r.mttd_hours)) },
                      { name: "MTTR", color: "#0891b2", values: o.series.map((r) => Number(r.mttr_hours)) },
                    ]} />
                  <LineChart height={170} unit="%" labels={o.series.map((r) => shortDate(String(r.week_start)))}
                    series={[
                      { name: "MFA coverage", color: "#16a34a", values: o.series.map((r) => Number(r.mfa_coverage_pct)) },
                      { name: "EDR coverage", color: "#2563eb", values: o.series.map((r) => Number(r.edr_coverage_pct)) },
                      { name: "Patch compliance", color: "#d97706", values: o.series.map((r) => Number(r.patch_compliance_pct)) },
                    ]} />
                </Card>
              </div>
            )}
          </Loader>
        </Page>
      )}
    </Loader>
  );
}
