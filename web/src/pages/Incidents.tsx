import type { IncidentArea } from "../api";
import { Badge, Bars, Card, Kpi, LineChart, Loader, Page, Table, fmt, shortDate } from "../components";

const sevTone = (s: string) => (s === "SEV1" ? "bad" : s === "SEV2" ? "bad" : s === "SEV3" ? "warn" : "neutral");

export default function Incidents() {
  return (
    <Loader<IncidentArea> path="/dashboard/incidents">
      {(d) => (
        <Page title="Open Incidents" subtitle="Live incident queue and 90-day response performance" notice={d.notice}>
          <div className="kpis">
            <Kpi name="Open incidents" value={String(d.open_total)} tone="warn" sub={Object.entries(d.open_by_status).map(([k, v]) => `${v} ${k}`).join(" · ")} />
            {Object.entries(d.open_by_severity).map(([k, v]) => <Kpi key={k} name={`Open ${k}`} value={String(v)} tone={v && (k === "SEV1" || k === "SEV2") ? "bad" : "neutral"} />)}
            <Kpi name="Mean time to acknowledge" value={fmt(d.mtta_minutes, 0)} unit=" min" sub="last 90 days" />
            <Kpi name="Mean time to contain" value={fmt(d.mttc_hours)} unit=" h" sub="last 90 days" />
            <Kpi name="Mean time to resolve" value={fmt(d.mttr_hours)} unit=" h" sub={`${d.last_90_days} incidents in 90 days`} />
          </div>
          <Card title="Open queue">
            <Table head={["Ref", "Incident", "Severity", "Status", "Category", "Business unit", "Age (days)"]}
              rows={d.open.map((i) => [<b>{i.ref}</b>, i.title, <Badge tone={sevTone(i.severity)}>{i.severity}</Badge>, i.status, i.category, i.business_unit, fmt(i.age_days)])} />
          </Card>
          <div className="grid g-1-1">
            <Card title="Incidents opened per week (12 weeks)">
              <LineChart labels={d.weekly_opened.map((w) => shortDate(w.week_start))} yMin={0}
                series={[{ name: "Opened", color: "#dc2626", values: d.weekly_opened.map((w) => w.opened) }]} />
            </Card>
            <Card title="By category (90 days)">
              <Bars rows={Object.entries(d.by_category_90d).map(([k, v]) => ({ label: k, value: v }))} max={Math.max(...Object.values(d.by_category_90d))} digits={0} />
            </Card>
          </div>
        </Page>
      )}
    </Loader>
  );
}
