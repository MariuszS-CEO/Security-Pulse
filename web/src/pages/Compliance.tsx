import type { AuditArea, ComplianceArea } from "../api";
import { Badge, Card, Kpi, LineChart, Loader, Page, Table, fmt, signed, toneForScore } from "../components";

const COLORS = ["#2563eb", "#16a34a", "#7c3aed", "#dc2626", "#0891b2"];
const statusTone = (s: string) => (s === "missing" ? "bad" : s === "partial" ? "warn" : "neutral");

export default function Compliance() {
  return (
    <Loader<AuditArea> path="/dashboard/audit-readiness">
      {(a) => (
        <Page title="Audit Readiness & Compliance Status" subtitle="SOC 2, ISO 27001, NIST CSF 2.0 and GDPR from one control set" notice={a.notice}>
          <div className="kpis k5">
            <Kpi name="Overall readiness" value={fmt(a.overall_pct)} unit="%" tone={toneForScore(a.overall_pct)} sub={a.status} />
            {a.frameworks.map((f) => (
              <Kpi key={f.framework} name={f.label} value={fmt(f.readiness_pct)} unit="%" tone={toneForScore(f.readiness_pct)}
                sub={`${f.implemented} implemented · ${f.partial} partial · ${f.missing} missing`} />
            ))}
          </div>
          <Loader<ComplianceArea> path="/dashboard/compliance">
            {(c) => {
              const months = c.tracking[0]?.series.map((p) => p.month) ?? [];
              return (
                <div className="grid g-2-1">
                  <Card title="Compliance tracking: readiness by month">
                    <LineChart unit="%" yMin={20} yMax={100}
                      labels={months.map((m) => new Date(m + "T00:00:00").toLocaleDateString(undefined, { month: "short", year: "2-digit" }))}
                      series={c.tracking.map((t, i) => ({ name: t.label, color: COLORS[i % COLORS.length], values: t.series.map((p) => p.readiness_pct) }))} />
                  </Card>
                  <Card title="Twelve-month change">
                    <Table head={["Framework", "Now", "Change", "Stale evidence"]}
                      rows={c.tracking.map((t) => {
                        const fw = c.frameworks.find((f) => f.framework === t.framework)!;
                        return [t.label, `${fmt(fw.readiness_pct)}%`, <Badge tone={t.change_since_start > 0 ? "good" : "warn"}>{signed(t.change_since_start)} pts</Badge>, fw.stale_evidence];
                      })} />
                    <p className="muted small">Method: {a.method}.</p>
                  </Card>
                </div>
              );
            }}
          </Loader>
          <Card title={`Gaps to close (${a.gaps.length})`}>
            <Table head={["Framework", "Control", "Title", "Domain", "Owner", "Issue"]}
              rows={a.gaps.map((g) => [g.framework, <b>{g.ref}</b>, g.title, g.domain, g.owner, <Badge tone={statusTone(g.status)}>{g.issue}</Badge>])} />
          </Card>
        </Page>
      )}
    </Loader>
  );
}
