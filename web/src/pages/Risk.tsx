import { useState } from "react";
import type { RiskArea } from "../api";
import { Badge, Bars, Card, Gauge, Heatmap, Kpi, Loader, Page, Table, fmt, label } from "../components";

export default function Risk() {
  const [kind, setKind] = useState<"residual" | "inherent">("residual");
  return (
    <Loader<RiskArea> path="/dashboard/risk">
      {(d) => (
        <Page title="Enterprise Risk Score" subtitle="Risk register exposure, open incidents, vendor exposure and threat momentum" notice={d.notice}>
          <div className="grid g-1-2">
            <Card title="Risk Score (lower is better)">
              <Gauge value={d.score} label={`${d.band} risk`} invert />
              <Bars rows={Object.entries(d.components).map(([k, v]) => ({ label: label(k), value: v, note: `weight ${d.weights[k] * 100}%` }))}
                colorFor={(x) => (x < 25 ? "#16a34a" : x < 45 ? "#d97706" : "#dc2626")} />
            </Card>
            <Card title="Risk heat map" extra={
              <div className="seg">
                {(["residual", "inherent"] as const).map((k) => <button key={k} className={kind === k ? "on" : ""} onClick={() => setKind(k)}>{k}</button>)}
              </div>}>
              <Heatmap cells={kind === "residual" ? d.heatmap_residual : d.heatmap_inherent} />
            </Card>
          </div>
          <div className="kpis k4">
            <Kpi name="Active risks" value={String(d.active_risks)} />
            <Kpi name="High residual (≥15)" value={String(d.high_residual_risks)} tone={d.high_residual_risks ? "bad" : "good"} />
            <Kpi name="Treatments overdue" value={String(d.overdue_treatments)} tone={d.overdue_treatments ? "warn" : "good"} />
            <Kpi name="Categories" value={String(Object.keys(d.by_category).length)} />
          </div>
          <Card title="Top residual risks">
            <Table head={["Ref", "Risk", "Category", "Owner", "Inherent", "Residual", "Treatment", "Due"]}
              rows={d.top_risks.map((r) => [
                <b>{r.ref}</b>, r.title, r.category, r.owner, r.inherent_score,
                <Badge tone={r.residual_score >= 15 ? "bad" : r.residual_score >= 10 ? "warn" : "neutral"}>{r.residual_score}</Badge>,
                r.treatment, r.overdue ? <Badge tone="bad">overdue {r.due_date}</Badge> : r.due_date ?? "n/a",
              ])} />
            <p className="muted small">Score = likelihood × impact (1–25). Risk Score components: {Object.keys(d.components).map(label).join(", ")}; register exposure blends mean residual score and share of risks ≥ 15 ({fmt(d.components.risk_register)}).</p>
          </Card>
        </Page>
      )}
    </Loader>
  );
}
