import type { VendorArea } from "../api";
import { Badge, Card, Kpi, Loader, Page, Table, fmt, toneForRisk } from "../components";

const ratingTone = (r: string) => (r === "high" ? "bad" : r === "medium" ? "warn" : "good");

export default function Vendors() {
  return (
    <Loader<VendorArea> path="/dashboard/vendors">
      {(d) => (
        <Page title="Vendor Risk" subtitle="Third-party residual risk: inherent exposure reduced by assessed control strength, plus findings" notice={d.notice}>
          <div className="kpis k3">
            <Kpi name="Key-vendor exposure" value={fmt(d.key_vendor_exposure)} unit="/100" tone={toneForRisk(d.key_vendor_exposure)} sub="critical and high tier, mean residual" />
            <Kpi name="High residual risk" value={String(d.by_rating.high)} tone={d.by_rating.high ? "bad" : "good"} sub={`of ${d.total} vendors`} />
            <Kpi name="Medium" value={String(d.by_rating.medium)} tone="warn" />
            <Kpi name="Low" value={String(d.by_rating.low)} tone="good" />
            <Kpi name="Assessments overdue" value={String(d.assessments_overdue)} tone={d.assessments_overdue ? "warn" : "good"} />
            <Kpi name="Renewals in 90 days" value={String(d.renewals_next_90_days)} sub="leverage point for contract terms" />
          </div>
          <Card title="Vendor register by residual risk">
            <Table head={["Vendor", "Service", "Tier", "Data", "Assessment", "Last assessed", "SOC 2", "Findings", "Renewal", "Residual"]}
              rows={d.vendors.map((v) => [
                <b>{v.name}</b>, v.service, v.tier, v.data_access, `${v.assessment_score}/100`,
                v.assessment_overdue ? <Badge tone="warn">{v.last_assessed ?? "never"} · overdue</Badge> : v.last_assessed,
                v.has_soc2_report ? "yes" : "no", `${v.open_findings} (${v.critical_findings} critical)`,
                v.renewal_in_days !== null ? `${v.renewal_in_days} days` : "n/a",
                <Badge tone={ratingTone(v.rating)}>{fmt(v.residual)} {v.rating}</Badge>,
              ])} />
            <p className="muted small">Residual = tier × data sensitivity × (0.35 + 0.65 × control gap) + findings (max 15) + 10 if overdue − 5 with a current SOC 2 report.</p>
          </Card>
        </Page>
      )}
    </Loader>
  );
}
