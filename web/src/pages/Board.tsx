import type { Board as B } from "../api";
import { Badge, Bars, Heatmap, LineChart, Loader, fmt, shortDate, signed, toneForRisk, toneForScore, withForecast } from "../components";

export default function Board() {
  return (
    <Loader<B> path="/board">
      {(b) => {
        const fc = withForecast(b.threat_forecast.history, b.threat_weeks, b.threat_forecast.forecast.points);
        const h = b.headline;
        return (
          <section className="page board">
            <header className="board-head">
              <div>
                <h1>Board cybersecurity report</h1>
                <p className="muted">{b.tenant.name} · data as of {b.as_of}</p>
              </div>
              <button className="no-print" onClick={() => window.print()}>Print / save as PDF</button>
            </header>
            <p className="notice">{b.notice}</p>
            <div className="board-kpis">
              <div className={`bk tone-${toneForScore(h.security_score.value)}`}><span>Security Score</span><b>{fmt(h.security_score.value)}</b>
                <small>{h.security_score.band} · {signed(h.security_score.change_13w)} this quarter</small></div>
              <div className={`bk tone-${toneForRisk(h.risk_score.value)}`}><span>Enterprise Risk</span><b>{fmt(h.risk_score.value)}</b>
                <small>{h.risk_score.band} · lower is better</small></div>
              <div className={`bk tone-${toneForScore(h.audit_readiness.value)}`}><span>Audit Readiness</span><b>{fmt(h.audit_readiness.value)}%</b>
                <small>{h.audit_readiness.status}</small></div>
              <div className="bk tone-warn"><span>Open Incidents</span><b>{h.open_incidents.value}</b>
                <small>{h.open_incidents.high_severity} high severity</small></div>
            </div>
            <div className="board-grid">
              <div className="panel">
                <h2>What the board should know</h2>
                <ul className="narrative">{b.narrative.map((n) => <li key={n}>{n}</li>)}</ul>
              </div>
              <div className="panel">
                <h2>Decisions and support requested</h2>
                <ol className="decisions">
                  {b.decisions_requested.map((d) => <li key={d.title}><b>{d.title}</b><small>{d.area} · {d.expected_effect}</small></li>)}
                </ol>
              </div>
              <div className="panel">
                <h2>Security Score, last 26 weeks</h2>
                <LineChart height={190} labels={b.security_trend.map((p) => shortDate(p.week_start))} yMin={40} yMax={100}
                  series={[{ name: "Security Score", color: "#2563eb", values: b.security_trend.map((p) => p.score) }]} />
              </div>
              <div className="panel">
                <h2>Threat volume and 4-week forecast</h2>
                <LineChart height={190} labels={fc.labels} band={{ lower: fc.lower, upper: fc.upper, color: "#f97316" }}
                  series={[{ name: "Weekly threat signals", color: "#0f172a", values: fc.actual }, { name: "Forecast", color: "#f97316", values: fc.forecast, dashed: true }]} />
              </div>
              <div className="panel">
                <h2>Residual risk heat map</h2>
                <Heatmap cells={b.heatmap} />
              </div>
              <div className="panel">
                <h2>Audit readiness by framework</h2>
                <Bars rows={b.readiness.map((r) => ({ label: r.label, value: r.readiness_pct, note: r.status }))} unit="%"
                  colorFor={(x) => (x >= 85 ? "#16a34a" : x >= 70 ? "#d97706" : "#dc2626")} />
                <h2 className="mt">Top residual risks</h2>
                <ul className="plain">
                  {b.top_risks.map((r) => <li key={r.ref}><b>{r.ref}</b> {r.title} <Badge tone={r.residual_score >= 15 ? "bad" : "warn"}>{r.residual_score}</Badge>{r.overdue && <Badge tone="bad">overdue</Badge>}</li>)}
                </ul>
              </div>
            </div>
          </section>
        );
      }}
    </Loader>
  );
}
