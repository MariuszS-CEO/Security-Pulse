import type { RecommendationsArea } from "../api";
import { Badge, Card, Loader, Page, label, priorityTone } from "../components";

export default function Recommendations() {
  return (
    <Loader<RecommendationsArea> path="/dashboard/recommendations">
      {(d) => (
        <Page title="AI Recommendations" notice={d.notice}
          subtitle="Explainable recommendation engine: each item cites the metrics that triggered it and a simulated score effect. Rule-based; no external model or API key.">
          <div className="recs">
            {d.items.map((r) => (
              <Card key={r.id} className={`rec p-${r.priority}`}>
                <div className="rec-head"><Badge tone={priorityTone(r.priority)}>{r.priority}</Badge><span className="muted">#{r.rank} · {r.area}</span></div>
                <h3>{r.title}</h3>
                <p>{r.rationale}</p>
                <ul>{r.actions.map((a) => <li key={a}>{a}</li>)}</ul>
                <p className="effect">Expected effect: {r.expected_effect}</p>
                <details><summary>Evidence</summary>
                  <dl>{Object.entries(r.evidence).map(([k, v]) => <div key={k}><dt>{label(k)}</dt><dd>{Array.isArray(v) ? v.join(", ") : String(v)}</dd></div>)}</dl>
                </details>
              </Card>
            ))}
          </div>
          <p className="muted small">Engine: {d.engine}.</p>
        </Page>
      )}
    </Loader>
  );
}
