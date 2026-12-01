// Shared UI primitives and dependency-free SVG charts used by every dashboard.
import { type ReactNode, useEffect, useState } from "react";
import { ApiError, api, type HeatCell } from "./api";

export const fmt = (n: number | null | undefined, digits = 1) =>
  n === null || n === undefined ? "n/a" : n.toLocaleString(undefined, { maximumFractionDigits: digits, minimumFractionDigits: digits });
export const signed = (n: number, digits = 1) => `${n > 0 ? "+" : ""}${fmt(n, digits)}`;
export const label = (key: string) => key.replace(/_/g, " ").replace(/\b(mttd|mttr|mfa|edr)\b/gi, (m) => m.toUpperCase()).replace(/ pct$/, " %");
export const shortDate = (iso: string) => new Date(iso + "T00:00:00").toLocaleDateString(undefined, { month: "short", day: "numeric" });

export function useApi<T>(path: string): { data: T | null; error: string | null } {
  const [state, setState] = useState<{ data: T | null; error: string | null }>({ data: null, error: null });
  useEffect(() => {
    let live = true;
    api.get<T>(path).then(
      (data) => live && setState({ data, error: null }),
      (e: unknown) => live && setState({ data: null, error: e instanceof ApiError ? `${e.status}: ${e.message}` : String(e) }),
    );
    return () => { live = false; };
  }, [path]);
  return state;
}

export function Loader<T>({ path, children }: { path: string; children: (data: T) => ReactNode }) {
  const { data, error } = useApi<T>(path);
  if (error) return <div className="error">Could not load data ({error}).</div>;
  if (!data) return <div className="loading">Loading…</div>;
  return <>{children(data)}</>;
}

export function Page({ title, subtitle, notice, actions, children }: { title: string; subtitle?: string; notice?: string; actions?: ReactNode; children: ReactNode }) {
  return (
    <section className="page">
      <header className="page-head">
        <div><h1>{title}</h1>{subtitle && <p className="muted">{subtitle}</p>}</div>
        {actions && <div className="actions">{actions}</div>}
      </header>
      {notice && <p className="notice">{notice}</p>}
      {children}
    </section>
  );
}

export function Card({ title, extra, children, className = "" }: { title?: string; extra?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <div className={`card ${className}`}>
      {(title || extra) && <div className="card-head"><h2>{title}</h2>{extra}</div>}
      {children}
    </div>
  );
}

export function Kpi({ name, value, unit, sub, tone = "neutral" }: { name: string; value: string; unit?: string; sub?: ReactNode; tone?: "good" | "warn" | "bad" | "neutral" }) {
  return (
    <div className={`kpi tone-${tone}`}>
      <span className="kpi-name">{name}</span>
      <span className="kpi-value">{value}{unit && <small>{unit}</small>}</span>
      {sub && <span className="kpi-sub">{sub}</span>}
    </div>
  );
}

export function Badge({ children, tone = "neutral" }: { children: ReactNode; tone?: string }) {
  return <span className={`badge b-${tone}`}>{children}</span>;
}

export const toneForScore = (s: number) => (s >= 80 ? "good" : s >= 60 ? "warn" : "bad");
export const toneForRisk = (s: number) => (s < 25 ? "good" : s < 45 ? "warn" : "bad");
export const priorityTone = (p: string) => (p === "P1" ? "bad" : p === "P2" ? "warn" : "neutral");

// ------------------------------------------------------------------------------------------ charts

function niceStep(raw: number): number {
  const mag = 10 ** Math.floor(Math.log10(Math.max(raw, 1e-9)));
  const f = raw / mag;
  return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10) * mag;
}

export interface Series { name: string; color: string; values: (number | null)[]; dashed?: boolean }

export function LineChart({ labels, series, band, height = 220, yMin, yMax, unit = "" }: {
  labels: string[]; series: Series[]; band?: { lower: (number | null)[]; upper: (number | null)[]; color: string };
  height?: number; yMin?: number; yMax?: number; unit?: string;
}) {
  const width = 640, pad = { l: 42, r: 12, t: 12, b: 26 };
  const all = series.flatMap((s) => s.values).concat(band ? [...band.lower, ...band.upper] : []).filter((v): v is number => v !== null);
  const rawLo = yMin ?? Math.min(...all) * 0.95, rawHi = yMax ?? Math.max(...all) * 1.05;
  const step = niceStep((rawHi - rawLo) / 4);
  const lo = yMin ?? Math.floor(rawLo / step) * step, hi = yMax ?? Math.ceil(rawHi / step) * step;
  const x = (i: number) => pad.l + (i * (width - pad.l - pad.r)) / Math.max(1, labels.length - 1);
  const y = (v: number) => pad.t + (1 - (v - lo) / (hi - lo || 1)) * (height - pad.t - pad.b);
  const path = (vals: (number | null)[]) =>
    vals.map((v, i) => (v === null ? "" : `${vals[i - 1] === null || i === 0 ? "M" : "L"}${x(i).toFixed(1)},${y(v).toFixed(1)}`)).join("");
  const tickStep = yMin !== undefined && yMax !== undefined ? niceStep((hi - lo) / 4) : step;
  const ticks: number[] = [];
  for (let t = Math.ceil(lo / tickStep) * tickStep; t <= hi + 1e-9; t += tickStep) ticks.push(t);
  const every = Math.ceil(labels.length / 8);
  let bandPath = "";
  if (band) {
    const idx = band.upper.map((v, i) => (v === null ? -1 : i)).filter((i) => i >= 0);
    bandPath = idx.map((i, k) => `${k ? "L" : "M"}${x(i)},${y(band.upper[i] as number)}`).join("") +
      idx.slice().reverse().map((i) => `L${x(i)},${y(band.lower[i] as number)}`).join("") + "Z";
  }
  return (
    <div className="chart">
      <svg viewBox={`0 0 ${width} ${height}`} role="img" aria-label={series.map((s) => s.name).join(", ")}>
        {ticks.map((t) => (
          <g key={t}>
            <line x1={pad.l} x2={width - pad.r} y1={y(t)} y2={y(t)} className="grid" />
            <text x={pad.l - 6} y={y(t) + 4} className="axis" textAnchor="end">{fmt(t, tickStep < 1 ? 1 : 0)}{unit}</text>
          </g>
        ))}
        {labels.map((l, i) => ((i % every === 0 && labels.length - 1 - i >= every / 2) || i === labels.length - 1) && (
          <text key={l + i} x={x(i)} y={height - 6} className="axis" textAnchor={i === labels.length - 1 ? "end" : i === 0 ? "start" : "middle"}>{l}</text>
        ))}
        {band && <path d={bandPath} fill={band.color} opacity={0.18} />}
        {series.map((s) => (
          <path key={s.name} d={path(s.values)} fill="none" stroke={s.color} strokeWidth={2.4} strokeDasharray={s.dashed ? "6 4" : undefined} />
        ))}
      </svg>
      <div className="legend">
        {series.map((s) => <span key={s.name}><i style={{ background: s.color }} />{s.name}</span>)}
        {band && <span><i style={{ background: band.color, opacity: 0.35 }} />80% band</span>}
      </div>
    </div>
  );
}

export function Bars({ rows, max = 100, unit = "", digits = 1, colorFor }: { rows: { label: string; value: number; note?: string }[]; max?: number; unit?: string; digits?: number; colorFor?: (v: number) => string }) {
  return (
    <div className="bars">
      {rows.map((r) => (
        <div className="bar-row" key={r.label}>
          <span className="bar-label">{r.label}</span>
          <span className="bar-track"><i style={{ width: `${Math.min(100, (100 * r.value) / max)}%`, background: colorFor?.(r.value) }} /></span>
          <span className="bar-value">{fmt(r.value, digits)}{unit}{r.note && <small> {r.note}</small>}</span>
        </div>
      ))}
    </div>
  );
}

const heatClass = (score: number) => (score >= 15 ? "h4" : score >= 10 ? "h3" : score >= 5 ? "h2" : score >= 3 ? "h1" : "h0");

export function Heatmap({ cells, compact = false }: { cells: HeatCell[]; compact?: boolean }) {
  return (
    <div className={`heatmap ${compact ? "compact" : ""}`}>
      <span className="heat-y">Likelihood →</span>
      <div className="heat-grid">
        {[5, 4, 3, 2, 1].map((lik) => (
          <div className="heat-row" key={lik}>
            <span className="heat-axis">{lik}</span>
            {[1, 2, 3, 4, 5].map((imp) => {
              const c = cells.find((x) => x.likelihood === lik && x.impact === imp)!;
              return (
                <div key={imp} className={`heat-cell ${heatClass(c.score)}`} title={c.refs.join(", ") || "No risks"}>
                  <b>{c.count || ""}</b>
                  {!compact && c.refs.length > 0 && <small>{c.refs.join(" ")}</small>}
                </div>
              );
            })}
          </div>
        ))}
        <div className="heat-row"><span className="heat-axis" />{[1, 2, 3, 4, 5].map((i) => <span key={i} className="heat-axis x">{i}</span>)}</div>
        <span className="heat-x">Impact →</span>
      </div>
    </div>
  );
}

export function Gauge({ value, label: text, invert = false }: { value: number; label: string; invert?: boolean }) {
  const r = 70, c = Math.PI * r, pct = Math.max(0, Math.min(100, value)) / 100;
  const tone = invert ? toneForRisk(value) : toneForScore(value);
  return (
    <div className={`gauge tone-${tone}`}>
      <svg viewBox="0 0 180 104" role="img" aria-label={`${text} ${value}`}>
        <path d="M20 94 A70 70 0 0 1 160 94" className="gauge-track" />
        <path d="M20 94 A70 70 0 0 1 160 94" className="gauge-fill" strokeDasharray={`${c * pct} ${c}`} />
        <text x="90" y="84" textAnchor="middle" className="gauge-value">{fmt(value)}</text>
      </svg>
      <span>{text}</span>
    </div>
  );
}

export function Table({ head, rows }: { head: string[]; rows: ReactNode[][] }) {
  return (
    <div className="table-wrap">
      <table>
        <thead><tr>{head.map((h) => <th key={h}>{h}</th>)}</tr></thead>
        <tbody>{rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j}>{c}</td>)}</tr>)}</tbody>
      </table>
    </div>
  );
}

/** Joins history with forecast points into aligned series for LineChart. */
export function withForecast(history: number[], weeks: string[], points: { week_start: string; value: number; lower: number; upper: number }[]) {
  const labels = [...weeks, ...points.map((p) => p.week_start)].map(shortDate);
  const pad = <T,>(n: number, v: T) => Array.from({ length: n }, () => v);
  const actual = [...history, ...pad(points.length, null)];
  const forecast = [...pad(history.length - 1, null), history[history.length - 1], ...points.map((p) => p.value)];
  const lower = [...pad(history.length - 1, null), history[history.length - 1], ...points.map((p) => p.lower)];
  const upper = [...pad(history.length - 1, null), history[history.length - 1], ...points.map((p) => p.upper)];
  return { labels, actual, forecast, lower, upper };
}
