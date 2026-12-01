import { useState } from "react";
import type { Me } from "../api";
import { api } from "../api";
import { Card, Page, useApi } from "../components";

export default function Reports({ me }: { me: Me }) {
  const detail = me.permissions.includes("detail:view");
  const [msg, setMsg] = useState<string | null>(null);
  const catalog = useApi<{ datasets: { name: string; csv: string; json: string }[] }>(detail ? "/bi/datasets" : "/auth/me");
  const today = new Date().toISOString().slice(0, 10);
  const get = (path: string, file: string) => api.download(path, file).then(() => setMsg(`Downloaded ${file}`), (e) => setMsg(String(e)));
  return (
    <Page title="Executive Reporting & BI" subtitle="Board pack, Excel workbook, and datasets for Power BI and Grafana">
      <div className="grid g-1-1">
        <Card title="Executive reports">
          <p>The <b>board pack</b> is a self-contained, print-ready HTML file (open it and print or save as PDF). The <b>Excel workbook</b> has a summary, a colored risk heat map and one sheet per dataset.</p>
          <div className="actions">
            <button onClick={() => get("/reports/board.html", `securitypulse-board-${today}.html`)}>Download board pack</button>
            {detail && <button onClick={() => get("/reports/executive.xlsx", `securitypulse-executive-${today}.xlsx`)}>Download Excel workbook</button>}
            <a className="button ghost" href="#/board">Open board dashboard</a>
          </div>
          {msg && <p className="muted small">{msg}</p>}
        </Card>
        {detail && (
          <Card title="Power BI and Grafana">
            <p>Power BI: <i>Get data → Web</i> (or the Power Query script in <code>powerbi/SecurityPulse.pq</code>) with an <code>Authorization: Bearer</code> header from a read-only integration token. Grafana reads the same tables through its provisioned PostgreSQL data source.</p>
            <div className="table-wrap">
              <table>
                <thead><tr><th>Dataset</th><th>CSV</th><th>JSON</th></tr></thead>
                <tbody>
                  {catalog.data?.datasets?.map((d) => (
                    <tr key={d.name}><td>{d.name}</td><td><code>{d.csv}</code></td><td><code>{d.json}</code></td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        )}
      </div>
    </Page>
  );
}
