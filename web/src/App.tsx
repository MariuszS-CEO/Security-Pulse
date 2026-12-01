import { type ReactNode, useCallback, useEffect, useState } from "react";
import { api, type Me, session } from "./api";
import Board from "./pages/Board";
import Compliance from "./pages/Compliance";
import Incidents from "./pages/Incidents";
import Login from "./pages/Login";
import Overview from "./pages/Overview";
import Recommendations from "./pages/Recommendations";
import Reports from "./pages/Reports";
import Risk from "./pages/Risk";
import Security from "./pages/Security";
import Threats from "./pages/Threats";
import Vendors from "./pages/Vendors";

interface Route { path: string; label: string; perm: string; render: (me: Me) => ReactNode }
const ROUTES: Route[] = [
  { path: "overview", label: "Executive Overview", perm: "board:view", render: () => <Overview /> },
  { path: "board", label: "Board Dashboard", perm: "board:view", render: () => <Board /> },
  { path: "risk", label: "Risk Score & Heat Map", perm: "detail:view", render: () => <Risk /> },
  { path: "security", label: "Security & SecOps", perm: "detail:view", render: () => <Security /> },
  { path: "threats", label: "Threats & Vulnerabilities", perm: "detail:view", render: () => <Threats /> },
  { path: "incidents", label: "Open Incidents", perm: "detail:view", render: () => <Incidents /> },
  { path: "compliance", label: "Audit & Compliance", perm: "detail:view", render: () => <Compliance /> },
  { path: "vendors", label: "Vendor Risk", perm: "detail:view", render: () => <Vendors /> },
  { path: "recommendations", label: "AI Recommendations", perm: "detail:view", render: () => <Recommendations /> },
  { path: "reports", label: "Reports & BI", perm: "reports:export", render: (me) => <Reports me={me} /> },
];

const currentPath = () => window.location.hash.replace(/^#\/?/, "") || "overview";

export default function App() {
  const [me, setMe] = useState<Me | null>(null);
  const [checked, setChecked] = useState(false);
  const [path, setPath] = useState(currentPath());

  const loadMe = useCallback(() => {
    if (!session.get()) { setChecked(true); return; }
    api.me().then(setMe, () => session.clear()).finally(() => setChecked(true));
  }, []);

  useEffect(() => {
    loadMe();
    const onHash = () => setPath(currentPath());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, [loadMe]);

  if (!checked) return null;
  if (!me) return <Login onSignedIn={loadMe} />;

  const allowed = ROUTES.filter((r) => me.permissions.includes(r.perm));
  const route = allowed.find((r) => r.path === path) ?? allowed[0];
  const signOut = async () => { await api.logout().catch(() => undefined); session.clear(); setMe(null); };

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand"><span className="logo" aria-hidden>⌁</span>SecurityPulse</div>
        <div className="tenant">{me.tenant_name}{me.is_sample && <span className="sample-tag">Sample data</span>}</div>
        <nav>
          {allowed.map((r) => (
            <a key={r.path} href={`#/${r.path}`} className={r === route ? "active" : ""}>{r.label}</a>
          ))}
        </nav>
        <div className="who">
          <span>{me.user.display_name}</span>
          <small>{me.user.role.replace("_", " ")}</small>
          <button className="link" onClick={signOut}>Sign out</button>
        </div>
      </aside>
      <main key={route.path}>{route.render(me)}</main>
    </div>
  );
}
