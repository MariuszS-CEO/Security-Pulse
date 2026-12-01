import { type FormEvent, useState } from "react";
import { ApiError, api, session } from "../api";

export default function Login({ onSignedIn }: { onSignedIn: () => void }) {
  const [tenant, setTenant] = useState("brightpath");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true); setError(null);
    try {
      const res = await api.login(tenant, email, password);
      session.set(res.access_token);
      onSignedIn();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Sign-in failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login">
      <form onSubmit={submit} className="login-card">
        <div className="brand dark"><span className="logo" aria-hidden>⌁</span>SecurityPulse</div>
        <p className="muted">Executive visibility into cybersecurity, risk, compliance and vendor risk.</p>
        <label>Organization<input value={tenant} onChange={(e) => setTenant(e.target.value)} autoComplete="organization" required /></label>
        <label>Email<input type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" required /></label>
        <label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required /></label>
        {error && <p className="error">{error}</p>}
        <button disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
        <p className="hint">Demo: load the fictional sample tenant with <code>securitypulse load-sample</code>, then sign in as <code>executive@brightpath.example</code>. See the README for the sample password.</p>
      </form>
    </div>
  );
}
