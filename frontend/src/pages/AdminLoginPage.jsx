import { useState } from "react";
import { api, setAdminToken } from "../services/api";

export default function AdminLoginPage({ onLoggedIn }) {
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const { token } = await api.adminLogin(password);
      setAdminToken(token);
      onLoggedIn();
    } catch (err) {
      setError(err.message);
    } finally {
      setPassword("");
      setBusy(false);
    }
  };

  return (
    <div className="admin-login-wrap">
      <div className="card admin-login-card">
        <h2>Dashboard — admin login</h2>
        <p className="hint">
          Enter the admin password to access the dashboard. The session is kept in
          memory only and expires automatically.
        </p>
        <form onSubmit={submit} className="form">
          <label>
            Admin password
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              maxLength={128}
              autoComplete="current-password"
              autoFocus
            />
          </label>
          <button type="submit" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
        </form>
        {error && <div className="result fail">{error}</div>}
      </div>
    </div>
  );
}
