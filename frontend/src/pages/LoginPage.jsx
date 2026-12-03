import { useState } from "react";
import { api } from "../services/api";
import { SCENARIOS, runScenario } from "../services/simulation";

export default function LoginPage() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [simulatedIp, setSimulatedIp] = useState("");
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [log, setLog] = useState([]);
  const [running, setRunning] = useState(null);
  const [resetting, setResetting] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setResult(null);
    try {
      const res = await api.login(username.trim(), password, simulatedIp.trim());
      setResult({ ok: true, text: `${res.message}. Welcome, ${res.username}!` });
    } catch (err) {
      setResult({ ok: false, text: err.message });
    } finally {
      setPassword(""); // never keep the password around
      setBusy(false);
    }
  };

  const simulate = async (scenario) => {
    setRunning(scenario.id);
    setLog([`▶ ${scenario.label} (${scenario.steps.length} login attempts)`]);
    await runScenario(scenario, (p) =>
      setLog((l) => [...l, `${p.index}/${p.total}  ${p.username} @ ${p.ip} → ${p.outcome}`])
    );
    setLog((l) => [...l, "✔ Done. Open the Dashboard to see the result."]);
    setRunning(null);
  };

  const handleReset = async () => {
    if (!confirm("Reset all events and incidents? This cannot be undone.")) return;
    setResetting(true);
    try {
      await api.demoReset();
      setLog(["✔ Database reset. All events and incidents cleared."]);
    } catch (err) {
      setLog([`✘ Reset failed: ${err.message}`]);
    } finally {
      setResetting(false);
    }
  };

  return (
    <div className="login-layout">
      <section className="card login-card">
        <h2>Demo application login</h2>
        <p className="hint">Every attempt, successful or not, is sent to the security backend as an authentication event.</p>
        <form onSubmit={submit} className="form">
          <label>
            Username
            <input value={username} onChange={(e) => setUsername(e.target.value)} required maxLength={64} autoComplete="username" />
          </label>
          <label>
            Password
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required maxLength={128} autoComplete="current-password" />
          </label>
          <label>
            Simulated source IP <span className="muted">(optional, demo mode only)</span>
            <input value={simulatedIp} onChange={(e) => setSimulatedIp(e.target.value)} placeholder="e.g. 203.0.113.10" />
          </label>
          <button type="submit" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
        </form>
        {result && <div className={`result ${result.ok ? "ok" : "fail"}`}>{result.text}</div>}
        <details className="hint">
          <summary>Demo accounts</summary>
          alice / Alice#2026 · bob / Bob#2026 · charlie / Charlie#2026 · diana / Diana#2026
        </details>
      </section>

      <section className="card">
        <h2>Safe demo simulator</h2>
        <p className="hint">
          Replays a small, fixed script of login attempts through the same <code>/login</code> endpoint.
          It only talks to this local prototype and never guesses passwords.
        </p>
        <div className="scenarios">
          {SCENARIOS.map((s) => (
            <button key={s.id} className="scenario" disabled={running !== null} onClick={() => simulate(s)}>
              <strong>{running === s.id ? "Running…" : s.label}</strong>
              <span>{s.description}</span>
            </button>
          ))}
        </div>
        {log.length > 0 && <pre className="log">{log.join("\n")}</pre>}

        <div className="reset-section">
          <h3>Demo reset</h3>
          <p className="hint">Clear all events and incidents to start the demo from scratch.</p>
          <button className="danger" onClick={handleReset} disabled={resetting || running !== null}>
            {resetting ? "Resetting…" : "🗑 Reset database"}
          </button>
        </div>
      </section>
    </div>
  );
}
