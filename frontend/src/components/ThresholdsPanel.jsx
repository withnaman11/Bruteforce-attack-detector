// Read-only panel showing the current detection thresholds and risk formula.
import { useEffect, useState } from "react";
import { api } from "../services/api";

export default function ThresholdsPanel() {
  const [data, setData] = useState(null);
  const [open, setOpen] = useState(false);

  useEffect(() => {
    if (open && !data) api.thresholds().then(setData).catch(() => {});
  }, [open, data]);

  return (
    <details className="thresholds-panel card" onToggle={(e) => setOpen(e.target.open)}>
      <summary><strong>Detection settings &amp; risk formula</strong> <span className="muted">(read-only)</span></summary>
      {!data ? (
        <p className="hint">Loading…</p>
      ) : (
        <>
          <h3>Detection thresholds</h3>
          <table className="compact">
            <thead><tr><th>Setting</th><th>Value</th></tr></thead>
            <tbody>
              <tr><td>Time window</td><td>{data.time_window_minutes} min</td></tr>
              <tr><td>Max failed / account (Rule 1)</td><td>{data.max_failed_per_user}</td></tr>
              <tr><td>Max failed / IP (Rule 2)</td><td>{data.max_failed_per_ip}</td></tr>
              <tr><td>Max accounts / IP (Rule 3)</td><td>{data.max_accounts_per_ip}</td></tr>
              <tr><td>Failures before success alert (Rule 4)</td><td>{data.success_after_failures}</td></tr>
              <tr><td>Fast burst window</td><td>{data.fast_burst_seconds} s</td></tr>
            </tbody>
          </table>

          <h3>Risk formula</h3>
          <p className="hint" style={{ marginBottom: 8 }}>
            score = base + 4×failures + 8×(extra accounts) + 25 if success-after-failures + 10 if fast burst (capped at 100)
          </p>
          <table className="compact">
            <thead><tr><th>Rule</th><th>Base pts</th></tr></thead>
            <tbody>
              {Object.entries(data.risk_formula.base_points).map(([rule, pts]) => (
                <tr key={rule}><td>{rule}</td><td>{pts}</td></tr>
              ))}
            </tbody>
          </table>

          <h3>Severity bands</h3>
          <table className="compact">
            <thead><tr><th>Severity</th><th>Score range</th></tr></thead>
            <tbody>
              {Object.entries(data.risk_formula.severity_bands).map(([sev, range]) => (
                <tr key={sev}><td>{sev}</td><td>{range}</td></tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </details>
  );
}
