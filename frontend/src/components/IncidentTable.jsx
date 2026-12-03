import { useState } from "react";
import { SeverityBadge, StatusBadge, detectionLabel } from "./common";

const ALL_SEVERITIES = ["", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
const ALL_STATUSES = ["", "OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"];

export default function IncidentTable({ incidents, onSelect, onFilterChange }) {
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");

  const handleSeverity = (v) => {
    setSeverity(v);
    onFilterChange?.({ severity: v, status });
  };
  const handleStatus = (v) => {
    setStatus(v);
    onFilterChange?.({ severity, status: v });
  };

  return (
    <section className="card">
      <div className="incident-header">
        <h2>Security alerts / incidents</h2>
        <div className="filters">
          <label>
            Severity
            <select value={severity} onChange={(e) => handleSeverity(e.target.value)}>
              {ALL_SEVERITIES.map((s) => <option key={s} value={s}>{s || "All"}</option>)}
            </select>
          </label>
          <label>
            Status
            <select value={status} onChange={(e) => handleStatus(e.target.value)}>
              {ALL_STATUSES.map((s) => <option key={s} value={s}>{s ? s.replace("_", " ") : "All"}</option>)}
            </select>
          </label>
        </div>
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Detection reason</th>
              <th>Source IP</th>
              <th>Target account(s)</th>
              <th>Risk</th>
              <th>Severity</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {incidents.length === 0 && (
              <tr>
                <td colSpan="7" className="empty">No incidents detected.</td>
              </tr>
            )}
            {incidents.map((i) => (
              <tr key={i.incident_id} className="clickable" onClick={() => onSelect(i.incident_id)}>
                <td>#{i.incident_id}</td>
                <td title={i.reason}>{detectionLabel(i.detection_type)}</td>
                <td className="mono wrap">{i.source_ip}</td>
                <td className="wrap">{i.target_accounts.join(", ")}</td>
                <td><strong>{i.risk_score}</strong></td>
                <td><SeverityBadge severity={i.severity} /></td>
                <td><StatusBadge status={i.status} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="hint">Click an incident to inspect it.</p>
    </section>
  );
}
