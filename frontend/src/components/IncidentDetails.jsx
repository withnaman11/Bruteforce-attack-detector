import { useEffect, useState } from "react";
import { api } from "../services/api";
import { SeverityBadge, StatusBadge, detectionLabel, formatTime } from "./common";

const STATUSES = ["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"];
const BREAKDOWN_LABELS = {
  base: "Base points for rule",
  failed_attempts: "Failed attempts × 4",
  extra_accounts: "Extra accounts × 8",
  success_after_failures: "Success after failures",
  fast_burst: "Fast burst bonus",
};

export default function IncidentDetails({ incidentId, refreshKey, onClose, onChanged }) {
  const [incident, setIncident] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    api.incident(incidentId).then(setIncident).catch((e) => setError(e.message));
  }, [incidentId, refreshKey]);

  const changeStatus = async (status) => {
    try {
      setIncident(await api.updateIncident(incidentId, status));
      onChanged();
    } catch (e) {
      setError(e.message);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()} role="dialog">
        <div className="modal-head">
          <h2>Incident #{incidentId}</h2>
          <button className="link" onClick={onClose} aria-label="Close">×</button>
        </div>
        {error && <p className="error">{error}</p>}
        {!incident ? (
          <p>Loading…</p>
        ) : (
          <>
            <dl className="details">
              <dt>Detection type</dt><dd>{detectionLabel(incident.detection_type)} <code>{incident.detection_type}</code></dd>
              <dt>Reason</dt><dd>{incident.reason}</dd>
              <dt>Source IP(s)</dt><dd className="mono">{incident.source_ip}</dd>
              <dt>Target account(s)</dt><dd>{incident.target_accounts.join(", ")}</dd>
              <dt>Related events</dt><dd>{incident.event_count} ({incident.failed_attempts} failed in window)</dd>
              <dt>Risk score</dt><dd><strong>{incident.risk_score}</strong> / 100 <SeverityBadge severity={incident.severity} /></dd>
              <dt>Created</dt><dd>{formatTime(incident.created_at)}</dd>
              <dt>Last updated</dt><dd>{formatTime(incident.updated_at)}</dd>
              <dt>Status</dt>
              <dd>
                <select value={incident.status} onChange={(e) => changeStatus(e.target.value)}>
                  {STATUSES.map((s) => <option key={s} value={s}>{s.replace("_", " ")}</option>)}
                </select>
              </dd>
            </dl>

            <h3>Risk score breakdown</h3>
            <table className="compact">
              <tbody>
                {Object.entries(incident.risk_breakdown).map(([k, v]) => (
                  <tr key={k}><td>{BREAKDOWN_LABELS[k] || k}</td><td className="num">+{v}</td></tr>
                ))}
                <tr className="total"><td>Total (capped at 100)</td><td className="num">{incident.risk_score}</td></tr>
              </tbody>
            </table>

            <h3>Related authentication events</h3>
            <div className="table-wrap">
              <table className="compact">
                <thead><tr><th>Timestamp</th><th>Username</th><th>IP</th><th>Status</th></tr></thead>
                <tbody>
                  {incident.related_events.map((e) => (
                    <tr key={e.event_id}>
                      <td>{formatTime(e.timestamp)}</td>
                      <td>{e.username}</td>
                      <td className="mono">{e.source_ip}</td>
                      <td><StatusBadge status={e.authentication_status} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
