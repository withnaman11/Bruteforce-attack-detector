// Small shared UI pieces.
export function SeverityBadge({ severity }) {
  return <span className={`badge sev-${(severity || "").toLowerCase()}`}>{severity}</span>;
}

export function StatusBadge({ status }) {
  const cls =
    { SUCCESS: "ok", FAILED: "fail", OPEN: "open", INVESTIGATING: "investigating" }[status] ||
    "neutral";
  return <span className={`badge status-${cls}`}>{status?.replace("_", " ")}</span>;
}

export function formatTime(iso) {
  return iso ? new Date(iso).toLocaleString() : "-";
}

export function detectionLabel(type) {
  return (
    {
      REPEATED_FAILED_USERNAME: "Repeated failures on one account",
      REPEATED_FAILED_IP: "Repeated failures from one IP",
      MULTI_ACCOUNT_FROM_IP: "Multiple accounts from one IP",
      SUCCESS_AFTER_FAILURES: "Success after failures",
    }[type] || type
  );
}

export function Toasts({ toasts, onDismiss }) {
  return (
    <div className="toasts" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className={`toast sev-border-${t.severity?.toLowerCase()}`}>
          <div className="toast-head">
            <strong>{t.title}</strong>
            <button className="link" onClick={() => onDismiss(t.id)} aria-label="Dismiss">
              ×
            </button>
          </div>
          <div>{t.body}</div>
        </div>
      ))}
    </div>
  );
}
