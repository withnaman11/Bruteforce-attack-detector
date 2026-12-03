export default function SummaryCards({ summary }) {
  const cards = [
    { label: "Total login attempts", value: summary?.total_attempts },
    { label: "Failed attempts", value: summary?.failed_attempts, tone: "fail" },
    { label: "Successful attempts", value: summary?.successful_attempts, tone: "ok" },
    { label: "Detected incidents", value: summary?.total_incidents },
    { label: "High-risk incidents", value: summary?.high_risk_incidents, tone: "danger" },
  ];
  return (
    <div className="cards">
      {cards.map((c) => (
        <div key={c.label} className={`card stat ${c.tone || ""}`}>
          <div className="stat-value">{c.value ?? "–"}</div>
          <div className="stat-label">{c.label}</div>
        </div>
      ))}
    </div>
  );
}
