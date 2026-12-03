import { useCallback, useEffect, useState } from "react";
import { api, clearAdminToken } from "../services/api";
import SummaryCards from "../components/SummaryCards";
import ActivityTable from "../components/ActivityTable";
import IncidentTable from "../components/IncidentTable";
import IncidentDetails from "../components/IncidentDetails";
import ActivityChart from "../components/ActivityChart";
import ThresholdsPanel from "../components/ThresholdsPanel";

export default function DashboardPage({ refreshKey, onLogout }) {
  const [summary, setSummary] = useState(null);
  const [events, setEvents] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [error, setError] = useState("");
  const [localKey, setLocalKey] = useState(0);
  const [filters, setFilters] = useState({ severity: "", status: "" });
  const [exporting, setExporting] = useState(false);

  const load = useCallback(async (f = filters) => {
    try {
      const [s, e, i] = await Promise.all([
        api.summary(),
        api.recentEvents(25),
        api.incidents(f),
      ]);
      setSummary(s);
      setEvents(e);
      setIncidents(i);
      setError("");
    } catch (err) {
      if (err.status === 401) {
        clearAdminToken();
        onLogout();
      } else {
        setError(`Cannot reach the backend: ${err.message}`);
      }
    }
  }, [filters, onLogout]);

  useEffect(() => {
    load();
  }, [load, refreshKey, localKey]);

  const handleFilterChange = (f) => {
    setFilters(f);
    load(f);
  };

  const handleExport = async () => {
    setExporting(true);
    try {
      const response = await api.exportCsv();
      const text = await response.text();
      const blob = new Blob([text], { type: "text/csv" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "incidents.csv";
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(`Export failed: ${err.message}`);
    } finally {
      setExporting(false);
    }
  };

  const handleLogout = () => {
    clearAdminToken();
    onLogout();
  };

  return (
    <div className="dashboard">
      <div className="toolbar">
        <h1>Administrator dashboard</h1>
        <div style={{ display: "flex", gap: 8 }}>
          <button className="secondary" onClick={() => load()}>Refresh</button>
          <button className="secondary" onClick={handleExport} disabled={exporting}>
            {exporting ? "Exporting…" : "Export CSV"}
          </button>
          <button className="secondary" onClick={handleLogout}>Log out</button>
        </div>
      </div>
      {error && <p className="error">{error}</p>}
      <SummaryCards summary={summary} />
      <ActivityChart refreshKey={refreshKey + localKey} />
      <ThresholdsPanel />
      <div className="stack">
        <IncidentTable
          incidents={incidents}
          onSelect={setSelectedId}
          onFilterChange={handleFilterChange}
        />
        <ActivityTable events={events} />
      </div>
      {selectedId && (
        <IncidentDetails
          incidentId={selectedId}
          refreshKey={refreshKey}
          onClose={() => setSelectedId(null)}
          onChanged={() => setLocalKey((k) => k + 1)}
        />
      )}
    </div>
  );
}
