import { useEffect, useState } from "react";
import LoginPage from "./pages/LoginPage";
import DashboardPage from "./pages/DashboardPage";
import AdminLoginPage from "./pages/AdminLoginPage";
import { Toasts, detectionLabel } from "./components/common";
import { connectAlerts, getAdminToken } from "./services/api";

export default function App() {
  const [page, setPage] = useState("login");
  const [connected, setConnected] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);
  const [toasts, setToasts] = useState([]);
  // adminAuthed tracks whether the user has a live session token in memory.
  const [adminAuthed, setAdminAuthed] = useState(false);

  const dismiss = (id) => setToasts((t) => t.filter((x) => x.id !== id));

  // One WebSocket for the whole app: alerts pop up on any page.
  useEffect(
    () =>
      connectAlerts((msg) => {
        setRefreshKey((k) => k + 1);
        const isNew = msg.type === "incident_created";
        const escalated = msg.type === "incident_updated" && msg.escalated;
        if (isNew || escalated) {
          const inc = msg.incident;
          const id = `${inc.incident_id}-${Date.now()}`;
          setToasts((t) => [
            ...t.slice(-3),
            {
              id,
              severity: inc.severity,
              title: `${isNew ? "New" : "Escalated"} ${inc.severity} alert · #${inc.incident_id}`,
              body: `${detectionLabel(inc.detection_type)} — IP ${inc.source_ip}, risk ${inc.risk_score}`,
            },
          ]);
          setTimeout(() => dismiss(id), 8000);
        }
      }, setConnected),
    []
  );

  const goToDashboard = () => setPage("dashboard");

  // When the user navigates to the dashboard but has no token, show admin login.
  const renderDashboard = () => {
    if (!adminAuthed) {
      return (
        <AdminLoginPage
          onLoggedIn={() => {
            setAdminAuthed(true);
          }}
        />
      );
    }
    return (
      <DashboardPage
        refreshKey={refreshKey}
        onLogout={() => setAdminAuthed(false)}
      />
    );
  };

  return (
    <>
      <header className="topbar">
        <div className="brand">🛡️ Brute-Force Detection <span className="muted">academic prototype</span></div>
        <nav>
          <button className={page === "login" ? "active" : ""} onClick={() => setPage("login")}>Login</button>
          <button className={page === "dashboard" ? "active" : ""} onClick={goToDashboard}>Dashboard</button>
        </nav>
        <div className={`live ${connected ? "on" : "off"}`}>{connected ? "● Live" : "○ Offline"}</div>
      </header>
      <main>{page === "login" ? <LoginPage /> : renderDashboard()}</main>
      <Toasts toasts={toasts} onDismiss={dismiss} />
    </>
  );
}
