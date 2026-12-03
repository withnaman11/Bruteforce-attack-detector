// REST + WebSocket helpers. The backend URL can be changed with VITE_API_URL.
export const API_BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";
export const WS_URL = API_BASE.replace(/^http/, "ws") + "/ws/alerts";

// In-memory admin token (never persisted to localStorage).
let _adminToken = null;

export function setAdminToken(token) { _adminToken = token; }
export function getAdminToken() { return _adminToken; }
export function clearAdminToken() { _adminToken = null; }

async function request(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (_adminToken) headers["Authorization"] = `Bearer ${_adminToken}`;
  const response = await fetch(API_BASE + path, { ...options, headers });
  if (!response.ok) {
    // Always parse error body as JSON regardless of path so CSV 401s are caught too.
    const data = await response.json().catch(() => ({}));
    const detail = Array.isArray(data.detail)
      ? data.detail.map((d) => `${d.loc?.slice(-1)[0]}: ${d.msg}`).join("; ")
      : data.detail;
    const error = new Error(detail || `Request failed (${response.status})`);
    error.status = response.status;
    throw error;
  }
  if (path === "/incidents/export.csv") return response;  // return raw Response for CSV download
  return response.json().catch(() => ({}));
}

export const api = {
  health: () => request("/health"),
  adminLogin: (password) =>
    request("/admin/login", { method: "POST", body: JSON.stringify({ password }) }),
  login: (username, password, simulatedIp) =>
    request("/login", {
      method: "POST",
      body: JSON.stringify({
        username,
        password,
        ...(simulatedIp ? { simulated_ip: simulatedIp } : {}),
      }),
    }),
  summary: () => request("/dashboard/summary"),
  activityChart: () => request("/dashboard/activity-chart"),
  recentEvents: (limit = 25) => request(`/events/recent?limit=${limit}`),
  incidents: (params = {}) => {
    const q = new URLSearchParams();
    if (params.status) q.set("status", params.status);
    if (params.severity) q.set("severity", params.severity);
    const qs = q.toString();
    return request(`/incidents${qs ? "?" + qs : ""}`);
  },
  incident: (id) => request(`/incidents/${id}`),
  updateIncident: (id, status) =>
    request(`/incidents/${id}`, { method: "PATCH", body: JSON.stringify({ status }) }),
  exportCsv: () => request("/incidents/export.csv"),
  thresholds: () => request("/config/thresholds"),
  demoReset: () => request("/demo/reset", { method: "POST" }),
};

// Opens the alert WebSocket and reconnects automatically if it drops.
export function connectAlerts(onMessage, onStatus) {
  let socket;
  let retryTimer;
  let closed = false;

  const open = () => {
    socket = new WebSocket(WS_URL);
    socket.onopen = () => onStatus(true);
    socket.onmessage = (msg) => {
      try {
        onMessage(JSON.parse(msg.data));
      } catch {
        /* ignore malformed messages */
      }
    };
    socket.onclose = () => {
      onStatus(false);
      if (!closed) retryTimer = setTimeout(open, 2000);
    };
  };
  open();

  return () => {
    closed = true;
    clearTimeout(retryTimer);
    socket?.close();
  };
}
