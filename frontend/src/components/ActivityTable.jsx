import { StatusBadge, formatTime } from "./common";

export default function ActivityTable({ events }) {
  return (
    <section className="card">
      <h2>Live authentication activity</h2>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>Username</th>
              <th>Source IP</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {events.length === 0 && (
              <tr>
                <td colSpan="4" className="empty">No login attempts yet.</td>
              </tr>
            )}
            {events.map((e) => (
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
    </section>
  );
}
