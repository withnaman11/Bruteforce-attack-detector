// Plain SVG bar chart: failed vs successful logins per minute (last 15 min).
// No chart library — just React + inline SVG.
import { useEffect, useState } from "react";
import { api } from "../services/api";

const W = 600, H = 160, PAD = { top: 10, right: 12, bottom: 36, left: 36 };
const INNER_W = W - PAD.left - PAD.right;
const INNER_H = H - PAD.top - PAD.bottom;
const FAIL_COLOR = "#c9372c";
const OK_COLOR = "#1f8f4e";

export default function ActivityChart({ refreshKey }) {
  const [buckets, setBuckets] = useState([]);

  useEffect(() => {
    api.activityChart().then(setBuckets).catch(() => {});
  }, [refreshKey]);

  if (!buckets.length) return null;

  const maxVal = Math.max(1, ...buckets.map((b) => b.failed + b.success));
  const n = buckets.length;
  const slotW = INNER_W / n;
  const barW = Math.max(2, slotW * 0.35);
  const scale = (v) => (v / maxVal) * INNER_H;

  // Y-axis ticks
  const yTicks = [0, Math.round(maxVal / 2), maxVal];

  return (
    <section className="card">
      <h2>Login activity — last 15 minutes</h2>
      <div style={{ overflowX: "auto" }}>
        <svg viewBox={`0 0 ${W} ${H}`} width="100%" style={{ display: "block", maxWidth: W }}>
          <g transform={`translate(${PAD.left},${PAD.top})`}>
            {/* Y-axis grid lines + labels */}
            {yTicks.map((v) => {
              const y = INNER_H - scale(v);
              return (
                <g key={v}>
                  <line x1={0} y1={y} x2={INNER_W} y2={y} stroke="#e1e5ee" strokeDasharray="3 3" />
                  <text x={-4} y={y + 4} textAnchor="end" fontSize={10} fill="#6b7489">{v}</text>
                </g>
              );
            })}

            {/* Bars */}
            {buckets.map((b, i) => {
              const cx = i * slotW + slotW / 2;
              const fH = scale(b.failed);
              const sH = scale(b.success);
              return (
                <g key={b.label}>
                  {/* failed bar (left) */}
                  <rect
                    x={cx - barW - 1} y={INNER_H - fH} width={barW} height={fH}
                    fill={FAIL_COLOR} opacity={0.85}
                  >
                    <title>Failed: {b.failed}</title>
                  </rect>
                  {/* success bar (right) */}
                  <rect
                    x={cx + 1} y={INNER_H - sH} width={barW} height={sH}
                    fill={OK_COLOR} opacity={0.85}
                  >
                    <title>Success: {b.success}</title>
                  </rect>
                  {/* x-axis label every 3rd bucket to avoid crowding */}
                  {i % 3 === 0 && (
                    <text
                      x={cx} y={INNER_H + 14} textAnchor="middle"
                      fontSize={9} fill="#6b7489"
                    >
                      {b.label}
                    </text>
                  )}
                </g>
              );
            })}

            {/* X axis baseline */}
            <line x1={0} y1={INNER_H} x2={INNER_W} y2={INNER_H} stroke="#e1e5ee" />
          </g>

          {/* Legend */}
          <g transform={`translate(${PAD.left + INNER_W - 130},${H - 10})`}>
            <rect width={10} height={10} fill={FAIL_COLOR} />
            <text x={14} y={9} fontSize={10} fill="#6b7489">Failed</text>
            <rect x={60} width={10} height={10} fill={OK_COLOR} />
            <text x={74} y={9} fontSize={10} fill="#6b7489">Success</text>
          </g>
        </svg>
      </div>
    </section>
  );
}
