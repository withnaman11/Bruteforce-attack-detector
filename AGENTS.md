# AGENTS.md — project context for AI assistants

> **Read this file before every change.** It tells you what this project is,
> how every part connects, and what you must never break.

---

## 1. What this project is

**Real-Time Brute-Force Attack Detection System** — an academic prototype that
watches login attempts, detects brute-force patterns with transparent rules,
scores the risk, opens security incidents, and pushes live alerts to an admin
dashboard.  It is intentionally small, easy to explain, and **not** a
production security product.

---

## 2. Fixed tech stack

| Layer | Technology |
|---|---|
| Backend API | FastAPI (Python 3.10+) |
| ORM / DB | SQLAlchemy + SQLite (`backend/bruteforce.db`) |
| Validation | Pydantic v2 |
| Frontend | React 18 + Vite (port 5173) |
| Tests | pytest (run from `backend/`) |
| Realtime | WebSocket (`/ws/alerts`) built into FastAPI |

**No other frameworks or services are permitted.** No Redis, no Celery, no
Docker, no ML libraries, no external auth providers.

---

## 3. Folder map

```
brute-force-detection-prototype/
├── AGENTS.md                       ← this file
├── README.md                       ← update when behaviour/endpoints/formula change
├── .env.example
├── .bobignore
├── .gitignore
├── backend/
│   ├── requirements.txt
│   ├── app/
│   │   ├── main.py                 # FastAPI app, CORS, error handlers, /health, /ws/alerts
│   │   ├── config.py               # Settings (env vars, thresholds)
│   │   ├── database.py             # engine, session factory, init_db()
│   │   ├── models/__init__.py      # SQLAlchemy: AuthenticationEvent, SecurityIncident
│   │   ├── schemas/__init__.py     # Pydantic request/response models
│   │   ├── routes/
│   │   │   ├── auth.py             # POST /login  (demo login application)
│   │   │   ├── events.py           # GET/POST /events, GET /dashboard/summary
│   │   │   └── incidents.py        # GET/PATCH /incidents
│   │   ├── services/
│   │   │   ├── demo_users.py       # four hashed demo credentials (never store raw passwords)
│   │   │   └── event_service.py    # store → detect → create/update incident → broadcast
│   │   ├── detection/              # PURE PYTHON — no DB or FastAPI imports allowed here
│   │   │   ├── rules.py            # Rules 1–4 (see §6)
│   │   │   ├── risk.py             # risk_score() + severity label
│   │   │   └── engine.py           # combines rules + risk → DetectionResult
│   │   └── websocket/__init__.py   # ConnectionManager + publish()
│   └── tests/
│       ├── conftest.py             # in-memory SQLite fixture
│       ├── test_detection.py       # pure unit tests (no DB)
│       └── test_api.py             # end-to-end with TestClient
└── frontend/
    ├── package.json
    ├── vite.config.js
    ├── index.html
    └── src/
        ├── main.jsx
        ├── App.jsx                 # navigation, WebSocket, pop-up alerts
        ├── styles.css
        ├── pages/
        │   ├── LoginPage.jsx       # login form + safe simulator
        │   └── DashboardPage.jsx
        ├── components/
        │   ├── SummaryCards.jsx
        │   ├── ActivityTable.jsx
        │   ├── IncidentTable.jsx
        │   ├── IncidentDetails.jsx
        │   └── common.jsx          # badges, toasts, shared helpers
        └── services/
            ├── api.js              # REST + WebSocket client
            └── simulation.js       # fixed demo scenarios (no wordlists)
```

---

## 4. API endpoints (do not remove or rename without updating README.md)

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | health check; reports `demo_mode` |
| POST | `/login` | demo login; always records an event; 200 / 401 |
| POST | `/events` | ingest an auth event (`X-API-Key` if `EVENT_INGEST_KEY` is set) |
| GET | `/events` | list events (`?limit=&status=`) |
| GET | `/events/recent` | latest events for the live feed (`?limit=`) |
| GET | `/dashboard/summary` | totals for dashboard cards |
| GET | `/incidents` | list incidents (`?status=&severity=&limit=`) |
| GET | `/incidents/{id}` | full incident + risk breakdown + related events |
| PATCH | `/incidents/{id}` | change status: `{"status": "INVESTIGATING"}` |
| WS | `/ws/alerts` | real-time: `event_created`, `incident_created`, `incident_updated` |

---

## 5. Database tables (SQLite, auto-created by `init_db()`)

**authentication_events**: `event_id` (UUID PK), `username`, `source_ip`,
`timestamp` (UTC), `authentication_status` (`SUCCESS`/`FAILED`), `user_agent`.

**security_incidents**: `incident_id` (int PK), `detection_type`, `dedup_key`,
`source_ip`, `target_accounts` (JSON), `related_event_ids` (JSON, last 200),
`event_count`, `failed_attempts`, `risk_score`, `severity`, `risk_breakdown`
(JSON), `reason`, `status` (`OPEN`/`INVESTIGATING`/`RESOLVED`/`FALSE_POSITIVE`),
`created_at`, `updated_at`.

---

## 6. Detection rules (rule-based, never ML)

All rules look at events within a sliding window of `TIME_WINDOW_MINUTES`
ending at the newest event. Thresholds are env vars with these defaults:

| # | Name | Fires when | Default |
|---|---|---|---|
| 1 | `REPEATED_FAILED_USERNAME` | failures on one account ≥ `MAX_FAILED_PER_USER` | 5 in 2 min |
| 2 | `REPEATED_FAILED_IP` | failures from one IP ≥ `MAX_FAILED_PER_IP` | 10 in 2 min |
| 3 | `MULTI_ACCOUNT_FROM_IP` | distinct accounts with failures from one IP ≥ `MAX_ACCOUNTS_PER_IP` | 3 in 2 min |
| 4 | `SUCCESS_AFTER_FAILURES` | success after ≥ `SUCCESS_AFTER_FAILURES` failures, same IP + account | 3 in 2 min |

**De-duplication key** (e.g. `REPEATED_FAILED_USERNAME:alice`): if an
OPEN/INVESTIGATING incident with the same key was updated within the time
window, it is updated instead of creating a new one.

---

## 7. Risk formula (must stay transparent — no ML)

```
risk_score = base_points
           + 4  × failed_attempts
           + 8  × (distinct_accounts − 1)
           + 25 if SUCCESS_AFTER_FAILURES
           + 10 if fast burst (all failures within FAST_BURST_SECONDS)
           (capped at 100)
```

Base points: Rule 1 → 20, Rule 2 → 20, Rule 3 → 25, Rule 4 → 30.

Severity: 0–39 = LOW, 40–59 = MEDIUM, 60–79 = HIGH, 80–100 = CRITICAL.

The incident details panel shows this breakdown line by line. Update README §11
if the formula changes.

---

## 8. Security invariants (never violate)

- Passwords are **never stored or logged** anywhere — not in events, incidents,
  logs, or error responses.
- Pydantic rejects any extra field (e.g. `password`) with 422.
- Validation error responses never echo submitted input.
- Demo credentials are stored only as salted PBKDF2 hashes in `demo_users.py`.
- Constant-time comparison is used for all credential checks.
- `DEMO_MODE=true` (the default) allows a simulated source IP in `/login`.
  This flag must be `false` in any real deployment.

---

## 9. `app/detection/` purity rule

Files under `app/detection/` (`rules.py`, `risk.py`, `engine.py`) must remain
**pure Python**:

- No SQLAlchemy, no FastAPI, no database sessions.
- Input = plain Python data structures (lists/dicts/dataclasses).
- Output = plain Python data structures.

This keeps the detection logic fully unit-testable without spinning up a
database or server (see `tests/test_detection.py`).

---

## 10. Test contract

```bash
cd backend
pytest -v        # must pass with no errors before every merge
```

- `tests/test_detection.py` — unit tests for rules, risk formula, severity,
  score cap, incident merging. No database required.
- `tests/test_api.py` — end-to-end tests via `TestClient` with a temporary
  SQLite file. Covers login, threshold, incidents, de-duplication,
  multi-account, success-after-failures, invalid input, password safety,
  dashboard counts, and the WebSocket alert.

**Add a test for every new piece of logic.**

---

## Project rules

- This is an **ACADEMIC PROTOTYPE**. Keep it small and easy to explain.
- Stack is fixed: FastAPI, SQLAlchemy, SQLite, Pydantic, React + Vite.
  No new frameworks or services.
- Detection must stay **rule-based and transparent**. No ML/AI detection,
  no auto-blocking.
- Keep `app/detection/` **pure Python** (no DB or FastAPI imports) so it stays
  unit-testable.
- **Never store or log passwords.** Validate all API input.
- Every change must keep `cd backend && pytest -v` passing; add a test for new
  logic.
- **Update README.md** when behaviour, endpoints, or the risk formula change.
