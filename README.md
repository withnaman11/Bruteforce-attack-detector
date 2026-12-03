# Real-Time Brute-Force Attack Detection System

> **Academic prototype.** This project demonstrates the idea of real-time,
> rule-based brute-force detection. It is intentionally small and is **not** a
> production security product.

---

## 1. Project title

**Real-Time Brute-Force Attack Detection System**: a FastAPI + React prototype
that watches login attempts, detects brute-force patterns, scores the risk,
opens security incidents and pushes live alerts to an administrator dashboard.

## 2. Problem statement

Login pages are a common target for brute-force attacks. Attackers repeatedly
guess passwords for one account, or "spray" a few passwords across many
accounts. Without monitoring, these attacks go unnoticed until an account is
compromised. Administrators need a simple way to see suspicious login activity
**while it is happening**.

## 3. Objective

Build a small, end-to-end working system that:

1. Generates an authentication event for every login attempt.
2. Stores and analyses those events with transparent detection rules.
3. Calculates an explainable risk score and severity.
4. Creates a security incident when a threshold is crossed.
5. Shows the alert on an admin dashboard immediately (WebSocket), with details.

## 4. Project outcome

A working local prototype where you can log in (or run a safe simulation) and
watch, in real time, the flow **login → event → detection → risk score →
incident → live dashboard alert → incident inspection**.

## 5. Features

- Demo login application with 4 demo users (passwords stored only as salted PBKDF2 hashes).
- An authentication event for **every** attempt (SUCCESS / FAILED). Passwords are never stored.
- `POST /events` ingestion API for other applications, with strict validation.
- 4 configurable detection rules (see §10).
- Transparent 0–100 risk score with LOW / MEDIUM / HIGH / CRITICAL severity.
- Incident de-duplication: one ongoing attack updates one incident instead of creating dozens.
- Real-time alerts over WebSocket, shown as pop-up notifications and live table updates.
- Dashboard: summary cards, live activity, incident list, incident details with the risk breakdown and related events, status updates.
- Safe demo simulator (fixed scripts through the same `/login` pipeline).
- Automated tests for the detection logic and the API.

## 6. System workflow

```
User submits login form (React)
        │  POST /login
        ▼
Login application validates credentials (PBKDF2 hash check)
        │  builds an AuthenticationEvent (no password)
        ▼
Event service stores the event in SQLite
        │
        ▼
Detection engine loads events from the last TIME_WINDOW_MINUTES
and runs Rules 1–4
        │  matched rules
        ▼
Risk scoring → score 0–100 + severity
        │
        ▼
Incident created (or the open incident with the same key is updated)
        │  WebSocket broadcast
        ▼
React dashboard shows a pop-up alert and refreshes its tables
        │
        ▼
Administrator opens the incident and changes its status
```

## 7. Architecture

```
┌──────────────── React + Vite (port 5173) ─────────────────┐
│  Login page + Safe simulator        Admin dashboard        │
│        │ REST                        ▲ REST    ▲ WebSocket │
└────────┼─────────────────────────────┼─────────┼───────────┘
         ▼                             │         │
┌──────────────── FastAPI (port 8000) ─┴─────────┴───────────┐
│ routes/auth.py      → POST /login (login application)      │
│ routes/events.py    → /events, /dashboard/summary          │
│ routes/incidents.py → /incidents                           │
│ services/event_service.py  (store → detect → incident)     │
│ detection/rules.py, risk.py, engine.py  (pure Python)      │
│ websocket/          (connection manager + broadcast)       │
│ models/ (SQLAlchemy)   schemas/ (Pydantic)                 │
└───────────────────────────┬────────────────────────────────┘
                            ▼
                    SQLite (bruteforce.db)
```

The "login application" and the "security backend" are two logical parts
running in **one** FastAPI process to keep the prototype simple. `/login`
hands its event to the same `record_event()` function that `POST /events` uses,
so an external application could send events in exactly the same way.

## 8. Frontend responsibilities

- **Login page**: collect credentials, call `POST /login`, show the result, clear the password field.
- **Safe demo simulator**: replay small fixed scenarios through `POST /login`.
- **Dashboard**: fetch real numbers from `/dashboard/summary`, `/events/recent` and `/incidents`. No hard-coded statistics.
- **Real-time**: keep one WebSocket open to `/ws/alerts` (auto-reconnect), show pop-up alerts for new or escalated incidents, and reload data whenever a message arrives.
- **Incident details**: show every stored field, the risk breakdown and related events, and let the admin change the status.

## 9. Backend responsibilities

- Validate credentials for demo users (hashed passwords, constant-time comparison).
- Receive and validate authentication events (Pydantic: IP format, username pattern, status enum, no unknown fields, no future timestamps).
- Store events and incidents in SQLite via SQLAlchemy (parameterised queries, no raw SQL).
- Run the detection rules and the risk scoring.
- Create or update incidents, and broadcast alerts over WebSocket.
- Provide REST APIs for the dashboard.
- Hide internal details in errors (generic 500 message; validation errors never echo submitted input such as passwords).

## 10. Detection rules

All rules look only at events inside a sliding window of
`TIME_WINDOW_MINUTES` ending at the newest event. All thresholds are environment variables.

| # | Rule (detection type) | Fires when… | Default |
|---|---|---|---|
| 1 | `REPEATED_FAILED_USERNAME` | failed attempts against **one account** (from any IP) ≥ `MAX_FAILED_PER_USER` | 5 in 2 min |
| 2 | `REPEATED_FAILED_IP` | failed attempts from **one IP** (any accounts) ≥ `MAX_FAILED_PER_IP` | 10 in 2 min |
| 3 | `MULTI_ACCOUNT_FROM_IP` | distinct accounts with failures from **one IP** ≥ `MAX_ACCOUNTS_PER_IP` | 3 in 2 min |
| 4 | `SUCCESS_AFTER_FAILURES` | a **successful** login after ≥ `SUCCESS_AFTER_FAILURES` failures for the same IP + account | 3 in 2 min |

**De-duplication:** each detection has a key (for example
`REPEATED_FAILED_USERNAME:alice`). If an OPEN/INVESTIGATING incident with the
same key was updated within the time window, it is updated instead of a new one being created.
Its event count grows, and the risk score keeps the higher value. A WebSocket
"escalated" alert is sent if its severity goes up.

## 11. Risk scoring

```
risk_score = base points for the rule
           + 4  × number of failed attempts
           + 8  × (number of targeted accounts − 1)
           + 25 if a login SUCCEEDED after the failures
           + 10 if all failures happened within FAST_BURST_SECONDS (fast burst)
           (capped at 100)
```

| Rule | Base points |
|---|---|
| Rule 1 – repeated failures on one account | 20 |
| Rule 2 – repeated failures from one IP | 20 |
| Rule 3 – multiple accounts from one IP | 25 |
| Rule 4 – success after failures | 30 |

| Score | Severity |
|---|---|
| 0 – 39 | LOW |
| 40 – 59 | MEDIUM |
| 60 – 79 | HIGH |
| 80 – 100 | CRITICAL |

**Worked examples (default settings)**

- 5 failed logins on `alice` within 8 seconds: 20 + 5×4 + 0 + 0 + 10 = **50 → MEDIUM**
- Same 5 failures spread over 80 seconds (no burst): 20 + 20 = **40 → MEDIUM**
- 3 failures then a success on `bob`, same IP, fast: 30 + 3×4 + 0 + 25 + 10 = **77 → HIGH**
- 4 failures then a success: 30 + 16 + 25 + 10 = **81 → CRITICAL**

The incident details window shows this breakdown line by line.

## 12. Database structure

SQLite, two tables (created automatically at startup).

**authentication_events**

| Column | Type | Notes |
|---|---|---|
| event_id | string (UUID) | primary key |
| username | string(64) | indexed |
| source_ip | string(45) | IPv4/IPv6, indexed |
| timestamp | datetime (UTC) | indexed |
| authentication_status | string | `SUCCESS` / `FAILED` |
| user_agent | string(256) | optional |

**security_incidents**

| Column | Type | Notes |
|---|---|---|
| incident_id | integer | primary key |
| detection_type | string | one of the 4 rule names |
| dedup_key | string | used to merge an ongoing attack |
| source_ip | string | one or more IPs, comma-separated |
| target_accounts | JSON list | targeted usernames |
| related_event_ids | JSON list | IDs of the events involved (last 200) |
| event_count | integer | number of related events |
| failed_attempts | integer | failures inside the window |
| risk_score | integer | 0–100 |
| severity | string | LOW / MEDIUM / HIGH / CRITICAL |
| risk_breakdown | JSON | points per factor |
| reason | text | human-readable explanation |
| status | string | OPEN / INVESTIGATING / RESOLVED / FALSE_POSITIVE |
| created_at, updated_at | datetime (UTC) | |

## 13. API endpoints

Interactive docs: <http://localhost:8000/docs>

Endpoints marked **🔒** require `Authorization: Bearer <token>` (obtained from `POST /admin/login`).

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/health` | — | health check (also reports `demo_mode`) |
| POST | `/login` | — | demo login; **always** records an event. 200 on success, 401 on failure |
| POST | `/admin/login` | — | admin login; returns a signed session token |
| POST | `/events` | — | submit an authentication event (`X-API-Key` if `EVENT_INGEST_KEY` is set) |
| GET | `/events?limit=&status=` | 🔒 | list events (newest first) |
| GET | `/events/recent?limit=` | 🔒 | latest events for the live feed |
| GET | `/dashboard/summary` | 🔒 | totals for the dashboard cards |
| GET | `/dashboard/activity-chart` | 🔒 | failed vs successful logins per minute (last 15 min) |
| GET | `/config/thresholds` | 🔒 | current detection thresholds and risk formula constants (read-only) |
| GET | `/incidents?status=&severity=&limit=` | 🔒 | list incidents (filterable) |
| GET | `/incidents/export.csv` | 🔒 | download all incidents as CSV |
| GET | `/incidents/{id}` | 🔒 | full incident, risk breakdown and related events |
| PATCH | `/incidents/{id}` | 🔒 | change status: `{"status": "INVESTIGATING"}` |
| POST | `/demo/reset` | — | clear all events and incidents (DEMO_MODE=true only) |
| WS | `/ws/alerts` | — | real-time messages: `event_created`, `incident_created`, `incident_updated` |

Example event:

```json
POST /events
{
  "username": "alice",
  "source_ip": "203.0.113.5",
  "authentication_status": "FAILED",
  "user_agent": "my-app/1.0",
  "timestamp": "2026-12-03T10:15:00Z"
}
```

`timestamp` and `user_agent` are optional. `event_id` is generated by the
server. Any extra field (such as `password`) is rejected with 422.

## 14. Project folder structure

```
brute-force-detection-prototype/
├── README.md
├── .env.example
├── .bobignore
├── .gitignore
├── AGENTS.md
├── docker-compose.yml
├── backend/
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── app/
│   │   ├── main.py              # FastAPI app, CORS, error handlers, /health, /ws/alerts
│   │   ├── config.py            # environment-based settings and thresholds
│   │   ├── database.py          # engine, session, init_db()
│   │   ├── dependencies.py      # require_admin FastAPI dependency
│   │   ├── models/__init__.py   # AuthenticationEvent, SecurityIncident
│   │   ├── schemas/__init__.py  # Pydantic request/response models
│   │   ├── routes/
│   │   │   ├── admin.py         # POST /admin/login
│   │   │   ├── auth.py          # POST /login
│   │   │   ├── chart.py         # GET /dashboard/activity-chart
│   │   │   ├── config.py        # GET /config/thresholds
│   │   │   ├── demo.py          # POST /demo/reset (DEMO_MODE only)
│   │   │   ├── events.py        # /events, /dashboard/summary
│   │   │   └── incidents.py     # /incidents, /incidents/export.csv
│   │   ├── services/
│   │   │   ├── admin_auth.py    # PBKDF2 password check + HMAC token
│   │   │   ├── demo_users.py    # hashed demo credentials
│   │   │   └── event_service.py # store → detect → create/update incident
│   │   ├── detection/
│   │   │   ├── rules.py         # Rules 1–4 (pure Python)
│   │   │   ├── risk.py          # risk score + severity
│   │   │   └── engine.py        # combines rules, risk, incident fields
│   │   └── websocket/__init__.py # connection manager + publish()
│   └── tests/
│       ├── conftest.py
│       ├── test_detection.py    # pure rule and risk tests
│       └── test_api.py          # end-to-end API tests
└── frontend/
    ├── Dockerfile
    ├── package.json
    ├── vite.config.js
    ├── index.html
    └── src/
        ├── main.jsx
        ├── App.jsx              # navigation, WebSocket, pop-up alerts, admin auth gate
        ├── styles.css
        ├── pages/
        │   ├── AdminLoginPage.jsx  # admin password form
        │   ├── LoginPage.jsx       # login form + safe simulator + demo reset
        │   └── DashboardPage.jsx   # summary, chart, incidents (filtered), CSV export
        ├── components/
        │   ├── ActivityChart.jsx   # SVG bar chart (plain, no library)
        │   ├── SummaryCards.jsx
        │   ├── ActivityTable.jsx
        │   ├── IncidentTable.jsx   # with severity/status filters
        │   ├── IncidentDetails.jsx
        │   ├── ThresholdsPanel.jsx # read-only settings panel
        │   └── common.jsx          # badges, toasts, helpers
        └── services/
            ├── api.js              # REST + WebSocket client (with token management)
            └── simulation.js       # fixed demo scenarios
```

## 15. Installation instructions

Requirements: **Python 3.10+** and **Node.js 18+**.

Optionally, copy the example config: `cp .env.example .env` (the defaults work without it).

**Backend**

```bash
cd backend
python -m venv .venv
# macOS/Linux:
source .venv/bin/activate
# Windows (PowerShell):
# .venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**Generate the admin password hash** (one-time, paste output into `.env`):

```bash
python -c "
import hashlib, secrets
salt = secrets.token_hex(16)
h = hashlib.pbkdf2_hmac('sha256', b'yourpassword', salt.encode(), 260_000).hex()
print('ADMIN_SALT=' + salt)
print('ADMIN_PASSWORD_HASH=' + h)
"
```

If `ADMIN_PASSWORD_HASH` is left empty the dashboard login form is shown but every
password attempt is rejected. This is acceptable for a local demo with no `.env` file.

**Frontend**

```bash
cd frontend
npm install
```

## 16. Backend run command

```bash
cd backend
uvicorn app.main:app --reload --port 8000
```

The SQLite database `backend/bruteforce.db` is created automatically. To start
fresh, stop the server and delete that file.

## 17. Frontend run command

```bash
cd frontend
npm run dev
```

Open <http://localhost:5173>. The header shows **● Live** when the WebSocket is connected.

## 18. How to demonstrate a brute-force detection

Open **two browser windows**: window A on the **Dashboard**, window B on the **Login** page.

**Demo accounts**

| Username | Password |
|---|---|
| alice | `Alice#2026` |
| bob | `Bob#2026` |
| charlie | `Charlie#2026` |
| diana | `Diana#2026` |

These are public demo credentials, not secrets.

1. **Normal login**: in window B, log in as `alice` / `Alice#2026`, then try a wrong password once. The cards and the live activity in window A update instantly. No incident appears.
2. **Normal activity**: click *Normal activity* in the simulator. Several users log in, with one typo. Still no incident.
3. **Brute force on one account**: click *Brute force on one account* (6 failures on `alice` from 203.0.113.50). On the 5th attempt a **MEDIUM** alert pops up and incident #1 (`REPEATED_FAILED_USERNAME`) appears without a page refresh. The 6th attempt updates the same incident.
4. **Multiple accounts from one IP**: click it. One IP fails against 6 accounts. `MULTI_ACCOUNT_FROM_IP` opens as HIGH and escalates to CRITICAL as more accounts are hit, and `REPEATED_FAILED_IP` follows after 10 failures. Accounts that reach 5 failures overall also raise or extend Rule 1 incidents.
5. **Success after failures**: click it. 4 failures on `bob`, then the correct password, so `SUCCESS_AFTER_FAILURES` is raised as CRITICAL (possible compromised account).
6. Click any incident to see the reason, the risk breakdown and the related events, and change the status to *INVESTIGATING* or *RESOLVED*.

You can also test manually: type a wrong password 5 times for the same user.
Fill in *Simulated source IP* to pretend to be a different client.

> The simulator is **not** an attack tool. It sends a small, fixed list of
> attempts (no wordlists, no password guessing) only to this local prototype's
> `/login` endpoint, which is the same pipeline used by real logins.
> The "Simulated source IP" option exists only because every request on one
> laptop comes from 127.0.0.1. It is disabled when `DEMO_MODE=false`.

## 19. Testing instructions

```bash
cd backend
pytest -v
```

- `tests/test_detection.py`: pure unit tests (no database) covering normal activity, Rules 1–4, thresholds, the time window, the risk formula, severity boundaries, the score cap and incident merging.
- `tests/test_api.py`: API tests with FastAPI's `TestClient` and a temporary SQLite file. They cover successful and failed login events, the threshold, incident creation and de-duplication, the multi-account pattern, success-after-failures, incident details and status update, dashboard counts, invalid event data, that passwords are not echoed, that demo mode is enforced, the WebSocket alert, admin login, protected-route enforcement, thresholds endpoint, activity chart, CSV export, and demo reset.

## 19a. Docker Compose (optional)

Requirements: **Docker** and **Docker Compose**.

```bash
docker compose up --build
```

The backend starts on port 8000 and the frontend on port 80 (`http://localhost`).
The SQLite database is stored in a named Docker volume (`db_data`) so it
persists across restarts. Set `SECRET_KEY`, `ADMIN_PASSWORD_HASH` and
`ADMIN_SALT` as environment variables or in a `.env` file before starting.

## 20. Limitations

- Demo users are fixed in code (hashes only). There is no registration or password management.
- Source IP comes from the direct TCP connection. Behind a proxy, every user would appear as the proxy's IP (`X-Forwarded-For` is deliberately not trusted).
- `DEMO_MODE` lets the client choose a simulated IP. It must be off in any real deployment.
- Detection runs synchronously per event and loads the time window from SQLite. This is fine for a demo, but not tuned for high volume.
- WebSocket connections are kept in memory, in one process only.
- There is no automatic response (no blocking or lockout), by design.
- Rules are threshold-based. Slow, low-volume or distributed attacks below the thresholds will not be detected.
- Timestamps are stored in UTC and shown in the browser's local time.

## 21. Future improvements

- Admin login for the dashboard and an API key for every ingestion source.
- Optional account lockout / CAPTCHA recommendation in response to incidents.
- Per-rule enable/disable and threshold editing from the UI.
- Filters and search on the dashboard, and CSV export of incidents.
- PostgreSQL and Alembic migrations for larger datasets.
- Geo-IP enrichment, and allow-lists for known corporate IPs.
- Docker Compose for one-command start-up.
