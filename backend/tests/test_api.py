"""API tests: the full login -> event -> detection -> incident pipeline."""
WRONG = "wrong-password"
ATTACK_IP = "203.0.113.50"


def login(client, username, password, ip=None):
    body = {"username": username, "password": password}
    if ip:
        body["simulated_ip"] = ip
    return client.post("/login", json=body)


def test_health(client):
    assert client.get("/health").json()["status"] == "ok"


def test_successful_login_creates_success_event(client):
    response = login(client, "alice", "Alice#2026")
    assert response.status_code == 200 and response.json()["success"] is True
    events = client.get("/events").json()
    assert len(events) == 1
    assert events[0]["username"] == "alice"
    assert events[0]["authentication_status"] == "SUCCESS"
    assert "password" not in events[0]


def test_failed_login_creates_failed_event(client):
    response = login(client, "alice", WRONG)
    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid username or password"
    events = client.get("/events/recent").json()
    assert events[0]["authentication_status"] == "FAILED"


def test_unknown_user_is_failed_event(client):
    assert login(client, "mallory", WRONG).status_code == 401
    assert client.get("/events").json()[0]["username"] == "mallory"


def test_repeated_failed_logins_create_one_incident(client):
    for _ in range(4):
        login(client, "alice", WRONG, ATTACK_IP)
    assert client.get("/incidents").json() == []  # below threshold

    login(client, "alice", WRONG, ATTACK_IP)  # 5th -> threshold reached
    incidents = client.get("/incidents").json()
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["detection_type"] == "REPEATED_FAILED_USERNAME"
    assert inc["source_ip"] == ATTACK_IP
    assert inc["target_accounts"] == ["alice"]
    assert inc["status"] == "OPEN"
    assert inc["severity"] in ("MEDIUM", "HIGH", "CRITICAL")

    login(client, "alice", WRONG, ATTACK_IP)  # 6th -> same incident updated
    incidents = client.get("/incidents").json()
    assert len(incidents) == 1 and incidents[0]["event_count"] == 6


def test_multi_account_attack_via_events_endpoint(client):
    for user in ["alice", "bob", "charlie"]:
        response = client.post(
            "/events",
            json={"username": user, "source_ip": "203.0.113.77", "authentication_status": "FAILED"},
        )
        assert response.status_code == 201
    incidents = client.get("/incidents").json()
    assert [i["detection_type"] for i in incidents] == ["MULTI_ACCOUNT_FROM_IP"]
    assert incidents[0]["target_accounts"] == ["alice", "bob", "charlie"]


def test_success_after_failures_incident(client):
    for _ in range(3):
        login(client, "bob", WRONG, "198.51.100.23")
    assert login(client, "bob", "Bob#2026", "198.51.100.23").status_code == 200
    types = [i["detection_type"] for i in client.get("/incidents").json()]
    assert "SUCCESS_AFTER_FAILURES" in types


def test_incident_details_and_status_update(client):
    for _ in range(5):
        login(client, "charlie", WRONG, ATTACK_IP)
    inc_id = client.get("/incidents").json()[0]["incident_id"]

    detail = client.get(f"/incidents/{inc_id}").json()
    assert len(detail["related_events"]) == 5
    assert set(detail["risk_breakdown"]) == {
        "base", "failed_attempts", "extra_accounts", "success_after_failures", "fast_burst",
    }

    updated = client.patch(f"/incidents/{inc_id}", json={"status": "RESOLVED"})
    assert updated.status_code == 200 and updated.json()["status"] == "RESOLVED"
    assert client.patch(f"/incidents/{inc_id}", json={"status": "DONE"}).status_code == 422
    assert client.get("/incidents/9999").status_code == 404


def test_dashboard_summary_counts_real_data(client):
    login(client, "alice", "Alice#2026")
    for _ in range(5):
        login(client, "bob", WRONG, ATTACK_IP)
    summary = client.get("/dashboard/summary").json()
    assert summary["total_attempts"] == 6
    assert summary["successful_attempts"] == 1
    assert summary["failed_attempts"] == 5
    assert summary["total_incidents"] == 1


def test_invalid_event_data_rejected(client):
    bad_bodies = [
        {"username": "alice", "source_ip": "not-an-ip", "authentication_status": "FAILED"},
        {"username": "alice", "source_ip": "10.0.0.1", "authentication_status": "MAYBE"},
        {"source_ip": "10.0.0.1", "authentication_status": "FAILED"},
        {"username": "bad user!", "source_ip": "10.0.0.1", "authentication_status": "FAILED"},
        {"username": "alice", "source_ip": "10.0.0.1", "authentication_status": "FAILED",
         "password": "should-not-be-accepted"},
        {"username": "alice", "source_ip": "10.0.0.1", "authentication_status": "FAILED",
         "timestamp": "2999-01-01T00:00:00Z"},
    ]
    for body in bad_bodies:
        assert client.post("/events", json=body).status_code == 422, body
    assert client.get("/events").json() == []


def test_validation_errors_do_not_echo_password(client):
    secret = "x" * 200  # too long -> validation error
    response = client.post("/login", json={"username": "alice", "password": secret})
    assert response.status_code == 422
    assert secret not in response.text


def test_simulated_ip_rejected_when_demo_mode_off(client, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "demo_mode", False)
    assert login(client, "alice", WRONG, "203.0.113.1").status_code == 403


def test_websocket_receives_incident_alert(client):
    with client.websocket_connect("/ws/alerts") as ws:
        for _ in range(5):
            login(client, "diana", WRONG, ATTACK_IP)
        messages = [ws.receive_json() for _ in range(6)]  # 5 events + 1 incident
    incident_msgs = [m for m in messages if m["type"] == "incident_created"]
    assert len(incident_msgs) == 1
    assert incident_msgs[0]["incident"]["target_accounts"] == ["diana"]


# ── Feature 1: admin auth ──────────────────────────────────────────────────────

def test_admin_login_success(client):
    from fastapi.testclient import TestClient
    from app.main import app
    # Use a raw (unauthenticated) client to test the login endpoint itself
    with TestClient(app) as raw:
        from tests.conftest import _TEST_ADMIN_PASS
        resp = raw.post("/admin/login", json={"password": _TEST_ADMIN_PASS})
    assert resp.status_code == 200
    assert "token" in resp.json()


def test_admin_login_wrong_password(client):
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as raw:
        resp = raw.post("/admin/login", json={"password": "wrong"})
    assert resp.status_code == 401


def test_protected_routes_require_auth(client):
    """GET /events/recent and /dashboard/summary must return 401 without a token."""
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as raw:
        assert raw.get("/events/recent").status_code == 401
        assert raw.get("/dashboard/summary").status_code == 401
        assert raw.get("/incidents").status_code == 401


def test_public_routes_still_work_without_auth(client):
    """POST /login and GET /health must work without any token."""
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as raw:
        assert raw.get("/health").status_code == 200
        resp = raw.post("/login", json={"username": "alice", "password": "Alice#2026"})
        assert resp.status_code == 200

# ── Feature 2: settings panel ─────────────────────────────────────────────────

def test_config_thresholds_returns_expected_keys(client):
    resp = client.get("/config/thresholds")
    assert resp.status_code == 200
    data = resp.json()
    assert "time_window_minutes" in data
    assert "max_failed_per_user" in data
    assert "risk_formula" in data
    formula = data["risk_formula"]
    assert "base_points" in formula
    assert "points_per_failed_attempt" in formula


# ── Feature 4: activity chart ─────────────────────────────────────────────────

def test_activity_chart_returns_15_buckets(client):
    resp = client.get("/dashboard/activity-chart")
    assert resp.status_code == 200
    buckets = resp.json()
    assert len(buckets) == 15
    for b in buckets:
        assert "label" in b
        assert "failed" in b
        assert "success" in b


def test_activity_chart_counts_events(client):
    login(client, "alice", "wrong", "10.0.0.1")
    login(client, "alice", "Alice#2026", "10.0.0.1")
    buckets = client.get("/dashboard/activity-chart").json()
    total_failed = sum(b["failed"] for b in buckets)
    total_success = sum(b["success"] for b in buckets)
    assert total_failed >= 1
    assert total_success >= 1


# ── Feature 5: CSV export ─────────────────────────────────────────────────────

def test_export_csv_empty(client):
    resp = client.get("/incidents/export.csv")
    assert resp.status_code == 200
    assert "text/csv" in resp.headers["content-type"]
    lines = resp.text.strip().splitlines()
    assert lines[0].startswith("incident_id")
    assert len(lines) == 1  # header only, no incidents


def test_export_csv_with_incidents(client):
    for _ in range(5):
        login(client, "alice", WRONG, ATTACK_IP)
    resp = client.get("/incidents/export.csv")
    assert resp.status_code == 200
    lines = resp.text.strip().splitlines()
    assert len(lines) == 2  # header + 1 incident row
    assert "REPEATED_FAILED_USERNAME" in lines[1]


# ── Feature 6: demo reset ─────────────────────────────────────────────────────

def test_demo_reset_clears_data(client):
    login(client, "alice", "Alice#2026")
    for _ in range(5):
        login(client, "alice", WRONG, ATTACK_IP)
    # Data exists before reset
    assert len(client.get("/incidents").json()) >= 1
    # Reset
    resp = client.post("/demo/reset")
    assert resp.status_code == 200
    assert resp.json()["reset"] is True
    # Both tables are empty
    assert client.get("/incidents").json() == []
    assert client.get("/events/recent").json() == []


def test_demo_reset_blocked_when_demo_mode_off(client, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "demo_mode", False)
    assert client.post("/demo/reset").status_code == 404
