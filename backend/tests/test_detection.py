"""Unit tests for the pure detection engine and risk scoring
(no web framework or database needed)."""
from dataclasses import dataclass
from datetime import datetime, timedelta

from app.config import DetectionConfig
from app.detection.engine import analyze, incident_fields
from app.detection.risk import calculate_risk, severity_for
from app.detection.rules import (
    RULE_IP,
    RULE_MULTI_ACCOUNT,
    RULE_SUCCESS_AFTER_FAIL,
    RULE_USERNAME,
    evaluate,
)

CFG = DetectionConfig(
    time_window_minutes=2,
    max_failed_per_user=5,
    max_failed_per_ip=10,
    max_accounts_per_ip=3,
    success_after_failures=3,
    fast_burst_seconds=30,
)
T0 = datetime(2026, 1, 1, 12, 0, 0)


@dataclass
class Ev:
    event_id: str
    username: str
    source_ip: str
    timestamp: datetime
    authentication_status: str


def make(n, username="alice", ip="203.0.113.5", status="FAILED", start=T0, step_s=2, prefix="e"):
    return [
        Ev(f"{prefix}{i}", username, ip, start + timedelta(seconds=i * step_s), status)
        for i in range(n)
    ]


def types(detections):
    return {d.detection_type for d in detections}


# ---- normal activity ----
def test_successful_login_alone_triggers_nothing():
    ev = make(1, status="SUCCESS")
    assert evaluate(ev[0], ev, CFG) == []


def test_occasional_failure_triggers_nothing():
    events = make(2) + make(1, status="SUCCESS", start=T0 + timedelta(seconds=10), prefix="s")
    assert evaluate(events[-1], events, CFG) == []


# ---- Rule 1 ----
def test_repeated_failed_attempts_below_threshold_not_detected():
    events = make(4)
    assert RULE_USERNAME not in types(evaluate(events[-1], events, CFG))


def test_detection_threshold_exactly_reached():
    events = make(5)
    detections = evaluate(events[-1], events, CFG)
    assert RULE_USERNAME in types(detections)
    d = next(d for d in detections if d.detection_type == RULE_USERNAME)
    assert d.failed_attempts == 5 and d.target_accounts == ["alice"]


def test_rule1_counts_failures_from_different_ips():
    events = [
        Ev(f"e{i}", "bob", f"198.51.100.{i}", T0 + timedelta(seconds=i), "FAILED") for i in range(5)
    ]
    detections = evaluate(events[-1], events, CFG)
    assert types(detections) == {RULE_USERNAME}
    assert len(detections[0].source_ips) == 5


def test_events_outside_time_window_are_ignored():
    old = make(4, start=T0 - timedelta(minutes=10), prefix="old")
    new = make(1, start=T0, prefix="new")
    assert evaluate(new[0], old + new, CFG) == []


# ---- Rule 2 ----
def test_same_ip_attack_pattern():
    events = []
    for i in range(10):  # 10 failures from one IP spread over 2 accounts
        events.append(Ev(f"e{i}", ["alice", "bob"][i % 2], "203.0.113.9", T0 + timedelta(seconds=i), "FAILED"))
    assert RULE_IP in types(evaluate(events[-1], events, CFG))


def test_same_ip_below_threshold_not_detected():
    events = make(9, username="alice")
    assert RULE_IP not in types(evaluate(events[-1], events, CFG))


# ---- Rule 3 ----
def test_multiple_account_attack_pattern():
    events = [
        Ev(f"e{i}", user, "203.0.113.77", T0 + timedelta(seconds=i), "FAILED")
        for i, user in enumerate(["alice", "bob", "charlie"])
    ]
    detections = evaluate(events[-1], events, CFG)
    assert types(detections) == {RULE_MULTI_ACCOUNT}
    assert detections[0].target_accounts == ["alice", "bob", "charlie"]


def test_two_accounts_is_not_multi_account():
    events = make(1, username="alice") + make(1, username="bob", prefix="b")
    assert evaluate(events[-1], events, CFG) == []


# ---- Rule 4 ----
def test_success_after_failures_detected():
    fails = make(3, username="bob", ip="198.51.100.23")
    ok = make(1, username="bob", ip="198.51.100.23", status="SUCCESS",
              start=T0 + timedelta(seconds=10), prefix="s")
    detections = evaluate(ok[0], fails + ok, CFG)
    assert types(detections) == {RULE_SUCCESS_AFTER_FAIL}
    assert detections[0].success_after_failures is True


def test_success_from_other_ip_is_not_rule4():
    fails = make(3, username="bob", ip="198.51.100.23")
    ok = make(1, username="bob", ip="10.0.0.5", status="SUCCESS",
              start=T0 + timedelta(seconds=10), prefix="s")
    assert evaluate(ok[0], fails + ok, CFG) == []


# ---- risk scoring ----
def test_severity_boundaries():
    assert [severity_for(s) for s in (0, 39, 40, 59, 60, 79, 80, 100)] == [
        "LOW", "LOW", "MEDIUM", "MEDIUM", "HIGH", "HIGH", "CRITICAL", "CRITICAL",
    ]


def test_risk_score_formula_rule1_fast_burst():
    events = make(5, step_s=2)  # 8 seconds total -> fast burst
    d = next(d for d in evaluate(events[-1], events, CFG) if d.detection_type == RULE_USERNAME)
    risk = calculate_risk(d, CFG)
    # 20 base + 5*4 failures + 0 accounts + 0 success + 10 burst = 50
    assert risk.breakdown == {
        "base": 20, "failed_attempts": 20, "extra_accounts": 0,
        "success_after_failures": 0, "fast_burst": 10,
    }
    assert (risk.score, risk.severity) == (50, "MEDIUM")


def test_risk_score_slow_attack_has_no_burst_bonus():
    events = make(5, step_s=20)  # 80 seconds, still inside the 2-minute window
    d = next(d for d in evaluate(events[-1], events, CFG) if d.detection_type == RULE_USERNAME)
    assert calculate_risk(d, CFG).score == 40


def test_risk_score_success_after_failures_is_high():
    fails = make(3, username="bob", ip="198.51.100.23")
    ok = make(1, username="bob", ip="198.51.100.23", status="SUCCESS",
              start=T0 + timedelta(seconds=10), prefix="s")
    d = evaluate(ok[0], fails + ok, CFG)[0]
    risk = calculate_risk(d, CFG)
    # 30 base + 3*4 + 0 + 25 success + 10 burst = 77
    assert (risk.score, risk.severity) == (77, "HIGH")


def test_risk_score_is_capped_at_100():
    events = [
        Ev(f"e{i}", f"user{i}", "203.0.113.1", T0 + timedelta(seconds=i), "FAILED") for i in range(20)
    ]
    for d, risk in analyze(events[-1], events, CFG):
        assert risk.score <= 100
    assert any(risk.severity == "CRITICAL" for _, risk in analyze(events[-1], events, CFG))


# ---- incident fields ----
def test_incident_fields_new_and_merge():
    events = make(5)
    d, risk = next((d, r) for d, r in analyze(events[-1], events, CFG) if d.detection_type == RULE_USERNAME)
    fields = incident_fields(d, risk)
    assert fields["event_count"] == 5 and fields["severity"] == "MEDIUM"

    class Existing:  # behaves like the stored incident row
        pass

    existing = Existing()
    for key, value in fields.items():
        setattr(existing, key, value)

    more = events + make(2, start=T0 + timedelta(seconds=12), prefix="m")
    d2, risk2 = next((d, r) for d, r in analyze(more[-1], more, CFG) if d.detection_type == RULE_USERNAME)
    merged = incident_fields(d2, risk2, existing)
    assert merged["event_count"] == 7          # only the 2 new events are added
    assert merged["failed_attempts"] == 7
    assert merged["risk_score"] >= fields["risk_score"]
