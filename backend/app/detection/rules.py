"""Rule-based brute-force detection.

Pure Python, no database or web framework: every function receives plain
event objects (anything with `event_id`, `username`, `source_ip`,
`timestamp`, `authentication_status`) so the rules are easy to read and test.

The rules are evaluated every time a new event arrives, looking only at the
events inside the sliding time window that ends at the new event.
"""
from dataclasses import dataclass, field
from datetime import timedelta

from app.config import DetectionConfig

FAILED = "FAILED"
SUCCESS = "SUCCESS"

RULE_USERNAME = "REPEATED_FAILED_USERNAME"     # Rule 1
RULE_IP = "REPEATED_FAILED_IP"                 # Rule 2
RULE_MULTI_ACCOUNT = "MULTI_ACCOUNT_FROM_IP"   # Rule 3
RULE_SUCCESS_AFTER_FAIL = "SUCCESS_AFTER_FAILURES"  # Rule 4


@dataclass
class Detection:
    detection_type: str
    dedup_key: str                 # incidents with the same key are merged
    source_ips: list[str]
    target_accounts: list[str]
    related_events: list = field(default_factory=list)
    failed_attempts: int = 0
    success_after_failures: bool = False
    reason: str = ""


def events_in_window(events, new_event, cfg: DetectionConfig):
    start = new_event.timestamp - timedelta(minutes=cfg.time_window_minutes)
    return [e for e in events if start <= e.timestamp <= new_event.timestamp]


def _failed(events):
    return [e for e in events if e.authentication_status == FAILED]


def _distinct(values):
    return sorted(set(values))


def rule_failed_per_username(new_event, window, cfg):
    """Rule 1: many failed attempts against ONE account (from any IP)."""
    if new_event.authentication_status != FAILED:
        return None
    fails = [e for e in _failed(window) if e.username == new_event.username]
    if len(fails) < cfg.max_failed_per_user:
        return None
    return Detection(
        detection_type=RULE_USERNAME,
        dedup_key=f"{RULE_USERNAME}:{new_event.username}",
        source_ips=_distinct(e.source_ip for e in fails),
        target_accounts=[new_event.username],
        related_events=fails,
        failed_attempts=len(fails),
        reason=(
            f"{len(fails)} failed login attempts against account '{new_event.username}' "
            f"within {cfg.time_window_minutes} minute(s) "
            f"(threshold: {cfg.max_failed_per_user})."
        ),
    )


def rule_failed_per_ip(new_event, window, cfg):
    """Rule 2: many failed attempts coming from ONE IP address."""
    if new_event.authentication_status != FAILED:
        return None
    fails = [e for e in _failed(window) if e.source_ip == new_event.source_ip]
    if len(fails) < cfg.max_failed_per_ip:
        return None
    return Detection(
        detection_type=RULE_IP,
        dedup_key=f"{RULE_IP}:{new_event.source_ip}",
        source_ips=[new_event.source_ip],
        target_accounts=_distinct(e.username for e in fails),
        related_events=fails,
        failed_attempts=len(fails),
        reason=(
            f"{len(fails)} failed login attempts from IP {new_event.source_ip} "
            f"within {cfg.time_window_minutes} minute(s) "
            f"(threshold: {cfg.max_failed_per_ip})."
        ),
    )


def rule_multiple_accounts_per_ip(new_event, window, cfg):
    """Rule 3: one IP failing against several DIFFERENT accounts (spraying)."""
    if new_event.authentication_status != FAILED:
        return None
    fails = [e for e in _failed(window) if e.source_ip == new_event.source_ip]
    accounts = _distinct(e.username for e in fails)
    if len(accounts) < cfg.max_accounts_per_ip:
        return None
    return Detection(
        detection_type=RULE_MULTI_ACCOUNT,
        dedup_key=f"{RULE_MULTI_ACCOUNT}:{new_event.source_ip}",
        source_ips=[new_event.source_ip],
        target_accounts=accounts,
        related_events=fails,
        failed_attempts=len(fails),
        reason=(
            f"IP {new_event.source_ip} tried {len(accounts)} different accounts "
            f"within {cfg.time_window_minutes} minute(s) "
            f"(threshold: {cfg.max_accounts_per_ip})."
        ),
    )


def rule_success_after_failures(new_event, window, cfg):
    """Rule 4: a SUCCESS right after several failures for the same IP+account.
    This may mean the attacker finally guessed the password."""
    if new_event.authentication_status != SUCCESS:
        return None
    fails = [
        e
        for e in _failed(window)
        if e.source_ip == new_event.source_ip and e.username == new_event.username
    ]
    if len(fails) < cfg.success_after_failures:
        return None
    return Detection(
        detection_type=RULE_SUCCESS_AFTER_FAIL,
        dedup_key=f"{RULE_SUCCESS_AFTER_FAIL}:{new_event.source_ip}:{new_event.username}",
        source_ips=[new_event.source_ip],
        target_accounts=[new_event.username],
        related_events=fails + [new_event],
        failed_attempts=len(fails),
        success_after_failures=True,
        reason=(
            f"Successful login to '{new_event.username}' from {new_event.source_ip} "
            f"after {len(fails)} failed attempts within {cfg.time_window_minutes} minute(s) "
            f"(threshold: {cfg.success_after_failures}). Account may be compromised."
        ),
    )


ALL_RULES = (
    rule_failed_per_username,
    rule_failed_per_ip,
    rule_multiple_accounts_per_ip,
    rule_success_after_failures,
)


def evaluate(new_event, recent_events, cfg: DetectionConfig) -> list[Detection]:
    """Run every rule against the new event and return what matched."""
    window = events_in_window(recent_events, new_event, cfg)
    if new_event not in window:  # caller may or may not include it
        window.append(new_event)
    results = []
    for rule in ALL_RULES:
        detection = rule(new_event, window, cfg)
        if detection:
            results.append(detection)
    return results
