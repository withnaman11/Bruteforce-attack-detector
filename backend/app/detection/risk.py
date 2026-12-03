"""Transparent risk scoring (0-100).

    score = base points for the rule
          + 4 points per failed attempt
          + 8 points per additional targeted account (beyond the first)
          + 25 points if a login SUCCEEDED after the failures
          + 10 points if the failures happened in a fast burst
    capped at 100.

    Severity:  0-39 LOW | 40-59 MEDIUM | 60-79 HIGH | 80-100 CRITICAL
"""
from dataclasses import dataclass

from app.config import DetectionConfig
from app.detection.rules import (
    FAILED,
    RULE_IP,
    RULE_MULTI_ACCOUNT,
    RULE_SUCCESS_AFTER_FAIL,
    RULE_USERNAME,
    Detection,
)

BASE_POINTS = {
    RULE_USERNAME: 20,
    RULE_IP: 20,
    RULE_MULTI_ACCOUNT: 25,
    RULE_SUCCESS_AFTER_FAIL: 30,
}
POINTS_PER_FAILED_ATTEMPT = 4
POINTS_PER_EXTRA_ACCOUNT = 8
SUCCESS_AFTER_FAILURES_BONUS = 25
FAST_BURST_BONUS = 10
MAX_SCORE = 100


@dataclass
class RiskResult:
    score: int
    severity: str
    breakdown: dict


def severity_for(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def is_fast_burst(detection: Detection, cfg: DetectionConfig) -> bool:
    times = [e.timestamp for e in detection.related_events if e.authentication_status == FAILED]
    if len(times) < 2:
        return False
    return (max(times) - min(times)).total_seconds() <= cfg.fast_burst_seconds


def calculate_risk(detection: Detection, cfg: DetectionConfig) -> RiskResult:
    breakdown = {
        "base": BASE_POINTS.get(detection.detection_type, 20),
        "failed_attempts": detection.failed_attempts * POINTS_PER_FAILED_ATTEMPT,
        "extra_accounts": max(len(detection.target_accounts) - 1, 0) * POINTS_PER_EXTRA_ACCOUNT,
        "success_after_failures": SUCCESS_AFTER_FAILURES_BONUS if detection.success_after_failures else 0,
        "fast_burst": FAST_BURST_BONUS if is_fast_burst(detection, cfg) else 0,
    }
    score = min(sum(breakdown.values()), MAX_SCORE)
    return RiskResult(score=score, severity=severity_for(score), breakdown=breakdown)
