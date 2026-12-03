"""Glue between rules, risk scoring and incident fields.

Still pure Python: the database layer (services/) only stores what this
module computes.
"""
from app.config import DetectionConfig
from app.detection.risk import RiskResult, calculate_risk, severity_for
from app.detection.rules import Detection, evaluate

MAX_STORED_EVENT_IDS = 200


def analyze(new_event, recent_events, cfg: DetectionConfig) -> list[tuple[Detection, RiskResult]]:
    """Evaluate all rules and score every detection."""
    return [(d, calculate_risk(d, cfg)) for d in evaluate(new_event, recent_events, cfg)]


def incident_fields(detection: Detection, risk: RiskResult, existing=None) -> dict:
    """Return the column values for a new incident, or for updating an open
    incident that has the same dedup key (so one ongoing attack = one incident)."""
    new_ids = [e.event_id for e in detection.related_events]

    if existing is None:
        return {
            "detection_type": detection.detection_type,
            "dedup_key": detection.dedup_key,
            "source_ip": ", ".join(detection.source_ips)[:255],
            "target_accounts": list(detection.target_accounts),
            "related_event_ids": new_ids[-MAX_STORED_EVENT_IDS:],
            "event_count": len(new_ids),
            "failed_attempts": detection.failed_attempts,
            "risk_score": risk.score,
            "severity": risk.severity,
            "risk_breakdown": risk.breakdown,
            "reason": detection.reason,
        }

    old_ids = list(existing.related_event_ids or [])
    added = [i for i in new_ids if i not in set(old_ids)]
    old_ips = [ip.strip() for ip in (existing.source_ip or "").split(",") if ip.strip()]
    keep_new_risk = risk.score >= existing.risk_score
    score = max(risk.score, existing.risk_score)
    return {
        "source_ip": ", ".join(sorted(set(old_ips) | set(detection.source_ips)))[:255],
        "target_accounts": sorted(set(existing.target_accounts or []) | set(detection.target_accounts)),
        "related_event_ids": (old_ids + added)[-MAX_STORED_EVENT_IDS:],
        "event_count": existing.event_count + len(added),
        "failed_attempts": max(existing.failed_attempts, detection.failed_attempts),
        "risk_score": score,
        "severity": severity_for(score),
        "risk_breakdown": risk.breakdown if keep_new_risk else existing.risk_breakdown,
        "reason": detection.reason,
    }
