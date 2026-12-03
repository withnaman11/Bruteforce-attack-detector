"""Event ingestion pipeline: store -> analyse -> create/update incidents.

Every authentication event (from POST /login or POST /events) goes through
`record_event`, so normal logins, the demo simulator and external apps all
use the same pipeline.
"""
import uuid
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import DetectionConfig
from app.detection.engine import analyze, incident_fields
from app.models import AuthenticationEvent, SecurityIncident, utcnow
from app.schemas import EventCreate

ACTIVE_STATUSES = ("OPEN", "INVESTIGATING")


def record_event(db: Session, data: EventCreate, cfg: DetectionConfig):
    """Store one event, run detection, and return (event, incident_results).

    incident_results is a list of dicts: {"incident", "created", "escalated"}.
    """
    event = AuthenticationEvent(
        event_id=str(uuid.uuid4()),
        username=data.username,
        source_ip=str(data.source_ip),
        timestamp=data.timestamp or utcnow(),
        authentication_status=data.authentication_status,
        user_agent=data.user_agent,
    )
    db.add(event)
    db.flush()

    window_start = event.timestamp - timedelta(minutes=cfg.time_window_minutes)
    recent = db.scalars(
        select(AuthenticationEvent).where(
            AuthenticationEvent.timestamp >= window_start,
            AuthenticationEvent.timestamp <= event.timestamp,
        )
    ).all()

    results = []
    for detection, risk in analyze(event, recent, cfg):
        results.append(_upsert_incident(db, detection, risk, cfg))

    db.commit()
    return event, results


def _upsert_incident(db: Session, detection, risk, cfg: DetectionConfig) -> dict:
    """Merge into an active incident with the same key (seen within the
    window), otherwise create a new one."""
    now = utcnow()
    existing = db.scalars(
        select(SecurityIncident)
        .where(
            SecurityIncident.dedup_key == detection.dedup_key,
            SecurityIncident.status.in_(ACTIVE_STATUSES),
            SecurityIncident.updated_at >= now - timedelta(minutes=cfg.time_window_minutes),
        )
        .order_by(SecurityIncident.incident_id.desc())
        .limit(1)
    ).first()

    if existing is None:
        incident = SecurityIncident(
            **incident_fields(detection, risk), status="OPEN", created_at=now, updated_at=now
        )
        db.add(incident)
        db.flush()
        return {"incident": incident, "created": True, "escalated": False}

    old_severity = existing.severity
    for key, value in incident_fields(detection, risk, existing).items():
        setattr(existing, key, value)
    existing.updated_at = now
    db.flush()
    return {
        "incident": existing,
        "created": False,
        "escalated": existing.severity != old_severity,
    }


def list_events(db: Session, limit: int = 100, status: str | None = None):
    query = select(AuthenticationEvent).order_by(AuthenticationEvent.timestamp.desc())
    if status:
        query = query.where(AuthenticationEvent.authentication_status == status)
    return db.scalars(query.limit(limit)).all()


def dashboard_summary(db: Session) -> dict:
    def count(model, *conditions):
        return db.scalar(select(func.count()).select_from(model).where(*conditions)) or 0

    return {
        "total_attempts": count(AuthenticationEvent),
        "failed_attempts": count(AuthenticationEvent, AuthenticationEvent.authentication_status == "FAILED"),
        "successful_attempts": count(AuthenticationEvent, AuthenticationEvent.authentication_status == "SUCCESS"),
        "total_incidents": count(SecurityIncident),
        "open_incidents": count(SecurityIncident, SecurityIncident.status.in_(ACTIVE_STATUSES)),
        "high_risk_incidents": count(SecurityIncident, SecurityIncident.severity.in_(("HIGH", "CRITICAL"))),
    }
