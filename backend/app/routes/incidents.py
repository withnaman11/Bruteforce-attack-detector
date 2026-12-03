"""Security incident API."""
import csv
import io

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import require_admin
from app.models import AuthenticationEvent, SecurityIncident, utcnow
from app.schemas import EventOut, IncidentDetail, IncidentOut, IncidentStatus, IncidentUpdate, Severity

router = APIRouter(prefix="/incidents", tags=["incidents"], dependencies=[Depends(require_admin)])


def _get_or_404(db: Session, incident_id: int) -> SecurityIncident:
    incident = db.get(SecurityIncident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


def _detail(db: Session, incident: SecurityIncident) -> IncidentDetail:
    ids = incident.related_event_ids or []
    events = []
    if ids:
        events = db.scalars(
            select(AuthenticationEvent)
            .where(AuthenticationEvent.event_id.in_(ids))
            .order_by(AuthenticationEvent.timestamp)
        ).all()
    data = {name: getattr(incident, name) for name in IncidentOut.model_fields}
    data["risk_breakdown"] = incident.risk_breakdown or {}
    data["related_events"] = [EventOut.model_validate(e) for e in events]
    return IncidentDetail.model_validate(data)


@router.get("", response_model=list[IncidentOut])
def list_incidents(
    status: IncidentStatus | None = None,
    severity: Severity | None = None,
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    query = select(SecurityIncident).order_by(SecurityIncident.incident_id.desc())
    if status:
        query = query.where(SecurityIncident.status == status)
    if severity:
        query = query.where(SecurityIncident.severity == severity)
    return db.scalars(query.limit(limit)).all()


@router.get("/export.csv")
def export_incidents_csv(db: Session = Depends(get_db)):
    """Download all incidents as a CSV file."""
    incidents = db.scalars(
        select(SecurityIncident).order_by(SecurityIncident.incident_id)
    ).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "incident_id", "detection_type", "source_ip", "target_accounts",
        "event_count", "failed_attempts", "risk_score", "severity", "status",
        "reason", "created_at", "updated_at",
    ])
    for inc in incidents:
        writer.writerow([
            inc.incident_id, inc.detection_type, inc.source_ip,
            ";".join(inc.target_accounts or []),
            inc.event_count, inc.failed_attempts, inc.risk_score,
            inc.severity, inc.status, inc.reason,
            inc.created_at.isoformat() if inc.created_at else "",
            inc.updated_at.isoformat() if inc.updated_at else "",
        ])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=incidents.csv"},
    )


@router.get("/{incident_id}", response_model=IncidentDetail)
def get_incident(incident_id: int, db: Session = Depends(get_db)):
    return _detail(db, _get_or_404(db, incident_id))


@router.patch("/{incident_id}", response_model=IncidentDetail)
def update_incident(incident_id: int, payload: IncidentUpdate, db: Session = Depends(get_db)):
    incident = _get_or_404(db, incident_id)
    incident.status = payload.status
    incident.updated_at = utcnow()
    db.commit()
    return _detail(db, incident)
