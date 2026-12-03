"""Authentication-event API and dashboard summary."""
import hmac

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.dependencies import require_admin
from app.schemas import AuthStatus, DashboardSummary, EventCreate, EventOut
from app.services.event_service import dashboard_summary, list_events, record_event
from app.websocket import publish

router = APIRouter(tags=["events"])


def _check_ingest_key(x_api_key: str | None) -> None:
    """If EVENT_INGEST_KEY is set, external apps must send it as X-API-Key."""
    expected = settings.event_ingest_key
    if expected and not hmac.compare_digest(x_api_key or "", expected):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


@router.post("/events", response_model=EventOut, status_code=201)
async def create_event(
    payload: EventCreate,
    db: Session = Depends(get_db),
    x_api_key: str | None = Header(default=None),
):
    _check_ingest_key(x_api_key)
    event, incidents = record_event(db, payload, settings.detection)
    await publish(event, incidents)
    return event


@router.get("/events", response_model=list[EventOut], dependencies=[Depends(require_admin)])
def get_events(
    limit: int = Query(100, ge=1, le=500),
    status: AuthStatus | None = None,
    db: Session = Depends(get_db),
):
    return list_events(db, limit=limit, status=status)


@router.get("/events/recent", response_model=list[EventOut], dependencies=[Depends(require_admin)])
def get_recent_events(limit: int = Query(20, ge=1, le=100), db: Session = Depends(get_db)):
    return list_events(db, limit=limit)


@router.get("/dashboard/summary", response_model=DashboardSummary, dependencies=[Depends(require_admin)])
def get_summary(db: Session = Depends(get_db)):
    return dashboard_summary(db)
