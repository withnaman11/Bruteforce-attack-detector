"""DEMO_MODE-only endpoint to wipe both tables cleanly between demo runs.

POST /demo/reset  — clears authentication_events and security_incidents.
Only available when DEMO_MODE=true.  Returns a 404 when DEMO_MODE=false so
it disappears cleanly in any real deployment.
"""
from fastapi import APIRouter, HTTPException
from sqlalchemy import delete

from app.config import settings
from app.database import SessionLocal
from app.models import AuthenticationEvent, SecurityIncident

router = APIRouter(prefix="/demo", tags=["demo"])


@router.post("/reset", status_code=200)
def demo_reset():
    """Delete all events and incidents. DEMO_MODE=true required."""
    if not settings.demo_mode:
        raise HTTPException(status_code=404, detail="Not found")
    with SessionLocal() as db:
        db.execute(delete(SecurityIncident))
        db.execute(delete(AuthenticationEvent))
        db.commit()
    return {"reset": True}
