"""Login activity chart: failed vs successful logins per minute for the
last 15 minutes, computed from the database.

GET /dashboard/activity-chart
Returns a list of minute-bucket objects ready for the SVG chart in the frontend.
"""
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import require_admin
from app.models import AuthenticationEvent

router = APIRouter(tags=["dashboard"])

_WINDOW_MINUTES = 15


@router.get("/dashboard/activity-chart", dependencies=[Depends(require_admin)])
def activity_chart(db: Session = Depends(get_db)):
    """Return per-minute login counts (last 15 minutes) for the chart."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    # Floor to the start of the current minute so the current minute is always
    # the last bucket and all events recorded this minute fall into it.
    now_minute = now.replace(second=0, microsecond=0)
    window_start = now_minute - timedelta(minutes=_WINDOW_MINUTES - 1)

    events = db.scalars(
        select(AuthenticationEvent).where(
            AuthenticationEvent.timestamp >= window_start - timedelta(seconds=1)
        )
    ).all()

    # Build a bucket per minute: label, failed, success
    buckets: dict[str, dict] = {}
    for i in range(_WINDOW_MINUTES):
        t = window_start + timedelta(minutes=i)
        label = t.strftime("%H:%M")
        buckets[label] = {"label": label, "failed": 0, "success": 0}

    for ev in events:
        label = ev.timestamp.strftime("%H:%M")
        if label not in buckets:
            continue
        if ev.authentication_status == "FAILED":
            buckets[label]["failed"] += 1
        else:
            buckets[label]["success"] += 1

    return list(buckets.values())
