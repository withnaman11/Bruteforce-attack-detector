"""The 'login application': validates credentials and emits an event for
EVERY attempt (success or failure)."""
import ipaddress

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.config import settings
from app.database import get_db
from app.schemas import EventCreate, LoginRequest, LoginResponse
from app.services.demo_users import verify_credentials
from app.services.event_service import record_event
from app.websocket import publish

router = APIRouter(tags=["authentication"])


def _client_ip(request: Request) -> str:
    host = request.client.host if request.client else ""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:  # e.g. test clients that report a hostname
        return "127.0.0.1"


@router.post("/login", response_model=LoginResponse)
async def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    source_ip = _client_ip(request)
    if payload.simulated_ip is not None:
        if not settings.demo_mode:
            raise HTTPException(status_code=403, detail="Simulated IPs are disabled")
        source_ip = str(payload.simulated_ip)

    # PBKDF2 is deliberately slow; run it in a thread so the server stays responsive.
    success = await run_in_threadpool(verify_credentials, payload.username, payload.password)

    # The password is never stored or logged: only the outcome is recorded.
    event_data = EventCreate(
        username=payload.username,
        source_ip=source_ip,
        authentication_status="SUCCESS" if success else "FAILED",
        user_agent=(request.headers.get("user-agent") or "")[:256] or None,
    )
    event, incidents = record_event(db, event_data, settings.detection)
    await publish(event, incidents)

    if not success:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    return LoginResponse(success=True, username=payload.username, message="Login successful")
