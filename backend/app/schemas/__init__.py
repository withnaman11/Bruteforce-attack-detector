"""Pydantic schemas: request validation and response shapes."""
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    PlainSerializer,
    field_validator,
)

AuthStatus = Literal["SUCCESS", "FAILED"]
IncidentStatus = Literal["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]
Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]

USERNAME_PATTERN = r"^[A-Za-z0-9._@-]+$"
Username = Annotated[str, Field(min_length=1, max_length=64, pattern=USERNAME_PATTERN)]


def _iso_utc(value: datetime) -> str:
    """Datetimes are stored as naive UTC; always send them with a timezone."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


UTCDateTime = Annotated[datetime, PlainSerializer(_iso_utc, return_type=str)]


# ---------- requests ----------
class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: Username
    password: str = Field(min_length=1, max_length=128)
    # Only honoured when DEMO_MODE=true; lets the safe simulator pretend to be
    # a different client so IP-based rules can be demonstrated locally.
    simulated_ip: IPvAnyAddress | None = None


class EventCreate(BaseModel):
    """An authentication event. There is deliberately no password field and
    unknown fields are rejected, so a password can never be stored by mistake."""

    model_config = ConfigDict(extra="forbid")

    username: Username
    source_ip: IPvAnyAddress
    authentication_status: AuthStatus
    timestamp: datetime | None = None
    user_agent: str | None = Field(default=None, max_length=256)

    @field_validator("timestamp")
    @classmethod
    def normalise_timestamp(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is not None:
            value = value.astimezone(timezone.utc).replace(tzinfo=None)
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        if value > now + timedelta(minutes=5):
            raise ValueError("timestamp cannot be in the future")
        return value


class IncidentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: IncidentStatus


# ---------- responses ----------
class LoginResponse(BaseModel):
    success: bool
    username: str
    message: str


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    event_id: str
    username: str
    source_ip: str
    timestamp: UTCDateTime
    authentication_status: AuthStatus
    user_agent: str | None = None


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    incident_id: int
    detection_type: str
    source_ip: str
    target_accounts: list[str]
    event_count: int
    failed_attempts: int
    risk_score: int
    severity: Severity
    reason: str
    status: IncidentStatus
    created_at: UTCDateTime
    updated_at: UTCDateTime


class IncidentDetail(IncidentOut):
    risk_breakdown: dict
    related_events: list[EventOut] = []


class DashboardSummary(BaseModel):
    total_attempts: int
    failed_attempts: int
    successful_attempts: int
    total_incidents: int
    open_incidents: int
    high_risk_incidents: int
