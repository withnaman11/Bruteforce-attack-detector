"""SQLAlchemy models: exactly two tables."""
import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def utcnow() -> datetime:
    """Naive UTC datetime (SQLite has no timezone support)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class AuthenticationEvent(Base):
    __tablename__ = "authentication_events"

    event_id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    username: Mapped[str] = mapped_column(String(64), index=True)
    source_ip: Mapped[str] = mapped_column(String(45), index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, index=True, default=utcnow)
    authentication_status: Mapped[str] = mapped_column(String(10))  # SUCCESS | FAILED
    user_agent: Mapped[str | None] = mapped_column(String(256), nullable=True)


class SecurityIncident(Base):
    __tablename__ = "security_incidents"

    incident_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    detection_type: Mapped[str] = mapped_column(String(40), index=True)
    dedup_key: Mapped[str] = mapped_column(String(160), index=True)
    source_ip: Mapped[str] = mapped_column(String(255))
    target_accounts: Mapped[list] = mapped_column(JSON, default=list)
    related_event_ids: Mapped[list] = mapped_column(JSON, default=list)
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    severity: Mapped[str] = mapped_column(String(10))
    risk_breakdown: Mapped[dict] = mapped_column(JSON, default=dict)
    reason: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), default="OPEN", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
