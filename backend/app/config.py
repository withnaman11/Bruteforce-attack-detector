"""Application configuration.

All values come from environment variables (optionally loaded from a `.env`
file in the project root). Nothing secret is hard-coded here.
"""
import os
from dataclasses import dataclass, field
from pathlib import Path

try:  # python-dotenv is optional; environment variables work without it
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parents[2] / ".env")
except ImportError:  # pragma: no cover
    pass


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def _list(name: str, default: str) -> list[str]:
    return [item.strip() for item in os.getenv(name, default).split(",") if item.strip()]


@dataclass
class DetectionConfig:
    """Thresholds for the rule-based detection engine (all configurable)."""

    time_window_minutes: int = 2      # sliding window used by every rule
    max_failed_per_user: int = 5      # Rule 1: failed attempts on one account
    max_failed_per_ip: int = 10       # Rule 2: failed attempts from one IP
    max_accounts_per_ip: int = 3      # Rule 3: distinct accounts tried from one IP
    success_after_failures: int = 3   # Rule 4: failures before a success
    fast_burst_seconds: int = 30      # risk bonus if failures happen this fast


@dataclass
class Settings:
    database_url: str = "sqlite:///./bruteforce.db"
    cors_origins: list[str] = field(default_factory=list)
    demo_mode: bool = True            # allows the simulator to set a source IP
    event_ingest_key: str = ""        # optional X-API-Key for POST /events
    detection: DetectionConfig = field(default_factory=DetectionConfig)
    # Admin auth
    secret_key: str = ""              # HMAC signing key — must be set via SECRET_KEY env var
    admin_password_hash: str = ""     # PBKDF2-SHA256 hex digest of the admin password
    admin_salt: str = ""              # salt used when hashing the admin password


def load_settings() -> Settings:
    return Settings(
        database_url=os.getenv("DATABASE_URL", "sqlite:///./bruteforce.db"),
        cors_origins=_list("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"),
        demo_mode=_bool("DEMO_MODE", True),
        event_ingest_key=os.getenv("EVENT_INGEST_KEY", ""),
        secret_key=os.getenv("SECRET_KEY", ""),
        admin_password_hash=os.getenv("ADMIN_PASSWORD_HASH", ""),
        admin_salt=os.getenv("ADMIN_SALT", ""),
        detection=DetectionConfig(
            time_window_minutes=_int("TIME_WINDOW_MINUTES", 2),
            max_failed_per_user=_int("MAX_FAILED_PER_USER", 5),
            max_failed_per_ip=_int("MAX_FAILED_PER_IP", 10),
            max_accounts_per_ip=_int("MAX_ACCOUNTS_PER_IP", 3),
            success_after_failures=_int("SUCCESS_AFTER_FAILURES", 3),
            fast_burst_seconds=_int("FAST_BURST_SECONDS", 30),
        ),
    )


settings = load_settings()
