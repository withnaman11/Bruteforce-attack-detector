"""Admin authentication service.

One admin user. The password hash and secret key come from environment
variables. The session token is a plain HMAC-SHA256 hex digest so it
requires no extra libraries and is easy to explain.

Token format:  <timestamp_int>.<hmac_hex>
  - timestamp_int  = Unix seconds of issue (UTC)
  - hmac_hex       = HMAC-SHA256(secret_key, f"{username}:{timestamp_int}")

The token is valid for ADMIN_SESSION_SECONDS (default 8 hours).

Required environment variables (admin login will be disabled if unset):
  SECRET_KEY           — HMAC signing key (any long random string)
  ADMIN_PASSWORD_HASH  — PBKDF2-SHA256 hex digest of the admin password
  ADMIN_SALT           — salt used when hashing the admin password
"""
import hashlib
import hmac
import logging
import os
import time

from app.config import settings

logger = logging.getLogger("bruteforce")

# ---------- password ----------------------------------------------------------------

def _hash_password(password: str, salt: str) -> str:
    """PBKDF2-HMAC-SHA256, 260 000 iterations — same approach as demo_users.py."""
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 260_000)
    return dk.hex()


def verify_admin(password: str) -> bool:
    """Return True if the supplied password matches ADMIN_PASSWORD_HASH / ADMIN_SALT.
    Returns False (never raises) if credentials are not configured.
    """
    stored_hash = settings.admin_password_hash
    salt = settings.admin_salt
    if not stored_hash or not salt:
        return False
    candidate = _hash_password(password, salt)
    return hmac.compare_digest(candidate, stored_hash)


# ---------- token -------------------------------------------------------------------

_SESSION_SECONDS = int(os.getenv("ADMIN_SESSION_SECONDS", str(8 * 3600)))
_ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")


def _sign(username: str, ts: int) -> str:
    key = settings.secret_key
    if not key:
        # Refuse to sign with an empty key — tokens would be trivially forgeable.
        logger.warning("SECRET_KEY is not set; admin login is disabled")
        raise ValueError("SECRET_KEY is not configured")
    msg = f"{username}:{ts}".encode()
    return hmac.new(key.encode(), msg, hashlib.sha256).hexdigest()


def create_token(username: str) -> str:
    ts = int(time.time())
    return f"{ts}.{_sign(username, ts)}"


def verify_token(token: str | None) -> bool:
    """Return True if the token is well-formed, unmodified and not expired."""
    if not token:
        return False
    parts = token.split(".", 1)
    if len(parts) != 2:
        return False
    ts_str, sig = parts
    try:
        ts = int(ts_str)
    except ValueError:
        return False
    if int(time.time()) - ts > _SESSION_SECONDS:
        return False
    expected = _sign(_ADMIN_USERNAME, ts)
    return hmac.compare_digest(sig, expected)
