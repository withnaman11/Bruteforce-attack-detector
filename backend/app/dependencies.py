"""FastAPI dependency for admin-protected endpoints.

Usage:
    from app.dependencies import require_admin
    ...
    @router.get("/protected", dependencies=[Depends(require_admin)])
    def handler(...):
        ...
"""
from fastapi import Header, HTTPException

from app.services.admin_auth import verify_token


def require_admin(authorization: str | None = Header(default=None)) -> None:
    """Raise 401 unless the request carries a valid admin Bearer token."""
    scheme = ""
    token = ""
    if authorization:
        parts = authorization.split(" ", 1)
        if len(parts) == 2:
            scheme, token = parts[0], parts[1]
    if scheme.lower() != "bearer" or not verify_token(token):
        raise HTTPException(status_code=401, detail="Admin authentication required")
