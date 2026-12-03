"""Admin session endpoints: POST /admin/login.

The session token is returned in the response body (as JSON) so the
React app can store it in memory — no cookies, no localStorage.
"""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.services.admin_auth import create_token, verify_admin

router = APIRouter(prefix="/admin", tags=["admin"])


class AdminLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: str = Field(min_length=1, max_length=128)


class AdminLoginResponse(BaseModel):
    token: str


@router.post("/login", response_model=AdminLoginResponse)
def admin_login(payload: AdminLoginRequest):
    if not verify_admin(payload.password):
        raise HTTPException(status_code=401, detail="Invalid admin password")
    try:
        token = create_token("admin")
    except ValueError:
        # SECRET_KEY is not configured — log already emitted by admin_auth
        raise HTTPException(status_code=503, detail="Admin login is not configured on this server")
    return AdminLoginResponse(token=token)
