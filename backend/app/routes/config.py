"""Read-only configuration endpoint for the dashboard settings panel."""
from fastapi import APIRouter, Depends

from app.config import settings
from app.dependencies import require_admin

router = APIRouter(prefix="/config", tags=["config"])


@router.get("/thresholds", dependencies=[Depends(require_admin)])
def get_thresholds():
    """Return current detection thresholds and the risk formula constants.
    Read-only: thresholds are set via environment variables at startup.
    """
    d = settings.detection
    return {
        "time_window_minutes": d.time_window_minutes,
        "max_failed_per_user": d.max_failed_per_user,
        "max_failed_per_ip": d.max_failed_per_ip,
        "max_accounts_per_ip": d.max_accounts_per_ip,
        "success_after_failures": d.success_after_failures,
        "fast_burst_seconds": d.fast_burst_seconds,
        "risk_formula": {
            "base_points": {
                "REPEATED_FAILED_USERNAME": 20,
                "REPEATED_FAILED_IP": 20,
                "MULTI_ACCOUNT_FROM_IP": 25,
                "SUCCESS_AFTER_FAILURES": 30,
            },
            "points_per_failed_attempt": 4,
            "points_per_extra_account": 8,
            "success_after_failures_bonus": 25,
            "fast_burst_bonus": 10,
            "max_score": 100,
            "severity_bands": {
                "LOW": "0–39",
                "MEDIUM": "40–59",
                "HIGH": "60–79",
                "CRITICAL": "80–100",
            },
        },
    }
