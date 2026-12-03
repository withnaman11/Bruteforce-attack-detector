import hashlib
import os
import sys
import tempfile
from pathlib import Path

# Use a throwaway SQLite file and fixed thresholds BEFORE the app is imported.
_TMP_DB = Path(tempfile.mkdtemp()) / "test.db"
os.environ["DATABASE_URL"] = f"sqlite:///{_TMP_DB}"
os.environ["DEMO_MODE"] = "true"
os.environ["EVENT_INGEST_KEY"] = ""
os.environ["TIME_WINDOW_MINUTES"] = "2"
os.environ["MAX_FAILED_PER_USER"] = "5"
os.environ["MAX_FAILED_PER_IP"] = "10"
os.environ["MAX_ACCOUNTS_PER_IP"] = "3"
os.environ["SUCCESS_AFTER_FAILURES"] = "3"
os.environ["FAST_BURST_SECONDS"] = "30"

# Admin credentials for tests
_TEST_ADMIN_PASS = "test-admin-pass"
_TEST_ADMIN_SALT = "test-salt"
_TEST_SECRET = "test-secret-key"
_TEST_HASH = hashlib.pbkdf2_hmac(
    "sha256", _TEST_ADMIN_PASS.encode(), _TEST_ADMIN_SALT.encode(), 260_000
).hex()
os.environ["SECRET_KEY"] = _TEST_SECRET
os.environ["ADMIN_PASSWORD_HASH"] = _TEST_HASH
os.environ["ADMIN_SALT"] = _TEST_ADMIN_SALT

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # backend/

import pytest  # noqa: E402


def _get_admin_token(test_client):
    """Log in as the test admin and return a Bearer token string."""
    resp = test_client.post("/admin/login", json={"password": _TEST_ADMIN_PASS})
    assert resp.status_code == 200, f"admin login failed: {resp.text}"
    return resp.json()["token"]


@pytest.fixture()
def client():
    """FastAPI test client with a clean database for every test.
    All requests include a valid admin Bearer token so protected routes work.
    """
    from fastapi.testclient import TestClient

    from app.database import Base, engine
    from app.main import app

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with TestClient(app) as raw_client:
        token = _get_admin_token(raw_client)

        class AuthedClient:
            """Thin wrapper that injects Authorization: Bearer <token> on every request."""

            def __init__(self, inner, auth_header):
                self._inner = inner
                self._auth = auth_header

            def _headers(self, extra=None):
                h = {"Authorization": self._auth}
                if extra:
                    h.update(extra)
                return h

            def get(self, path, **kw):
                kw.setdefault("headers", {}).update({"Authorization": self._auth})
                return self._inner.get(path, **kw)

            def post(self, path, **kw):
                kw.setdefault("headers", {}).update({"Authorization": self._auth})
                return self._inner.post(path, **kw)

            def patch(self, path, **kw):
                kw.setdefault("headers", {}).update({"Authorization": self._auth})
                return self._inner.patch(path, **kw)

            def websocket_connect(self, path, **kw):
                return self._inner.websocket_connect(path, **kw)

        yield AuthedClient(raw_client, f"Bearer {token}")
