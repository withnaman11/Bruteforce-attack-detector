"""FastAPI entry point: `uvicorn app.main:app --reload` (run from backend/)."""
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import settings
from app.database import init_db
from app.routes import admin, auth, chart, config, demo, events, incidents
from app.websocket import manager

logger = logging.getLogger("bruteforce")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()  # creates the SQLite tables automatically
    yield


app = FastAPI(
    title="Real-Time Brute-Force Attack Detection System",
    description="Academic prototype - rule-based brute-force detection.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
    allow_headers=["Content-Type", "X-API-Key", "Authorization"],
)


@app.exception_handler(RequestValidationError)
async def validation_error_handler(_request: Request, exc: RequestValidationError):
    # Default FastAPI errors echo the submitted input (which could include a
    # password). Return only the location and message.
    errors = [{"loc": list(e.get("loc", [])), "msg": e.get("msg", "")} for e in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": errors})


@app.exception_handler(Exception)
async def unhandled_error_handler(_request: Request, exc: Exception):
    logger.exception("Unhandled error: %s", type(exc).__name__)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


app.include_router(admin.router)
app.include_router(auth.router)
app.include_router(chart.router)
app.include_router(config.router)
app.include_router(demo.router)
app.include_router(events.router)
app.include_router(incidents.router)


@app.get("/health", tags=["health"])
def health():
    return {"status": "ok", "demo_mode": settings.demo_mode}


@app.websocket("/ws/alerts")
async def alerts_websocket(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()  # keep the connection open
    except WebSocketDisconnect:
        pass
    finally:
        manager.disconnect(websocket)
