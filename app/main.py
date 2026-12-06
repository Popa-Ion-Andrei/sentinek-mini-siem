"""FastAPI application entrypoint for Sentinel Mini-SIEM."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.config import STATIC_DIR, settings
from app.database import init_db
from app.routers.analytics_router import router as analytics_router
from app.routers.auth_router import router as auth_router
from app.routers.events_router import router as events_router
from app.routers.guide_router import router as guide_router
from app.routers.incidents_router import router as incidents_router
from app.routers.rules_router import router as rules_router
from app.routers.simulator_router import router as simulator_router
from app.routers.triage_router import router as triage_router


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize database schema and seed default users/rules on startup."""
    init_db()
    yield


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description=(
        "Sentinel Mini-SIEM — Modular cybersecurity telemetry ingestion, normalization, "
        "detection, and incident response platform."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

app.include_router(auth_router)
app.include_router(events_router)
app.include_router(simulator_router)
app.include_router(triage_router)
app.include_router(rules_router)
app.include_router(incidents_router)
app.include_router(analytics_router)
app.include_router(guide_router)


@app.get("/", include_in_schema=False)
def serve_frontend() -> Response:
    """Serve the Sentinel Mini-SIEM single-page web dashboard."""
    index_path = STATIC_DIR / "index.html"
    if index_path.exists():
        return FileResponse(index_path)
    return Response(
        content="Sentinel Mini-SIEM API running. Visit /docs for Swagger UI.",
        media_type="text/plain",
    )


@app.get("/api/status", tags=["System"])
def api_status() -> dict[str, str]:
    """API status summary for Sentinel Mini-SIEM."""
    return {
        "name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "phase": "Phase 3 - Role-Based SOC Console & Employee Triage Portal",
        "docs": "/docs",
        "health": "/health",
    }


@app.get("/health", tags=["System"])
def health_check() -> dict[str, str]:
    """Liveness endpoint."""
    return {"status": "ok"}


@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> Response:
    """Return empty 204 so browser favicon requests do not log 404 errors."""
    return Response(status_code=204)
