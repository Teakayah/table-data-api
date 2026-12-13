"""Liveness and readiness endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Request, Response, status
from pydantic import BaseModel

from src.store import utc_iso

router = APIRouter(tags=["Health"])


class HealthResponse(BaseModel):
    status: str
    service: str
    environment: str
    checked_at: str
    store_ok: bool


@router.get("/health/live", response_model=HealthResponse, summary="Liveness probe", openapi_extra={"security": []})
async def liveness(request: Request) -> HealthResponse:
    settings = request.app.state.settings
    return HealthResponse(
        status="ok",
        service=settings.service_name,
        environment=settings.environment,
        checked_at=utc_iso(),
        store_ok=True,
    )


@router.get("/health/ready", response_model=HealthResponse, summary="Readiness probe", openapi_extra={"security": []})
async def readiness(request: Request, response: Response) -> HealthResponse:
    settings = request.app.state.settings
    store = request.app.state.store
    try:
        store_ok = store.ping()
    except Exception:
        store_ok = False

    if not store_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return HealthResponse(
        status="ready" if store_ok else "unavailable",
        service=settings.service_name,
        environment=settings.environment,
        checked_at=utc_iso(),
        store_ok=store_ok,
    )
