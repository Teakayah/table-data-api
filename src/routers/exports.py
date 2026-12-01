"""Asynchronous full-result export API endpoints."""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Header, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field

from src.auth import CallerIdentity, require_data_caller
from src.warehouse import FilterCondition

router = APIRouter(prefix="/api/v1/exports", tags=["Exports"])


class ExportCreateRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    catalog: str = Field(..., min_length=1, max_length=128)
    schema_name: str = Field(..., alias="schema", min_length=1, max_length=128)
    table: str = Field(..., min_length=1, max_length=128)
    columns: list[str] | None = None
    filters: list[FilterCondition] = Field(default_factory=list, max_length=25)
    format: Literal["jsonl", "csv"] = "jsonl"


class ExportJobResponse(BaseModel):
    job_id: str
    status: str
    format: str
    dataset_id: str
    row_count: int
    byte_count: int
    status_url: str
    download_url: str
    created_at: str
    started_at: str | None = None
    completed_at: str | None = None
    expires_at: str | None = None
    error_code: str | None = None
    error_message: str | None = None


def _get_correlation_id(request: Request) -> str:
    return getattr(request.state, "correlation_id", None) or request.headers.get("X-Correlation-ID") or str(uuid.uuid4())


@router.post(
    "",
    response_model=ExportJobResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Create an asynchronous full-result export job",
)
async def create_export(
    body: ExportCreateRequest,
    request: Request,
    response: Response,
    caller: CallerIdentity = Depends(require_data_caller),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> ExportJobResponse:
    export_service = request.app.state.export_service
    correlation_id = _get_correlation_id(request)
    payload, replayed = await export_service.create_export_job(
        caller=caller,
        catalog=body.catalog,
        schema=body.schema_name,
        table=body.table,
        columns=body.columns,
        filters=body.filters,
        export_format=body.format,
        correlation_id=correlation_id,
        idempotency_key=idempotency_key,
    )
    if replayed:
        response.headers["X-Idempotency-Replayed"] = "true"
    return ExportJobResponse(**payload)


@router.get(
    "/{job_id}",
    response_model=ExportJobResponse,
    summary="Poll export job status (re-verifies ownership and UC grant)",
)
async def get_export_status(
    job_id: str,
    request: Request,
    caller: CallerIdentity = Depends(require_data_caller),
) -> ExportJobResponse:
    export_service = request.app.state.export_service
    payload = await export_service.get_status(caller, job_id)
    return ExportJobResponse(**payload)


@router.get(
    "/{job_id}/download",
    summary="Download completed export artifact (re-verifies ownership, policy, and UC grant)",
)
async def download_export(
    job_id: str,
    request: Request,
    caller: CallerIdentity = Depends(require_data_caller),
) -> Response:
    export_service = request.app.state.export_service
    correlation_id = _get_correlation_id(request)
    _, data, media_type, filename = await export_service.get_download_payload(
        caller,
        job_id,
        correlation_id=correlation_id,
    )
    return Response(
        content=data,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post(
    "/{job_id}/cancel",
    response_model=ExportJobResponse,
    summary="Cancel an export job owned by the caller",
)
async def cancel_export(
    job_id: str,
    request: Request,
    caller: CallerIdentity = Depends(require_data_caller),
) -> ExportJobResponse:
    export_service = request.app.state.export_service
    correlation_id = _get_correlation_id(request)
    payload = await export_service.cancel_job(caller, job_id, correlation_id=correlation_id)
    return ExportJobResponse(**payload)
