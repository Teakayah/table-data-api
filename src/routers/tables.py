"""Governed synchronous table query and discovery endpoints."""

from __future__ import annotations

import time
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from src.auth import CallerIdentity, require_data_caller
from src.cursors import (
    CursorPayload,
    compute_query_fingerprint,
    decode_and_verify_cursor,
    encode_cursor,
)
from src.warehouse import FilterCondition

router = APIRouter(prefix="/api/v1", tags=["Tables"])


class DatasetSummary(BaseModel):
    dataset_id: str
    catalog_name: str
    schema_name: str
    table_name: str
    classification: str
    allowed_columns: list[str]
    max_page_size: int
    export_enabled: bool
    description: str


class TableQueryRequest(BaseModel):
    columns: list[str] | None = Field(
        default=None,
        description="Approved column projection list; defaults to all policy-allowed columns.",
    )
    filters: list[FilterCondition] = Field(
        default_factory=list,
        max_length=25,
        description="Typed structured filter AST (parameterized, zero raw SQL).",
    )
    page_size: int = Field(
        default=100,
        ge=1,
        le=1000,
        description="Requested page size, bounded by dataset max_page_size and caller quota.",
    )
    cursor: str | None = Field(
        default=None,
        description="HMAC-SHA256 signed opaque cursor from previous page.",
    )


class TableQueryResponse(BaseModel):
    query_id: str
    table: str
    snapshot_id: str
    columns: list[str]
    rows: list[dict[str, Any]]
    row_count: int
    page_size: int
    next_cursor: str | None = None
    has_more: bool
    masked_columns: list[str] = Field(default_factory=list)
    applied_row_filters: dict[str, list[Any]] = Field(default_factory=dict)


def _get_correlation_id(request: Request) -> str:
    return getattr(request.state, "correlation_id", None) or request.headers.get("X-Correlation-ID") or str(uuid.uuid4())


@router.get("/tables", response_model=list[DatasetSummary], summary="List approved datasets")
async def list_tables(
    request: Request,
    caller: CallerIdentity = Depends(require_data_caller),
) -> list[DatasetSummary]:
    store = request.app.state.store
    approved = store.list_dataset_policies(approval_status="approved")

    if caller.caller_type == "workload":
        workload = store.get_workload_by_app_id(caller.app_id or caller.oid)
        allowed_set = set(workload["allowed_datasets"]) if workload else set()
        if "*" not in allowed_set:
            approved = [p for p in approved if p["dataset_id"] in allowed_set]

    return [
        DatasetSummary(
            dataset_id=p["dataset_id"],
            catalog_name=p["catalog_name"],
            schema_name=p["schema_name"],
            table_name=p["table_name"],
            classification=p["classification"],
            allowed_columns=p["allowed_columns"],
            max_page_size=p["max_page_size"],
            export_enabled=p["export_enabled"],
            description=p["description"],
        )
        for p in approved
    ]


@router.post(
    "/tables/{catalog}/{schema}/{table}/query",
    response_model=TableQueryResponse,
    summary="Query a governed Unity Catalog table with column projection, structured filters, and signed cursor pagination",
)
async def query_table(
    catalog: str,
    schema: str,
    table: str,
    body: TableQueryRequest,
    request: Request,
    caller: CallerIdentity = Depends(require_data_caller),
) -> TableQueryResponse:
    start_ts = time.monotonic()
    settings = request.app.state.settings
    store = request.app.state.store
    governance = request.app.state.governance
    warehouse = request.app.state.warehouse
    obo_adapter = request.app.state.obo_adapter
    correlation_id = _get_correlation_id(request)
    table_full_name = f"{catalog}.{schema}.{table}"

    try:
        filter_cols = [f.column for f in body.filters]
        policy, effective_cols = governance.resolve_and_authorize_dataset(
            caller,
            catalog,
            schema,
            table,
            requested_columns=body.columns,
            filter_columns=filter_cols,
            for_export=False,
        )
        effective_page_size = governance.compute_effective_page_size(body.page_size, policy, caller)
        serialized_filters = [f.model_dump(mode="json") for f in body.filters]
        fingerprint = compute_query_fingerprint(
            table_full_name=table_full_name,
            columns=effective_cols,
            filters=serialized_filters,
            page_size=effective_page_size,
        )

        offset = 0
        snapshot_id: str | None = None
        if body.cursor:
            cursor_payload = decode_and_verify_cursor(
                body.cursor,
                settings.cursor_signing_secret,
                expected_caller_oid=caller.oid,
                expected_table_full_name=table_full_name,
                expected_query_fingerprint=fingerprint,
            )
            offset = cursor_payload.offset
            snapshot_id = cursor_payload.snapshot_id

        scoped_token = await obo_adapter.exchange_for_databricks(caller)
        quotas = store.get_quotas(caller.oid)

        with governance.execution_slot(caller, execution_type="query"):
            result = await warehouse.execute_query(
                caller=caller,
                scoped_token=scoped_token,
                catalog=catalog,
                schema=schema,
                table=table,
                columns=effective_cols,
                filters=body.filters,
                offset=offset,
                limit=effective_page_size,
                timeout_seconds=int(quotas["query_timeout_seconds"]),
                snapshot_id=snapshot_id,
            )

        if result.byte_count > int(quotas["max_bytes_per_query"]):
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="Query response exceeds per-query byte cap; reduce page_size or columns",
            )

        next_cursor: str | None = None
        if result.has_more:
            next_payload = CursorPayload(
                caller_oid=caller.oid,
                table_full_name=table_full_name,
                query_fingerprint=fingerprint,
                snapshot_id=result.snapshot_id,
                offset=offset + len(result.rows),
                expires_at=int(time.time()) + settings.cursor_ttl_seconds,
            )
            next_cursor = encode_cursor(next_payload, settings.cursor_signing_secret)

        latency_ms = int((time.monotonic() - start_ts) * 1000)
        governance.record_audit(
            correlation_id=correlation_id,
            caller=caller,
            action="table.query",
            resource=table_full_name,
            table_full_name=table_full_name,
            query_id=result.query_id,
            rows_returned=len(result.rows),
            bytes_returned=result.byte_count,
            latency_ms=latency_ms,
            outcome="success",
            details={
                "column_count": len(result.columns),
                "masked_columns": result.masked_columns,
                "offset": offset,
                "page_size": effective_page_size,
            },
        )

        return TableQueryResponse(
            query_id=result.query_id,
            table=table_full_name,
            snapshot_id=result.snapshot_id,
            columns=result.columns,
            rows=result.rows,
            row_count=len(result.rows),
            page_size=effective_page_size,
            next_cursor=next_cursor,
            has_more=result.has_more,
            masked_columns=result.masked_columns,
            applied_row_filters=result.applied_row_filters,
        )

    except HTTPException as exc:
        latency_ms = int((time.monotonic() - start_ts) * 1000)
        governance.record_audit(
            correlation_id=correlation_id,
            caller=caller,
            action="table.query",
            resource=table_full_name,
            table_full_name=table_full_name,
            latency_ms=latency_ms,
            outcome="denied" if exc.status_code == 403 else "error",
            details={"status_code": exc.status_code},
        )
        raise
