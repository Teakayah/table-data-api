"""Governed synchronous table query and discovery endpoints."""

from __future__ import annotations

import asyncio
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from platform_core.middleware import resolve_request_correlation_id
from pydantic import BaseModel, Field

from src.auth import CallerIdentity, require_data_caller
from src.cursors import (
    CursorPayload,
    compute_canonical_cache_fingerprint,
    compute_query_fingerprint,
    decode_and_verify_cursor,
    encode_cursor,
)
from src.governance import DatasetAccessDenied
from src.monitoring import record_cache_event
from src.routers import tables_conditional, tables_curation
from src.warehouse import FilterCondition, QueryExecutionResult, SortSpec, UnityCatalogAccessDenied

router = APIRouter(prefix="/api/v1", tags=["Tables"])
router.include_router(tables_curation.router)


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
    query_mode: str = "flexible"
    primary_key_column: str | None = None
    sortable_columns: list[str] = Field(default_factory=list)
    allow_sorting: bool = True
    allow_pk_lookup: bool = False
    allow_aggregates: bool = False
    deprecation_status: str = "active"
    sunset_at: str | None = None
    cache_ttl_seconds: int = 86400
    freshness_at: str | None = None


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
    order_by: list[SortSpec] = Field(
        default_factory=list,
        max_length=5,
        description="Optional sort clauses restricted to approved sortable_columns.",
    )
    preset_name: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        description="Curated preset name (required when query_mode is curated_presets_only).",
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
    return resolve_request_correlation_id(request)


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
    else:
        governance = request.app.state.governance
        approved = [p for p in approved if governance.is_caller_authorized_for_entra_groups(caller, p)]

    qcache = getattr(request.app.state, "query_cache", None)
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
            query_mode=str(p.get("query_mode") or "flexible"),
            primary_key_column=p.get("primary_key_column"),
            sortable_columns=list(p.get("sortable_columns") or []),
            allow_sorting=True if p.get("allow_sorting") is None else bool(p.get("allow_sorting")),
            allow_pk_lookup=bool(p.get("allow_pk_lookup") or False),
            allow_aggregates=bool(p.get("allow_aggregates") or False),
            deprecation_status=str(p.get("deprecation_status") or "active"),
            sunset_at=p.get("sunset_at"),
            cache_ttl_seconds=int(p.get("cache_ttl_seconds") if p.get("cache_ttl_seconds") is not None else 86400),
            freshness_at=(
                (qcache.get_dataset_warmup_summary(p["dataset_id"]) or {}).get("completed_at")
                if qcache is not None
                else None
            )
            or p.get("updated_at"),
        )
        for p in approved
    ]


def _set_cache_headers(response: Response, *, status_label: str, age_seconds: int, ttl_seconds: int) -> None:
    response.headers["X-Cache"] = status_label
    response.headers["X-Cache-Age"] = str(max(0, age_seconds))
    response.headers["X-Cache-TTL"] = str(max(0, ttl_seconds))


def _finalize_query_response(
    *,
    result: QueryExecutionResult,
    caller: CallerIdentity,
    table_full_name: str,
    fingerprint: str,
    offset: int,
    effective_page_size: int,
    quotas: dict[str, Any],
    settings: Any,
    governance: Any,
    correlation_id: str,
    latency_ms: int,
    cache_status: str,
    policy: dict[str, Any],
) -> TableQueryResponse:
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
            "columns": result.columns,
            "masked_columns": result.masked_columns,
            "offset": offset,
            "page_size": effective_page_size,
            "cache_status": cache_status,
            "client_app_id": caller.app_id,
            "matched_entra_groups": sorted(set(caller.groups) & set(policy.get("allowed_entra_groups") or [])),
            "policy_updated_at": policy.get("updated_at"),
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


def _schedule_swr_refresh(
    *,
    request: Request,
    caller: CallerIdentity,
    policy: dict[str, Any],
    fingerprint: str,
    offset: int,
    snapshot_id: str | None,
    catalog: str,
    schema: str,
    table: str,
    effective_cols: list[str],
    filters: list[FilterCondition],
    effective_page_size: int,
    timeout_seconds: int,
    epoch: int,
    flight_key: str,
    order_by: list[SortSpec] | None = None,
) -> None:
    obo_adapter = request.app.state.obo_adapter
    warehouse = request.app.state.warehouse
    qcache = request.app.state.query_cache

    async def _load() -> QueryExecutionResult:
        scoped_token = await obo_adapter.exchange_for_databricks(caller)
        extra_kwargs: dict[str, Any] = {"order_by": order_by} if order_by else {}
        return await warehouse.execute_query(
            caller=caller,
            scoped_token=scoped_token,
            catalog=catalog,
            schema=schema,
            table=table,
            columns=effective_cols,
            filters=filters,
            offset=offset,
            limit=effective_page_size,
            timeout_seconds=timeout_seconds,
            snapshot_id=snapshot_id,
            **extra_kwargs,
        )

    async def _refresh() -> None:
        try:
            fresh, coalesced = await qcache.execute_coalesced(f"swr:{flight_key}", _load)
            if not coalesced:
                qcache.store_result(
                    caller=caller,
                    policy=policy,
                    fingerprint=fingerprint,
                    offset=offset,
                    result=fresh,
                    epoch=epoch,
                    warmed=False,
                )
        except Exception:
            return

    bg_tasks = getattr(request.app.state, "_swr_tasks", None)
    if bg_tasks is None:
        bg_tasks = set()
        request.app.state._swr_tasks = bg_tasks
    task = asyncio.create_task(_refresh())
    bg_tasks.add(task)
    task.add_done_callback(bg_tasks.discard)


def _serve_query_cache_hit(
    *,
    request: Request,
    response: Response,
    lookup: Any,
    caller: CallerIdentity,
    policy: dict[str, Any],
    cursor_fp: str,
    cache_fp: str,
    offset: int,
    snapshot_id: str | None,
    catalog: str,
    schema: str,
    table: str,
    effective_cols: list[str],
    effective_filters: list[FilterCondition],
    effective_order_by: list[SortSpec],
    effective_page_size: int,
    quotas: dict[str, Any],
    settings: Any,
    governance: Any,
    correlation_id: str,
    start_ts: float,
    flight_key: str,
    freshness: str,
    qcache: Any,
    store: Any,
) -> Response | TableQueryResponse:
    if lookup.status == "STALE":
        _schedule_swr_refresh(
            request=request,
            caller=caller,
            policy=policy,
            fingerprint=cache_fp,
            offset=offset,
            snapshot_id=snapshot_id,
            catalog=catalog,
            schema=schema,
            table=table,
            effective_cols=effective_cols,
            filters=effective_filters,
            effective_page_size=effective_page_size,
            timeout_seconds=int(quotas["query_timeout_seconds"]),
            epoch=lookup.epoch,
            flight_key=flight_key,
            order_by=effective_order_by,
        )
        cache_outcome = "stale"
    else:
        cache_outcome = "hit_warmed" if lookup.warmed else "hit_ondemand"
    latency_ms = int((time.monotonic() - start_ts) * 1000)
    record_cache_event(store.redis, dataset_id=policy["dataset_id"], outcome=cache_outcome, elapsed_ms=latency_ms)
    if tables_conditional.if_none_match_matches(request, lookup.etag):
        tables_conditional.record_cache_hit_audit(
            governance=governance,
            correlation_id=correlation_id,
            caller=caller,
            action="table.query",
            policy=policy,
            query_id=lookup.result.query_id,
            rows_returned=0,
            bytes_returned=0,
            latency_ms=latency_ms,
            cache_status="not_modified",
            extra_details={"offset": offset, "page_size": effective_page_size, "served_cache_status": cache_outcome},
        )
        return tables_conditional.build_not_modified_response(
            etag=lookup.etag,
            freshness=freshness,
            policy=policy,
            cache_status=lookup.status,
            age_seconds=lookup.age_seconds,
            ttl_seconds=lookup.ttl_seconds,
        )
    _set_cache_headers(
        response,
        status_label=lookup.status,
        age_seconds=lookup.age_seconds,
        ttl_seconds=lookup.ttl_seconds,
    )
    if lookup.etag:
        response.headers["ETag"] = lookup.etag
    if freshness:
        response.headers["X-Data-Freshness"] = freshness
    reprojected = QueryExecutionResult(
        query_id=lookup.result.query_id,
        snapshot_id=lookup.result.snapshot_id,
        columns=effective_cols,
        rows=qcache.reproject_rows(lookup.result.rows, effective_cols) if qcache is not None else lookup.result.rows,
        has_more=lookup.result.has_more,
        masked_columns=lookup.result.masked_columns,
        applied_row_filters=lookup.result.applied_row_filters,
        byte_count=lookup.result.byte_count,
    )
    return _finalize_query_response(
        result=reprojected,
        caller=caller,
        table_full_name=policy["dataset_id"],
        fingerprint=cursor_fp,
        offset=offset,
        effective_page_size=effective_page_size,
        quotas=quotas,
        settings=settings,
        governance=governance,
        correlation_id=correlation_id,
        latency_ms=latency_ms,
        cache_status=cache_outcome,
        policy=policy,
    )


def _store_miss_and_annotate(
    *,
    request: Request,
    response: Response,
    qcache: Any,
    lookup: Any,
    caller: CallerIdentity,
    policy: dict[str, Any],
    cache_fp: str,
    offset: int,
    result: QueryExecutionResult,
    coalesced: bool,
    table_full_name: str,
    start_ts: float,
    store: Any,
) -> tuple[str, str]:
    ttl_val = int(policy.get("cache_ttl_seconds") or 0)
    can_cache = qcache is not None and lookup is not None and lookup.status == "MISS"
    cache_header = "BYPASS"
    telemetry_outcome = "backend_error" if (lookup and lookup.backend_error) else "bypass"
    etag = ""
    if can_cache and qcache is not None:
        stored_scope = (
            "coalesced"
            if coalesced
            else qcache.store_result(
                caller=caller,
                policy=policy,
                fingerprint=cache_fp,
                offset=offset,
                result=result,
                epoch=lookup.epoch,
                warmed=False,
            )
        )
        if stored_scope == "BYPASS":
            cache_header, telemetry_outcome = "BYPASS", "bypass"
        elif stored_scope == "ERROR":
            cache_header, telemetry_outcome = "BYPASS", "backend_error"
        else:
            cache_header, telemetry_outcome = "MISS", "miss"
            etag = qcache.build_etag_for_result(
                caller=caller,
                policy=policy,
                fingerprint=cache_fp,
                offset=offset,
                effective_scope=stored_scope if stored_scope in {"group_shared", "caller_private"} else None,
                epoch=lookup.epoch,
            )

    _set_cache_headers(response, status_label=cache_header, age_seconds=0, ttl_seconds=ttl_val if cache_header != "BYPASS" else 0)
    if etag:
        response.headers["ETag"] = etag
    freshness_miss = tables_conditional.resolve_data_freshness(request, policy, snapshot_id=result.snapshot_id)
    if freshness_miss:
        response.headers["X-Data-Freshness"] = freshness_miss
    latency_ms = int((time.monotonic() - start_ts) * 1000)
    record_cache_event(store.redis, dataset_id=table_full_name, outcome=telemetry_outcome, elapsed_ms=latency_ms, coalesced=coalesced)
    return cache_header, ("coalesced" if coalesced else telemetry_outcome)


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
    response: Response,
    caller: CallerIdentity = Depends(require_data_caller),
) -> TableQueryResponse:
    start_ts = time.monotonic()
    settings = request.app.state.settings
    store = request.app.state.store
    governance = request.app.state.governance
    warehouse = request.app.state.warehouse
    obo_adapter = request.app.state.obo_adapter
    qcache = getattr(request.app.state, "query_cache", None)
    correlation_id = _get_correlation_id(request)
    table_full_name = f"{catalog}.{schema}.{table}"

    stage = "api_policy"
    policy = None
    try:
        filter_cols = [f.column for f in body.filters]
        policy, _ = governance.resolve_and_authorize_dataset(
            caller,
            catalog,
            schema,
            table,
            requested_columns=body.columns,
            filter_columns=filter_cols,
            for_export=False,
        )
        resolved_cols, effective_filters, effective_order_by, curated_ps = tables_curation.resolve_curated_query_params(
            policy=policy,
            requested_columns=body.columns,
            requested_filters=body.filters,
            requested_order_by=body.order_by,
            requested_page_size=body.page_size,
            preset_name=body.preset_name,
        )
        policy, effective_cols = governance.resolve_and_authorize_dataset(
            caller,
            catalog,
            schema,
            table,
            requested_columns=resolved_cols,
            filter_columns=[f.column for f in effective_filters],
            for_export=False,
        )
        tables_conditional.apply_lifecycle_headers(response, policy)
        effective_page_size = governance.compute_effective_page_size(curated_ps, policy, caller)
        serialized_filters = [f.model_dump(mode="json") for f in effective_filters]
        serialized_order = [s.model_dump(mode="json") for s in effective_order_by]
        cursor_fp = compute_query_fingerprint(
            table_full_name=table_full_name,
            columns=effective_cols,
            filters=serialized_filters,
            page_size=effective_page_size,
            order_by=serialized_order,
        )
        cache_fp = compute_canonical_cache_fingerprint(
            table_full_name=table_full_name,
            columns=effective_cols,
            filters=serialized_filters,
            page_size=effective_page_size,
            order_by=serialized_order,
            operation="query",
        )

        offset = 0
        snapshot_id: str | None = None
        if body.cursor:
            cursor_payload = decode_and_verify_cursor(
                body.cursor,
                settings.cursor_signing_secret,
                expected_caller_oid=caller.oid,
                expected_table_full_name=table_full_name,
                expected_query_fingerprint=cursor_fp,
            )
            offset = cursor_payload.offset
            snapshot_id = cursor_payload.snapshot_id

        quotas = store.get_quotas(caller.oid)
        governance.enforce_rate_limit(caller, scope="query")
        if qcache is not None and qcache.results_enabled and policy.get("cache_enabled") and policy.get("cache_ttl_seconds"):
            stage = "unity_catalog"
            policy = await tables_conditional.apply_uc_cache_scope(
                qcache=qcache, warehouse=warehouse, caller=caller,
                catalog=catalog, schema=schema, table=table, policy=policy,
            )
            stage = "api_policy"
            if offset == 0:
                qcache.record_hot_query(
                    table_full_name,
                    columns=effective_cols,
                    filters=serialized_filters,
                    page_size=effective_page_size,
                )

        lookup = (
            qcache.lookup(caller=caller, policy=policy, fingerprint=cache_fp, offset=offset, snapshot_id=snapshot_id)
            if qcache is not None
            else None
        )
        freshness = tables_conditional.resolve_data_freshness(request, policy)
        flight_key = f"{table_full_name}:e{lookup.epoch if lookup else 0}:{caller.tenant_id}:{caller.oid}:{cache_fp}:o{offset}:{snapshot_id or ''}"
        if lookup is not None and lookup.status in {"HIT", "STALE"} and lookup.result is not None:
            return _serve_query_cache_hit(
                request=request,
                response=response,
                lookup=lookup,
                caller=caller,
                policy=policy,
                cursor_fp=cursor_fp,
                cache_fp=cache_fp,
                offset=offset,
                snapshot_id=snapshot_id,
                catalog=catalog,
                schema=schema,
                table=table,
                effective_cols=effective_cols,
                effective_filters=effective_filters,
                effective_order_by=effective_order_by,
                effective_page_size=effective_page_size,
                quotas=quotas,
                settings=settings,
                governance=governance,
                correlation_id=correlation_id,
                start_ts=start_ts,
                flight_key=flight_key,
                freshness=freshness,
                qcache=qcache,
                store=store,
            )

        async def _load_from_warehouse() -> QueryExecutionResult:
            nonlocal stage
            stage = "entra"
            scoped_token = await obo_adapter.exchange_for_databricks(caller)
            stage = "api_policy"
            with governance.execution_slot(caller, execution_type="query", enforce_limit=False):
                stage = "unity_catalog"
                extra_kwargs: dict[str, Any] = {"order_by": effective_order_by} if effective_order_by else {}
                return await warehouse.execute_query(
                    caller=caller,
                    scoped_token=scoped_token,
                    catalog=catalog,
                    schema=schema,
                    table=table,
                    columns=effective_cols,
                    filters=effective_filters,
                    offset=offset,
                    limit=effective_page_size,
                    timeout_seconds=int(quotas["query_timeout_seconds"]),
                    snapshot_id=snapshot_id,
                    **extra_kwargs,
                )

        can_cache = qcache is not None and lookup is not None and lookup.status == "MISS"
        coalesced = False
        if can_cache and qcache is not None:
            result, coalesced = await qcache.execute_coalesced(flight_key, _load_from_warehouse)
        else:
            result = await _load_from_warehouse()

        _cache_hdr, cache_audit_status = _store_miss_and_annotate(
            request=request,
            response=response,
            qcache=qcache,
            lookup=lookup,
            caller=caller,
            policy=policy,
            cache_fp=cache_fp,
            offset=offset,
            result=result,
            coalesced=coalesced,
            table_full_name=table_full_name,
            start_ts=start_ts,
            store=store,
        )
        return _finalize_query_response(
            result=result,
            caller=caller,
            table_full_name=table_full_name,
            fingerprint=cursor_fp,
            offset=offset,
            effective_page_size=effective_page_size,
            quotas=quotas,
            settings=settings,
            governance=governance,
            correlation_id=correlation_id,
            latency_ms=int((time.monotonic() - start_ts) * 1000),
            cache_status=cache_audit_status,
            policy=policy,
        )

    except HTTPException as exc:
        latency_ms = int((time.monotonic() - start_ts) * 1000)
        decision_stage = stage
        policy_updated_at = policy.get("updated_at") if policy else None
        if isinstance(exc, DatasetAccessDenied):
            decision_stage = "dataset_access"
            policy_updated_at = exc.policy_updated_at
        elif isinstance(exc, UnityCatalogAccessDenied):
            decision_stage = "unity_catalog_access"
        governance.record_audit(
            correlation_id=correlation_id,
            caller=caller,
            action="table.query",
            resource=table_full_name,
            table_full_name=table_full_name,
            latency_ms=latency_ms,
            outcome="denied" if exc.status_code == 403 else "error",
            details={
                "status_code": exc.status_code,
                "stage": decision_stage,
                "client_app_id": caller.app_id,
                "policy_updated_at": policy_updated_at,
            },
        )
        raise
