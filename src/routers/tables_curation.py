"""Refined curated consumer endpoints: schema inspection, PK lookup, aggregates, and guardrails."""

from __future__ import annotations

import hashlib
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from platform_core.middleware import resolve_request_correlation_id
from pydantic import BaseModel, ConfigDict, Field

from src.auth import CallerIdentity, require_data_caller
from src.cursors import compute_canonical_cache_fingerprint
from src.governance import validate_identifier
from src.monitoring import record_cache_event
from src.routers.tables_conditional import (
    apply_hit_headers as _apply_hit_headers,
    apply_lifecycle_headers,
    apply_uc_cache_scope,
    build_not_modified_response,
    if_none_match_matches,
    record_cache_hit_audit,
    resolve_data_freshness,
    store_and_annotate_cache as _store_and_annotate_cache,
)
from src.store import utc_iso
from src.warehouse import AggregateMetricSpec, FilterCondition, FilterOperator, QueryExecutionResult, SortSpec

router = APIRouter()

_PII_HINT_MAP = (
    ("ssn", "SSN"),
    ("social_security", "SSN"),
    ("email", "Email"),
    ("phone", "Phone"),
    ("salary", "Compensation"),
    ("dob", "DOB"),
)


class SchemaColumnInfo(BaseModel):
    name: str
    data_type: str = "STRING"
    is_nullable: bool = True
    pii_hint: str = ""


class DatasetSchemaResponse(BaseModel):
    dataset_id: str
    catalog_name: str
    schema_name: str
    table_name: str
    classification: str
    description: str = ""
    steward_email: str = ""
    columns: list[SchemaColumnInfo]
    primary_key_column: str | None = None
    sortable_columns: list[str] = Field(default_factory=list)
    query_mode: str = "flexible"
    curated_presets: list[dict[str, Any]] = Field(default_factory=list)
    forced_filters_applied: bool = False
    allow_sorting: bool = True
    allow_pk_lookup: bool = False
    allow_aggregates: bool = False
    export_enabled: bool = False
    max_page_size: int = 100
    cache_enabled: bool = True
    cache_ttl_seconds: int = 86400
    cache_scope: str = "caller_private"
    deprecation_status: str = "active"
    sunset_at: str | None = None
    freshness_at: str | None = None


class TableRecordResponse(BaseModel):
    query_id: str
    table: str
    snapshot_id: str
    record: dict[str, Any]
    masked_columns: list[str] = Field(default_factory=list)
    applied_row_filters: dict[str, list[Any]] = Field(default_factory=dict)


class TableAggregateRequest(BaseModel):
    group_by: list[str] = Field(default_factory=list, max_length=5)
    metrics: list[AggregateMetricSpec] = Field(..., min_length=1, max_length=10)
    filters: list[FilterCondition] = Field(default_factory=list, max_length=25)
    limit: int = Field(default=100, ge=1, le=500)


class TableAggregateResponse(BaseModel):
    query_id: str
    table: str
    snapshot_id: str
    group_by: list[str]
    rows: list[dict[str, Any]]
    row_count: int
    masked_columns: list[str] = Field(default_factory=list)
    applied_row_filters: dict[str, list[Any]] = Field(default_factory=dict)


class PublicationRequestCreate(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    catalog: str = Field(min_length=1, max_length=128)
    schema_name: str = Field(alias="schema", min_length=1, max_length=128)
    table: str = Field(min_length=1, max_length=128)
    justification: str = Field(min_length=5, max_length=1000)
    requested_columns: list[str] | None = Field(default=None, min_length=1, max_length=250)


def _infer_pii_hint(col_name: str) -> str:
    lower = col_name.lower()
    for token, label in _PII_HINT_MAP:
        if token in lower:
            return label
    return ""


def resolve_curated_query_params(
    *,
    policy: dict[str, Any],
    requested_columns: list[str] | None,
    requested_filters: list[FilterCondition],
    requested_order_by: list[SortSpec],
    requested_page_size: int,
    preset_name: str | None,
) -> tuple[list[str] | None, list[FilterCondition], list[SortSpec], int]:
    """Enforce dataset ``query_mode``, ``curated_presets``, ``allow_sorting``, and ``forced_filters``."""
    cols = requested_columns
    filters = list(requested_filters)
    order_by = list(requested_order_by)
    page_size = requested_page_size

    if policy.get("query_mode") == "curated_presets_only" and not preset_name:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Dataset requires a curated 'preset_name' query parameter",
        )
    if preset_name:
        presets = {str(p.get("name")): p for p in (policy.get("curated_presets") or []) if p.get("name")}
        chosen = presets.get(preset_name)
        if not chosen:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown curated preset '{preset_name}'",
            )
        cols = list(chosen["columns"]) if chosen.get("columns") else None
        filters = [FilterCondition.model_validate(f) for f in (chosen.get("filters") or [])]
        order_by = [SortSpec.model_validate(s) for s in (chosen.get("order_by") or [])]
        page_size = min(int(requested_page_size), int(chosen.get("page_size") or policy.get("max_page_size") or 100))

    if order_by:
        if not policy.get("allow_sorting", True):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Sorting is disabled for this dataset policy",
            )
        allowed_sort = set(policy.get("sortable_columns") or policy.get("allowed_columns") or [])
        bad_cols = [s.column for s in order_by if s.column not in allowed_sort]
        if bad_cols:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Column(s) not approved for sorting: {', '.join(bad_cols)}",
            )

    forced = [FilterCondition.model_validate(f) for f in (policy.get("forced_filters") or [])]
    if forced:
        filters = [*filters, *forced]
    return cols, filters, order_by, page_size


def _coerce_pk_value(record_id: str, pk_col: str, schema_cols: list[dict[str, Any]] | None) -> Any:
    if not schema_cols:
        return record_id
    col_meta = next((c for c in schema_cols if c.get("column_name") == pk_col), None)
    if not col_meta:
        return record_id
    dtype = str(col_meta.get("data_type") or "").upper()
    if any(tok in dtype for tok in ("INT", "BIGINT", "SMALLINT", "TINYINT")):
        try:
            return int(record_id)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Record ID must be an integer") from exc
    if any(tok in dtype for tok in ("DOUBLE", "FLOAT", "DECIMAL", "NUMERIC")):
        try:
            return float(record_id)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Record ID must be numeric") from exc
    return record_id


@router.get(
    "/tables/{catalog}/{schema}/{table}/schema",
    response_model=DatasetSchemaResponse,
    summary="Inspect approved schema, types, primary key, sortable columns, and curated presets",
)
async def get_table_schema(
    catalog: str,
    schema: str,
    table: str,
    request: Request,
    response: Response,
    caller: CallerIdentity = Depends(require_data_caller),
) -> DatasetSchemaResponse:
    governance = request.app.state.governance
    warehouse = request.app.state.warehouse
    policy, allowed_cols = governance.resolve_and_authorize_dataset(caller, catalog, schema, table)
    raw_schema = warehouse.describe_table_schema(catalog, schema, table) or []
    type_map = {str(c["column_name"]): c for c in raw_schema}
    columns = [
        SchemaColumnInfo(
            name=col,
            data_type=str((type_map.get(col) or {}).get("data_type") or "STRING"),
            is_nullable=bool((type_map.get(col) or {}).get("is_nullable", True)),
            pii_hint=_infer_pii_hint(col),
        )
        for col in allowed_cols
    ]
    qcache = getattr(request.app.state, "query_cache", None)
    warmup_summary = qcache.get_dataset_warmup_summary(policy["dataset_id"]) if qcache is not None else None
    freshness = resolve_data_freshness(request, policy)
    schema_payload = DatasetSchemaResponse(
        dataset_id=policy["dataset_id"],
        catalog_name=policy["catalog_name"],
        schema_name=policy["schema_name"],
        table_name=policy["table_name"],
        classification=policy["classification"],
        description=policy.get("description") or "",
        steward_email=policy.get("steward_email") or "",
        columns=columns,
        primary_key_column=policy.get("primary_key_column"),
        sortable_columns=list(policy.get("sortable_columns") or []),
        query_mode=str(policy.get("query_mode") or "flexible"),
        curated_presets=list(policy.get("curated_presets") or []),
        forced_filters_applied=bool(policy.get("forced_filters")),
        allow_sorting=bool(policy.get("allow_sorting", True)),
        allow_pk_lookup=bool(policy.get("allow_pk_lookup", False)),
        allow_aggregates=bool(policy.get("allow_aggregates", False)),
        export_enabled=bool(policy.get("export_enabled", False)),
        max_page_size=int(policy["max_page_size"]),
        cache_enabled=bool(policy.get("cache_enabled", True)),
        cache_ttl_seconds=int(policy.get("cache_ttl_seconds") or 0),
        cache_scope=str(policy.get("cache_scope") or "caller_private"),
        deprecation_status=str(policy.get("deprecation_status") or "active"),
        sunset_at=policy.get("sunset_at"),
        freshness_at=(warmup_summary or {}).get("completed_at") or policy.get("updated_at"),
    )
    epoch = qcache.get_active_epoch(policy["dataset_id"]) if qcache is not None else 0
    schema_hash = hashlib.sha256(schema_payload.model_dump_json().encode("utf-8")).hexdigest()[:16]
    etag = f'W/"{policy["dataset_id"]}:e{epoch}:schema:{schema_hash}"'
    if if_none_match_matches(request, etag):
        return build_not_modified_response(etag=etag, freshness=freshness, policy=policy)
    response.headers["ETag"] = etag
    if freshness:
        response.headers["X-Data-Freshness"] = freshness
    apply_lifecycle_headers(response, policy)
    return schema_payload


@router.get(
    "/tables/{catalog}/{schema}/{table}/records/{record_id}",
    response_model=TableRecordResponse,
    summary="Fetch a single record by configured primary key column",
)
async def get_table_record(
    catalog: str,
    schema: str,
    table: str,
    record_id: str,
    request: Request,
    response: Response,
    columns: str | None = Query(default=None, description="Optional comma-separated approved columns"),
    caller: CallerIdentity = Depends(require_data_caller),
) -> TableRecordResponse:
    start_ts = time.monotonic()
    store = request.app.state.store
    governance = request.app.state.governance
    warehouse = request.app.state.warehouse
    obo_adapter = request.app.state.obo_adapter
    correlation_id = resolve_request_correlation_id(request)
    requested_cols = [c.strip() for c in columns.split(",") if c.strip()] if columns else None

    policy, effective_cols = governance.resolve_and_authorize_dataset(
        caller, catalog, schema, table, requested_columns=requested_cols, for_export=False,
    )
    if not policy.get("allow_pk_lookup"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Primary-key record lookup is disabled for this dataset")
    pk_col = policy.get("primary_key_column")
    if not pk_col:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Dataset policy has no primary_key_column configured")

    validate_identifier(pk_col, "primary key")
    schema_cols = warehouse.describe_table_schema(catalog, schema, table)
    pk_val = _coerce_pk_value(record_id, pk_col, schema_cols)
    forced = [FilterCondition.model_validate(f) for f in (policy.get("forced_filters") or [])]
    filters = [FilterCondition(column=pk_col, op=FilterOperator.EQ, value=pk_val), *forced]

    governance.enforce_rate_limit(caller, scope="query")
    quotas = store.get_quotas(caller.oid)
    qcache = getattr(request.app.state, "query_cache", None)
    effective_policy = await apply_uc_cache_scope(
        qcache=qcache, warehouse=warehouse, caller=caller,
        catalog=catalog, schema=schema, table=table, policy=policy,
    )
    cache_fp = compute_canonical_cache_fingerprint(
        table_full_name=effective_policy["dataset_id"],
        columns=effective_cols,
        filters=[f.model_dump(mode="json") for f in filters],
        page_size=1,
        operation="pk",
    )
    lookup = (
        qcache.lookup(caller=caller, policy=effective_policy, fingerprint=cache_fp, offset=0)
        if qcache is not None
        else None
    )
    freshness = resolve_data_freshness(request, effective_policy)
    if lookup is not None and lookup.status in {"HIT", "STALE"} and lookup.result is not None:
        rows = qcache.reproject_rows(lookup.result.rows, effective_cols)
        if not rows:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Record '{record_id}' not found")
        latency_ms = int((time.monotonic() - start_ts) * 1000)
        outcome = "stale" if lookup.status == "STALE" else ("hit_warmed" if lookup.warmed else "hit_ondemand")
        record_cache_event(store.redis, dataset_id=effective_policy["dataset_id"], outcome=outcome, elapsed_ms=latency_ms)
        if if_none_match_matches(request, lookup.etag):
            record_cache_hit_audit(
                governance=governance,
                correlation_id=correlation_id,
                caller=caller,
                action="table.record_lookup",
                policy=effective_policy,
                query_id=lookup.result.query_id,
                rows_returned=0,
                bytes_returned=0,
                latency_ms=latency_ms,
                cache_status="not_modified",
                extra_details={"served_cache_status": outcome},
            )
            return build_not_modified_response(
                etag=lookup.etag, freshness=freshness, policy=effective_policy,
                cache_status=lookup.status, age_seconds=lookup.age_seconds, ttl_seconds=lookup.ttl_seconds,
            )
        _apply_hit_headers(response, lookup=lookup, freshness=freshness, policy=effective_policy)
        record_cache_hit_audit(
            governance=governance,
            correlation_id=correlation_id,
            caller=caller,
            action="table.record_lookup",
            policy=effective_policy,
            query_id=lookup.result.query_id,
            rows_returned=1,
            bytes_returned=lookup.result.byte_count,
            latency_ms=latency_ms,
            cache_status=outcome,
        )
        return TableRecordResponse(
            query_id=lookup.result.query_id,
            table=effective_policy["dataset_id"],
            snapshot_id=lookup.result.snapshot_id,
            record=rows[0],
            masked_columns=lookup.result.masked_columns,
            applied_row_filters=lookup.result.applied_row_filters,
        )

    scoped_token = await obo_adapter.exchange_for_databricks(caller)
    with governance.execution_slot(caller, execution_type="query", enforce_limit=False):
        res = await warehouse.execute_query(
            caller=caller,
            scoped_token=scoped_token,
            catalog=catalog,
            schema=schema,
            table=table,
            columns=effective_cols,
            filters=filters,
            offset=0,
            limit=1,
            timeout_seconds=int(quotas["query_timeout_seconds"]),
        )
    apply_lifecycle_headers(response, effective_policy)
    if not res.rows:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Record '{record_id}' not found")

    telemetry_outcome = _store_and_annotate_cache(
        qcache=qcache, lookup=lookup, caller=caller, policy=effective_policy,
        cache_fp=cache_fp, wrapped_result=res, response=response, freshness=freshness,
    )
    latency_ms = int((time.monotonic() - start_ts) * 1000)
    record_cache_event(store.redis, dataset_id=effective_policy["dataset_id"], outcome=telemetry_outcome, elapsed_ms=latency_ms)
    governance.record_audit(
        correlation_id=correlation_id,
        caller=caller,
        action="table.record_lookup",
        resource=effective_policy["dataset_id"],
        table_full_name=effective_policy["dataset_id"],
        query_id=res.query_id,
        rows_returned=1,
        bytes_returned=res.byte_count,
        latency_ms=latency_ms,
        outcome="success",
    )
    return TableRecordResponse(
        query_id=res.query_id,
        table=effective_policy["dataset_id"],
        snapshot_id=res.snapshot_id,
        record=res.rows[0],
        masked_columns=res.masked_columns,
        applied_row_filters=res.applied_row_filters,
    )


@router.post(
    "/tables/{catalog}/{schema}/{table}/aggregate",
    response_model=TableAggregateResponse,
    summary="Execute bounded SQL aggregates (count/sum/avg/min/max) over approved columns",
)
async def aggregate_table(
    catalog: str,
    schema: str,
    table: str,
    body: TableAggregateRequest,
    request: Request,
    response: Response,
    caller: CallerIdentity = Depends(require_data_caller),
) -> TableAggregateResponse:
    start_ts = time.monotonic()
    store = request.app.state.store
    governance = request.app.state.governance
    warehouse = request.app.state.warehouse
    obo_adapter = request.app.state.obo_adapter
    correlation_id = resolve_request_correlation_id(request)

    metric_cols = [m.column for m in body.metrics if m.column]
    check_cols = [*body.group_by, *metric_cols] or None
    policy, _ = governance.resolve_and_authorize_dataset(
        caller,
        catalog,
        schema,
        table,
        requested_columns=check_cols,
        filter_columns=[f.column for f in body.filters],
        for_export=False,
    )
    if not policy.get("allow_aggregates"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Aggregate queries are disabled for this dataset")
    for col in body.group_by:
        validate_identifier(col, "group_by column")

    forced = [FilterCondition.model_validate(f) for f in (policy.get("forced_filters") or [])]
    all_filters = [*body.filters, *forced]

    governance.enforce_rate_limit(caller, scope="query")
    quotas = store.get_quotas(caller.oid)
    qcache = getattr(request.app.state, "query_cache", None)
    effective_policy = await apply_uc_cache_scope(
        qcache=qcache, warehouse=warehouse, caller=caller,
        catalog=catalog, schema=schema, table=table, policy=policy,
    )
    metric_tokens = sorted(f"{m.op}:{m.column or '*'}:{m.alias}" for m in body.metrics)
    agg_cols = [*list(dict.fromkeys(body.group_by)), *metric_tokens]
    cache_fp = compute_canonical_cache_fingerprint(
        table_full_name=effective_policy["dataset_id"],
        columns=agg_cols,
        filters=[f.model_dump(mode="json") for f in all_filters],
        page_size=body.limit,
        order_by=[{"column": col, "direction": "asc"} for col in dict.fromkeys(body.group_by)],
        operation="agg",
    )
    lookup = (
        qcache.lookup(caller=caller, policy=effective_policy, fingerprint=cache_fp, offset=0)
        if qcache is not None
        else None
    )
    freshness = resolve_data_freshness(request, effective_policy)
    if lookup is not None and lookup.status in {"HIT", "STALE"} and lookup.result is not None:
        if lookup.result.byte_count > int(quotas["max_bytes_per_query"]):
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="Aggregate response exceeds per-query byte cap",
            )
        latency_ms = int((time.monotonic() - start_ts) * 1000)
        outcome = "stale" if lookup.status == "STALE" else ("hit_warmed" if lookup.warmed else "hit_ondemand")
        record_cache_event(store.redis, dataset_id=effective_policy["dataset_id"], outcome=outcome, elapsed_ms=latency_ms)
        if if_none_match_matches(request, lookup.etag):
            record_cache_hit_audit(
                governance=governance,
                correlation_id=correlation_id,
                caller=caller,
                action="table.aggregate",
                policy=effective_policy,
                query_id=lookup.result.query_id,
                rows_returned=0,
                bytes_returned=0,
                latency_ms=latency_ms,
                cache_status="not_modified",
                extra_details={"served_cache_status": outcome},
            )
            return build_not_modified_response(
                etag=lookup.etag, freshness=freshness, policy=effective_policy,
                cache_status=lookup.status, age_seconds=lookup.age_seconds, ttl_seconds=lookup.ttl_seconds,
            )
        _apply_hit_headers(response, lookup=lookup, freshness=freshness, policy=effective_policy)
        record_cache_hit_audit(
            governance=governance,
            correlation_id=correlation_id,
            caller=caller,
            action="table.aggregate",
            policy=effective_policy,
            query_id=lookup.result.query_id,
            rows_returned=len(lookup.result.rows),
            bytes_returned=lookup.result.byte_count,
            latency_ms=latency_ms,
            cache_status=outcome,
        )
        return TableAggregateResponse(
            query_id=lookup.result.query_id,
            table=effective_policy["dataset_id"],
            snapshot_id=lookup.result.snapshot_id,
            group_by=body.group_by,
            rows=lookup.result.rows,
            row_count=len(lookup.result.rows),
            masked_columns=lookup.result.masked_columns,
            applied_row_filters=lookup.result.applied_row_filters,
        )

    scoped_token = await obo_adapter.exchange_for_databricks(caller)
    with governance.execution_slot(caller, execution_type="query", enforce_limit=False):
        agg_res = await warehouse.execute_aggregate(
            caller=caller,
            scoped_token=scoped_token,
            catalog=catalog,
            schema=schema,
            table=table,
            group_by=body.group_by,
            metrics=body.metrics,
            filters=all_filters,
            limit=body.limit,
            timeout_seconds=int(quotas["query_timeout_seconds"]),
        )
    if agg_res.byte_count > int(quotas["max_bytes_per_query"]):
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Aggregate response exceeds per-query byte cap",
        )
    apply_lifecycle_headers(response, effective_policy)
    wrapped = QueryExecutionResult(
        query_id=agg_res.query_id,
        snapshot_id=agg_res.snapshot_id,
        columns=list(agg_res.group_by),
        rows=agg_res.rows,
        has_more=False,
        masked_columns=agg_res.masked_columns,
        applied_row_filters=agg_res.applied_row_filters,
        byte_count=agg_res.byte_count,
    )
    telemetry_outcome = _store_and_annotate_cache(
        qcache=qcache, lookup=lookup, caller=caller, policy=effective_policy,
        cache_fp=cache_fp, wrapped_result=wrapped, response=response, freshness=freshness,
    )
    latency_ms = int((time.monotonic() - start_ts) * 1000)
    record_cache_event(store.redis, dataset_id=effective_policy["dataset_id"], outcome=telemetry_outcome, elapsed_ms=latency_ms)
    governance.record_audit(
        correlation_id=correlation_id,
        caller=caller,
        action="table.aggregate",
        resource=effective_policy["dataset_id"],
        table_full_name=effective_policy["dataset_id"],
        query_id=agg_res.query_id,
        rows_returned=len(agg_res.rows),
        bytes_returned=agg_res.byte_count,
        latency_ms=latency_ms,
        outcome="success",
    )
    return TableAggregateResponse(
        query_id=agg_res.query_id,
        table=effective_policy["dataset_id"],
        snapshot_id=agg_res.snapshot_id,
        group_by=agg_res.group_by,
        rows=agg_res.rows,
        row_count=len(agg_res.rows),
        masked_columns=agg_res.masked_columns,
        applied_row_filters=agg_res.applied_row_filters,
    )


@router.post(
    "/tables/publication-requests",
    status_code=status.HTTP_201_CREATED,
    summary="Submit a self-service API publication request (creates a pending draft policy for Steward review)",
)
async def request_table_publication(
    body: PublicationRequestCreate,
    request: Request,
    caller: CallerIdentity = Depends(require_data_caller),
) -> dict[str, Any]:
    store = request.app.state.store
    warehouse = request.app.state.warehouse
    governance = request.app.state.governance
    correlation_id = resolve_request_correlation_id(request)

    if caller.caller_type == "workload":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Workload principals cannot submit interactive publication requests.",
        )
    governance.enforce_rate_limit(caller, scope="query")

    validate_identifier(body.catalog, "catalog")
    validate_identifier(body.schema_name, "schema")
    validate_identifier(body.table, "table")
    for col in body.requested_columns or []:
        validate_identifier(col, "requested column")
    dataset_id = f"{body.catalog}.{body.schema_name}.{body.table}"

    existing = store.get_dataset_policy(dataset_id)
    if existing is not None:
        if not governance.is_caller_authorized_for_entra_groups(caller, existing):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Caller Entra ID groups are not authorized for dataset '{dataset_id}'.",
            )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Dataset '{dataset_id}' already has an active or pending API policy.",
        )

    pending_by_caller = [
        p for p in store.list_dataset_policies(approval_status="pending")
        if p.get("updated_by") == caller.email
    ]
    if len(pending_by_caller) >= 10:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Pending publication request limit reached; await steward review.",
        )

    schema_cols = warehouse.describe_table_schema(body.catalog, body.schema_name, body.table) or []
    if schema_cols:
        await warehouse.check_select_grant(caller, body.catalog, body.schema_name, body.table)
    schema_names = [str(c.get("column_name")) for c in schema_cols if c.get("column_name")]
    if body.requested_columns:
        allowed_cols = [c for c in body.requested_columns if (not schema_names or c in schema_names)] or schema_names or list(body.requested_columns)
    elif schema_names:
        non_pii = [c for c in schema_names if not _infer_pii_hint(c)]
        allowed_cols = non_pii or schema_names
    else:
        allowed_cols = ["id"]

    now = utc_iso()
    store.upsert_dataset_policy(
        {
            "dataset_id": dataset_id,
            "catalog_name": body.catalog,
            "schema_name": body.schema_name,
            "table_name": body.table,
            "classification": "internal",
            "allowed_columns": allowed_cols,
            "max_page_size": 100,
            "export_enabled": False,
            "max_export_rows": 0,
            "max_export_bytes": 0,
            "approval_status": "pending",
            "description": f"Requested via self-service by {caller.email}: {body.justification.strip()}",
            "steward_email": "",
            "permission_mode": "catalog_sync",
            "allowed_entra_groups": list(caller.groups),
            "cache_enabled": True,
            "cache_ttl_seconds": 86400,
            "cache_scope": "caller_private",
            "updated_by": caller.email,
            "updated_at": now,
        }
    )
    governance.record_audit(
        correlation_id=correlation_id,
        caller=caller,
        action="dataset.publication_requested",
        resource=dataset_id,
        table_full_name=dataset_id,
        outcome="success",
        details={"approval_status": "pending", "column_count": len(allowed_cols)},
    )
    return {
        "dataset_id": dataset_id,
        "approval_status": "pending",
        "requested_by": caller.email,
        "allowed_columns": allowed_cols,
        "correlation_id": correlation_id,
    }
