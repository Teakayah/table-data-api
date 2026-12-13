"""Shared ETag, conditional 304, cache header, UC scope, and audit helpers for table routers."""

from __future__ import annotations

from typing import Any

from fastapi import Request, Response, status

from src.auth import CallerIdentity
from src.warehouse import QueryExecutionResult


def apply_lifecycle_headers(response: Response, policy: dict[str, Any]) -> None:
    """Emit standard deprecation and sunset headers when a dataset is deprecated."""
    if policy.get("deprecation_status") == "deprecated":
        response.headers["Deprecation"] = "true"
        if sunset := policy.get("sunset_at"):
            response.headers["Sunset"] = str(sunset)


def resolve_data_freshness(
    request: Request,
    policy: dict[str, Any],
    *,
    snapshot_id: str | None = None,
) -> str:
    """Return ISO timestamp of latest completed warmup or policy update."""
    qcache = getattr(request.app.state, "query_cache", None)
    warm = qcache.get_dataset_warmup_summary(policy["dataset_id"]) if qcache is not None else None
    return str((warm or {}).get("completed_at") or policy.get("updated_at") or snapshot_id or "")


def if_none_match_matches(request: Request, etag: str) -> bool:
    """Check whether any ``If-None-Match`` tag matches ``etag``."""
    raw = request.headers.get("if-none-match")
    if not raw or not etag:
        return False
    target = etag.strip().removeprefix("W/").strip('"')
    for candidate in raw.split(","):
        token = candidate.strip()
        if token == "*":
            return True
        if token.removeprefix("W/").strip('"') == target:
            return True
    return False


def build_not_modified_response(
    *,
    etag: str,
    freshness: str,
    policy: dict[str, Any],
    cache_status: str | None = None,
    age_seconds: int = 0,
    ttl_seconds: int = 0,
) -> Response:
    """Construct a 304 Not Modified response preserving security and cache headers."""
    resp = Response(status_code=status.HTTP_304_NOT_MODIFIED)
    resp.headers["ETag"] = etag
    resp.headers["Cache-Control"] = "no-store"
    if freshness:
        resp.headers["X-Data-Freshness"] = freshness
    if cache_status:
        resp.headers["X-Cache"] = cache_status
        resp.headers["X-Cache-Age"] = str(max(0, age_seconds))
        resp.headers["X-Cache-TTL"] = str(max(0, ttl_seconds))
    apply_lifecycle_headers(resp, policy)
    return resp


def store_and_annotate_cache(
    *,
    qcache: Any,
    lookup: Any,
    caller: CallerIdentity,
    policy: dict[str, Any],
    cache_fp: str,
    wrapped_result: QueryExecutionResult,
    response: Response,
    freshness: str,
) -> str:
    """Store query/lookup/aggregate output in Redis and annotate response cache headers."""
    ttl_val = int(policy.get("cache_ttl_seconds") or 0)
    cache_header = "BYPASS"
    telemetry_outcome = "backend_error" if (lookup and lookup.backend_error) else "bypass"
    if qcache is not None and lookup is not None and lookup.status == "MISS":
        stored_scope = qcache.store_result(
            caller=caller,
            policy=policy,
            fingerprint=cache_fp,
            offset=0,
            result=wrapped_result,
            epoch=lookup.epoch,
            warmed=False,
        )
        if stored_scope not in {"BYPASS", "ERROR"}:
            cache_header = "MISS"
            telemetry_outcome = "miss"
            response.headers["ETag"] = qcache.build_etag_for_result(
                caller=caller,
                policy=policy,
                fingerprint=cache_fp,
                offset=0,
                effective_scope=stored_scope,
                epoch=lookup.epoch,
            )
        elif stored_scope == "ERROR":
            telemetry_outcome = "backend_error"
    response.headers["X-Cache"] = cache_header
    response.headers["X-Cache-Age"] = "0"
    response.headers["X-Cache-TTL"] = str(ttl_val if cache_header != "BYPASS" else 0)
    if freshness:
        response.headers["X-Data-Freshness"] = freshness
    return telemetry_outcome


def apply_hit_headers(
    response: Response,
    *,
    lookup: Any,
    freshness: str,
    policy: dict[str, Any],
) -> None:
    """Apply ETag, freshness, cache hit, and lifecycle headers on a cached response."""
    response.headers["X-Cache"] = lookup.status
    response.headers["X-Cache-Age"] = str(max(0, lookup.age_seconds))
    response.headers["X-Cache-TTL"] = str(max(0, lookup.ttl_seconds))
    response.headers["ETag"] = lookup.etag
    if freshness:
        response.headers["X-Data-Freshness"] = freshness
    apply_lifecycle_headers(response, policy)


async def apply_uc_cache_scope(
    *,
    qcache: Any,
    warehouse: Any,
    caller: CallerIdentity,
    catalog: str,
    schema: str,
    table: str,
    policy: dict[str, Any],
) -> dict[str, Any]:
    """Downgrade effective cache scope to ``caller_private`` if UC RLS or masking is active."""
    if qcache is None or not qcache.results_enabled or not policy.get("cache_enabled") or not policy.get("cache_ttl_seconds"):
        return policy
    grant = await warehouse.check_select_grant(caller, catalog, schema, table)
    if grant.get("row_filter") or grant.get("masked_columns"):
        return {**policy, "cache_scope": "caller_private"}
    return policy


def record_cache_hit_audit(
    *,
    governance: Any,
    correlation_id: str,
    caller: CallerIdentity,
    action: str,
    policy: dict[str, Any],
    query_id: str | None,
    rows_returned: int,
    bytes_returned: int,
    latency_ms: int,
    cache_status: str,
    extra_details: dict[str, Any] | None = None,
) -> None:
    """Record a governance audit event for cache HITs and 304 Not Modified responses."""
    ds_id = policy["dataset_id"]
    details = {
        "cache_status": cache_status,
        "client_app_id": caller.app_id,
        "policy_updated_at": policy.get("updated_at"),
    }
    if extra_details:
        details.update(extra_details)
    governance.record_audit(
        correlation_id=correlation_id,
        caller=caller,
        action=action,
        resource=ds_id,
        table_full_name=ds_id,
        query_id=query_id,
        rows_returned=rows_returned,
        bytes_returned=bytes_returned,
        latency_ms=latency_ms,
        outcome="success",
        details=details,
    )
