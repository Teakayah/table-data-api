"""Admin preflight verification and Entra ID catalog permission drift sync."""

from __future__ import annotations

import time
from typing import Any

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from platform_core.auth import AuthError
from platform_core.http_client import create_async_client
from pydantic import BaseModel, Field

from src.auth import OPERATOR_ROLES, STEWARD_APPROVER_ROLES, CallerIdentity, require_admin_roles
from src.cursors import compute_canonical_cache_fingerprint
from src.governance import validate_identifier
from src.routers.management_common import _correlation_id, _enforce_target_environment
from src.routers.tables_conditional import (
    apply_hit_headers,
    apply_lifecycle_headers,
    apply_uc_cache_scope,
    resolve_data_freshness,
    store_and_annotate_cache,
)
from src.routers.tables_curation import resolve_curated_query_params
from src.store import utc_iso
from src.warehouse import FilterCondition, QueryExecutionResult, SortSpec

router = APIRouter(tags=["Management & Onboarding"])
_PREFLIGHT_ROLES = OPERATOR_ROLES | STEWARD_APPROVER_ROLES


class PreflightRequest(BaseModel):
    dry_run: bool = True
    catalog_columns: list[str] | None = None
    catalog_select_principals: list[str] | None = None
    dq_status: str | None = None


class SyncPermissionsRequest(BaseModel):
    dataset_ids: list[str] | None = Field(default=None, max_length=200)
    permissions_by_dataset: dict[str, list[str]] | None = None
    dry_run: bool = False


class AdminTryQueryRequest(BaseModel):
    columns: list[str] | None = None
    filters: list[FilterCondition] = Field(default_factory=list, max_length=25)
    order_by: list[SortSpec] = Field(default_factory=list, max_length=5)
    page_size: int = Field(default=5, ge=1, le=5)
    preset_name: str | None = Field(default=None, min_length=1, max_length=128)


def _normalize_groups(groups: list[str] | None) -> list[str]:
    seen: list[str] = []
    for raw in groups or []:
        val = str(raw).strip()
        if val and val not in seen:
            seen.append(val)
    return seen


def _check_policy_approval(policy: dict[str, Any]) -> dict[str, str]:
    approval = str(policy.get("approval_status") or "pending")
    if approval == "approved":
        return {"name": "policy_approval", "status": "pass", "detail": "Dataset policy is approved."}
    if approval == "pending":
        return {"name": "policy_approval", "status": "warn", "detail": "Dataset policy is pending approval."}
    return {"name": "policy_approval", "status": "fail", "detail": f"Dataset policy status is '{approval}'."}


def _check_table_and_columns(
    policy: dict[str, Any],
    warehouse: Any,
    catalog_columns: list[str] | None,
) -> dict[str, str]:
    allowed_cols = [str(c) for c in (policy.get("allowed_columns") or [])]
    if not allowed_cols:
        return {"name": "table_and_columns", "status": "fail", "detail": "No allowed_columns configured."}
    described = warehouse.describe_table(policy["catalog_name"], policy["schema_name"], policy["table_name"])
    reference_cols = described if described is not None else catalog_columns
    if reference_cols is None:
        return {
            "name": "table_and_columns",
            "status": "skip",
            "detail": f"Live column introspection skipped; {len(allowed_cols)} allowed columns configured.",
        }
    ref_set = set(reference_cols)
    missing = [c for c in allowed_cols if c not in ref_set]
    if missing:
        return {
            "name": "table_and_columns",
            "status": "fail",
            "detail": f"Columns missing from source table: {', '.join(missing[:10])}.",
        }
    return {
        "name": "table_and_columns",
        "status": "pass",
        "detail": f"Verified {len(allowed_cols)} allowed column(s) exist on source table.",
    }


def _check_entra_permissions(
    policy: dict[str, Any],
    catalog_principals: list[str] | None,
) -> dict[str, str]:
    configured = _normalize_groups(policy.get("allowed_entra_groups"))
    if not configured:
        return {
            "name": "entra_permissions",
            "status": "fail",
            "detail": "allowed_entra_groups is empty; fail-closed Entra gate denies all delegated callers.",
        }
    if catalog_principals is None:
        return {
            "name": "entra_permissions",
            "status": "pass",
            "detail": f"{len(configured)} Entra SELECT principal(s) configured.",
        }
    cat_norm = _normalize_groups(catalog_principals)
    mode = str(policy.get("permission_mode") or "catalog_sync")
    drift = (configured != cat_norm) if mode == "catalog_sync" else bool(set(configured) - set(cat_norm))
    if drift:
        return {
            "name": "entra_permissions",
            "status": "warn",
            "detail": "Catalog SELECT principals drifted from dataset policy; run sync-permissions.",
        }
    return {
        "name": "entra_permissions",
        "status": "pass",
        "detail": f"{len(configured)} Entra SELECT principal(s) match catalog ({mode}).",
    }


def _check_workload_bindings(
    dataset_id: str,
    store: Any,
    settings: Any,
) -> dict[str, str]:
    bound = [
        w
        for w in store.list_workloads()
        if w.get("status", "active") == "active"
        and (dataset_id in (w.get("allowed_datasets") or []) or "*" in (w.get("allowed_datasets") or []))
    ]
    if not bound:
        return {"name": "workload_bindings", "status": "pass", "detail": "No active managed workloads bound."}
    missing_uc = [w["workload_id"] for w in bound if not str(w.get("uc_principal") or "").strip()]
    if missing_uc:
        return {
            "name": "workload_bindings",
            "status": "fail",
            "detail": f"Bound workloads missing uc_principal: {', '.join(missing_uc)}.",
        }
    if settings.warehouse_backend == "synthetic":
        no_grant = []
        for w in bound:
            grant = store.get_uc_grant(w["uc_principal"], dataset_id)
            if not grant or grant.get("status") != "active" or str(grant.get("privilege") or "").upper() != "SELECT":
                no_grant.append(w["workload_id"])
        if no_grant:
            return {
                "name": "workload_bindings",
                "status": "warn",
                "detail": f"Bound workload(s) lack active synthetic SELECT grant: {', '.join(no_grant)}.",
            }
    return {
        "name": "workload_bindings",
        "status": "pass",
        "detail": f"{len(bound)} active workload binding(s) aligned.",
    }


def _check_cache_and_warmup(
    dataset_id: str,
    policy: dict[str, Any],
    grants: list[dict[str, Any]],
) -> dict[str, str]:
    allowed_set = set(policy.get("allowed_columns") or [])
    for spec in policy.get("warmup_queries") or []:
        req_cols = spec.get("columns") or []
        bad_cols = [c for c in req_cols if c not in allowed_set]
        if bad_cols:
            return {
                "name": "cache_and_warmup",
                "status": "fail",
                "detail": f"Warmup query '{spec.get('name', 'default')}' references disallowed columns: {', '.join(bad_cols)}.",
            }
    ttl = int(policy.get("cache_ttl_seconds") if policy.get("cache_ttl_seconds") is not None else 86400)
    if policy.get("cache_enabled", True) and ttl <= 0:
        return {
            "name": "cache_and_warmup",
            "status": "warn",
            "detail": "cache_enabled is true but cache_ttl_seconds is 0.",
        }
    has_rls = any(
        g.get("status") == "active" and (g.get("row_filter") or g.get("masked_columns"))
        for g in grants
    )
    if policy.get("warmup_enabled") and (policy.get("cache_scope") == "caller_private" or has_rls):
        return {
            "name": "cache_and_warmup",
            "status": "warn",
            "detail": "Shared pre-warming will be skipped because RLS/masking or caller_private scope is active.",
        }
    return {
        "name": "cache_and_warmup",
        "status": "pass",
        "detail": f"Cache ({policy.get('cache_scope', 'caller_private')}, TTL={ttl}s) and warmup config valid.",
    }


def _check_dry_run(
    policy: dict[str, Any],
    warehouse: Any,
    *,
    dry_run: bool,
    table_check_status: str,
) -> dict[str, str]:
    if not dry_run:
        return {"name": "dry_run_query", "status": "skip", "detail": "Dry-run execution disabled."}
    if table_check_status == "fail":
        return {"name": "dry_run_query", "status": "fail", "detail": "Skipped dry-run because table/columns check failed."}
    try:
        res = warehouse.dry_run_select(
            policy["catalog_name"],
            policy["schema_name"],
            policy["table_name"],
            [str(c) for c in (policy.get("allowed_columns") or [])],
        )
    except Exception as exc:
        return {"name": "dry_run_query", "status": "fail", "detail": f"Dry-run failed: {type(exc).__name__}."}
    if res.get("skipped"):
        return {"name": "dry_run_query", "status": "skip", "detail": f"Dry-run skipped ({res.get('reason', 'n/a')})."}
    return {
        "name": "dry_run_query",
        "status": "pass",
        "detail": f"Dry-run succeeded ({res['row_count']} sample row(s), {res['byte_count']} bytes).",
    }


def _check_curation_rules(policy: dict[str, Any], dq_status: str | None) -> dict[str, str]:
    allowed_set = set(policy.get("allowed_columns") or [])
    pk_col = policy.get("primary_key_column")
    if policy.get("allow_pk_lookup") and not pk_col:
        return {"name": "curation_rules", "status": "fail", "detail": "allow_pk_lookup requires primary_key_column."}
    if pk_col and pk_col not in allowed_set:
        return {"name": "curation_rules", "status": "fail", "detail": f"primary_key_column '{pk_col}' not in allowed_columns."}
    bad_sort = [c for c in (policy.get("sortable_columns") or []) if c not in allowed_set]
    if bad_sort:
        return {"name": "curation_rules", "status": "fail", "detail": f"sortable_columns outside allowed_columns: {', '.join(bad_sort)}."}
    for ff in policy.get("forced_filters") or []:
        if ff.get("column") not in allowed_set:
            return {"name": "curation_rules", "status": "fail", "detail": f"forced_filters column '{ff.get('column')}' not in allowed_columns."}
    if policy.get("query_mode") == "curated_presets_only" and not (policy.get("curated_presets") or []):
        return {"name": "curation_rules", "status": "fail", "detail": "curated_presets_only mode requires at least 1 curated preset."}
    if policy.get("require_dq_pass") and dq_status is not None and dq_status.strip().upper() != "PASS":
        return {"name": "curation_rules", "status": "fail", "detail": f"require_dq_pass failed: catalog DQ status is '{dq_status}'."}
    return {"name": "curation_rules", "status": "pass", "detail": f"Curation mode '{policy.get('query_mode', 'flexible')}' verified."}


async def _fetch_catalog_principals(
    *,
    settings: Any,
    policy: dict[str, Any],
    dictionary_token: str,
) -> list[str]:
    if not settings.data_dictionary_url:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide permissions_by_dataset or configure DATA_DICTIONARY_URL.",
        )
    cat = validate_identifier(policy["catalog_name"], "catalog")
    sch = validate_identifier(policy["schema_name"], "schema")
    tbl = validate_identifier(policy["table_name"], "table")
    headers = {"Authorization": f"Bearer {dictionary_token}"}
    url = f"{settings.data_dictionary_url}/api/v1/admin/catalog/tables/{cat}/{sch}/{tbl}/permissions"
    try:
        async with create_async_client(timeout=5.0) as client:
            resp = await client.get(url, headers=headers)
    except httpx.RequestError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to contact Data Dictionary permissions API: {type(exc).__name__}",
        ) from exc
    if resp.status_code != 200:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Data Dictionary permissions API returned HTTP {resp.status_code} for {policy['dataset_id']}",
        )
    try:
        payload = resp.json()
        principals = payload.get("select_principals") if isinstance(payload, dict) else None
        if not isinstance(principals, list) or any(not isinstance(principal, str) for principal in principals):
            raise ValueError("Invalid catalog permission payload")
    except ValueError as exc:
        raise HTTPException(502, "Dictionary returned an invalid SELECT principal list.") from exc
    return _normalize_groups(principals)


@router.post(
    "/api/v1/admin/datasets/{dataset_id}/preflight",
    summary="Verify dataset policy readiness, schema/columns, Entra ID groups, workloads, cache, and dry-run",
)
async def admin_preflight_dataset(
    dataset_id: str,
    request: Request,
    response: Response,
    body: PreflightRequest | None = None,
    caller: CallerIdentity = Depends(require_admin_roles(_PREFLIGHT_ROLES)),
) -> dict[str, Any]:
    cid = _correlation_id(request, response)
    _enforce_target_environment(request, required=False)
    req = body or PreflightRequest()
    store = request.app.state.store
    settings = request.app.state.settings
    governance = request.app.state.governance
    warehouse = request.app.state.warehouse

    policy = store.get_dataset_policy(dataset_id)
    if not policy:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Dataset policy not found")

    validate_identifier(policy["catalog_name"], "catalog")
    validate_identifier(policy["schema_name"], "schema")
    validate_identifier(policy["table_name"], "table")
    governance.enforce_rate_limit(caller, scope="query")

    grants = store.list_uc_grants_for_dataset(dataset_id)
    table_check = _check_table_and_columns(policy, warehouse, req.catalog_columns)
    checks = [
        _check_policy_approval(policy),
        table_check,
        _check_entra_permissions(policy, req.catalog_select_principals),
        _check_workload_bindings(dataset_id, store, settings),
        _check_cache_and_warmup(dataset_id, policy, grants) if settings.warehouse_backend == "synthetic" else {
            "name": "cache_and_warmup", "status": "skip", "detail": "Live Databricks queries bypass Redis.",
        },
        _check_curation_rules(policy, req.dq_status),
        _check_dry_run(policy, warehouse, dry_run=req.dry_run, table_check_status=table_check["status"]),
    ]
    statuses = {c["status"] for c in checks}
    overall_status = "fail" if "fail" in statuses else ("warn" if "warn" in statuses else "pass")
    ready_to_serve = overall_status != "fail" and policy.get("approval_status") == "approved"
    checked_at = utc_iso()

    governance.record_audit(
        correlation_id=cid,
        caller=caller,
        action="admin.dataset.preflight",
        resource=dataset_id,
        table_full_name=dataset_id,
        outcome="success" if overall_status != "fail" else "denied",
        details={"overall_status": overall_status, "ready_to_serve": ready_to_serve},
    )
    return {
        "dataset_id": dataset_id,
        "overall_status": overall_status,
        "ready_to_serve": ready_to_serve,
        "checked_at": checked_at,
        "checks": checks,
    }


@router.post(
    "/api/v1/admin/datasets/sync-permissions",
    summary="Synchronize Entra ID SELECT permissions from Data Dictionary catalog and invalidate changed dataset caches",
)
async def admin_sync_permissions(
    request: Request,
    response: Response,
    body: SyncPermissionsRequest | None = None,
    caller: CallerIdentity = Depends(require_admin_roles(_PREFLIGHT_ROLES)),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> dict[str, Any]:
    cid = _correlation_id(request, response)
    _enforce_target_environment(request, required=True)
    req = body or SyncPermissionsRequest()
    store = request.app.state.store
    settings = request.app.state.settings
    governance = request.app.state.governance
    qcache = getattr(request.app.state, "query_cache", None)
    payload = req.model_dump(mode="json")
    mock_caller = settings.is_mock_auth_active and caller.is_mock
    if req.permissions_by_dataset is not None and not mock_caller:
        raise HTTPException(400, "Live permission sync reads SELECT principals from Dictionary.")

    async def _op() -> tuple[int, dict[str, Any]]:
        policies = store.list_dataset_policies()
        if req.dataset_ids is not None:
            target_set = set(req.dataset_ids)
            policies = [p for p in policies if p["dataset_id"] in target_set]

        catalog_groups_by_dataset: dict[str, list[str]] = {}
        dictionary_token = caller.raw_token if mock_caller else ""
        for policy in policies:
            ds_id = policy["dataset_id"]
            if req.permissions_by_dataset is not None and ds_id in req.permissions_by_dataset:
                groups = _normalize_groups(req.permissions_by_dataset[ds_id])
            elif req.permissions_by_dataset is not None and not settings.data_dictionary_url:
                continue
            else:
                if not settings.data_dictionary_url:
                    raise HTTPException(400, "Configure DATA_DICTIONARY_URL for catalog permission sync.")
                if not dictionary_token:
                    if not settings.data_dictionary_scope or not caller.raw_token:
                        raise HTTPException(503, "Dictionary delegated credentials are unavailable.")
                    validator = request.app.state.authenticator.token_validator
                    try:
                        token = await validator.exchange_obo_token(caller.raw_token, [settings.data_dictionary_scope])
                        dictionary_token = token["access_token"]
                    except AuthError as exc:
                        raise HTTPException(502, "Unable to obtain a Dictionary delegated token.") from exc
                groups = await _fetch_catalog_principals(
                    settings=settings, policy=policy, dictionary_token=dictionary_token,
                )
            catalog_groups_by_dataset[ds_id] = groups

        synced_at = utc_iso()
        results: list[dict[str, Any]] = []
        changed_count = 0
        total_added = 0
        total_removed = 0

        for pol in policies:
            ds_id = pol["dataset_id"]
            if ds_id not in catalog_groups_by_dataset:
                continue
            catalog_groups = catalog_groups_by_dataset[ds_id]

            current_groups = _normalize_groups(pol.get("allowed_entra_groups"))
            mode = str(pol.get("permission_mode") or "catalog_sync")
            if mode == "catalog_subset":
                catalog_set = set(catalog_groups)
                next_groups = [g for g in current_groups if g in catalog_set]
            else:
                next_groups = catalog_groups

            added = [g for g in next_groups if g not in current_groups]
            removed = [g for g in current_groups if g not in next_groups]
            changed = next_groups != current_groups
            invalidated = False

            if not req.dry_run:
                if changed or pol.get("permissions_synced_at") != synced_at:
                    store.upsert_dataset_policy(
                        {
                            **pol,
                            "allowed_entra_groups": next_groups,
                            "permissions_synced_at": synced_at,
                            "updated_by": caller.email,
                        }
                    )
                if changed:
                    changed_count += 1
                    total_added += len(added)
                    total_removed += len(removed)
                    if qcache is not None:
                        invalidated = qcache.invalidate_dataset(ds_id) > 0
                    governance.record_audit(
                        correlation_id=cid,
                        caller=caller,
                        action="admin.dataset.sync_permissions",
                        resource=ds_id,
                        table_full_name=ds_id,
                        outcome="success",
                        details={
                            "permission_mode": mode,
                            "added_count": len(added),
                            "removed_count": len(removed),
                            "invalidated_cache": invalidated,
                        },
                    )
            elif changed:
                changed_count += 1
                total_added += len(added)
                total_removed += len(removed)

            results.append({
                "dataset_id": ds_id,
                "permission_mode": mode,
                "changed": changed,
                "added": added,
                "removed": removed,
                "current_groups": next_groups,
                "catalog_groups": catalog_groups,
                "invalidated_cache": invalidated,
            })

        return status.HTTP_200_OK, {
            "synced_at": synced_at,
            "dry_run": req.dry_run,
            "datasets_checked": len(results),
            "datasets_changed": changed_count,
            "total_groups_added": total_added,
            "total_groups_removed": total_removed,
            "results": results,
        }

    _code, out, replayed = await store.execute_idempotent_async(
        _op,
        actor_oid=caller.oid,
        action="POST:/api/v1/admin/datasets/sync-permissions",
        idempotency_key=idempotency_key,
        payload=payload,
    )
    if replayed:
        response.headers["X-Idempotency-Replayed"] = "true"
    return out


def _validate_admin_try_columns(
    requested_cols: list[str] | None,
    filter_cols: list[str],
    allowed_columns: list[str],
) -> list[str]:
    allowed_set = set(allowed_columns)
    for col in requested_cols or []:
        validate_identifier(col, "column")
        if col not in allowed_set:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Column '{col}' is not allowed by dataset policy",
            )
    for fcol in filter_cols:
        validate_identifier(fcol, "filter column")
        if fcol not in allowed_set:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Filter column '{fcol}' is not allowed by dataset policy",
            )
    effective = list(requested_cols) if requested_cols else list(allowed_columns)
    if not effective:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Dataset has no allowed columns configured")
    return effective


@router.post(
    "/api/v1/admin/datasets/{dataset_id}/try-query",
    summary="Execute a bounded admin sample query (max 5 rows) respecting UC grants, masks, and curation rules",
)
async def admin_try_query_dataset(
    dataset_id: str,
    request: Request,
    response: Response,
    body: AdminTryQueryRequest | None = None,
    caller: CallerIdentity = Depends(require_admin_roles(_PREFLIGHT_ROLES)),
) -> dict[str, Any]:
    start_ts = time.monotonic()
    cid = _correlation_id(request, response)
    _enforce_target_environment(request, required=False)
    req = body or AdminTryQueryRequest()
    store = request.app.state.store
    governance = request.app.state.governance
    warehouse = request.app.state.warehouse
    obo_adapter = request.app.state.obo_adapter

    policy = store.get_dataset_policy(dataset_id)
    if not policy:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Dataset policy not found")

    validate_identifier(policy["catalog_name"], "catalog")
    validate_identifier(policy["schema_name"], "schema")
    validate_identifier(policy["table_name"], "table")
    governance.enforce_rate_limit(caller, scope="query")

    allowed_cols = list(policy.get("allowed_columns") or [])
    _validate_admin_try_columns(req.columns, [f.column for f in req.filters], allowed_cols)
    resolved_cols, effective_filters, effective_order_by, curated_ps = resolve_curated_query_params(
        policy=policy,
        requested_columns=req.columns,
        requested_filters=req.filters,
        requested_order_by=req.order_by,
        requested_page_size=min(5, max(1, req.page_size)),
        preset_name=req.preset_name,
    )
    effective_cols = _validate_admin_try_columns(
        resolved_cols, [f.column for f in effective_filters], allowed_cols
    )
    capped_ps = min(5, max(1, curated_ps))
    quotas = store.get_quotas(caller.oid)
    qcache = getattr(request.app.state, "query_cache", None)
    effective_policy = await apply_uc_cache_scope(
        qcache=qcache,
        warehouse=warehouse,
        caller=caller,
        catalog=policy["catalog_name"],
        schema=policy["schema_name"],
        table=policy["table_name"],
        policy=policy,
    )
    cache_fp = compute_canonical_cache_fingerprint(
        table_full_name=dataset_id,
        columns=effective_cols,
        filters=[f.model_dump(mode="json") for f in effective_filters],
        page_size=capped_ps,
        order_by=[s.model_dump(mode="json") for s in effective_order_by],
        operation="query",
    )
    lookup = qcache.lookup(caller=caller, policy=effective_policy, fingerprint=cache_fp, offset=0) if qcache is not None else None
    freshness = resolve_data_freshness(request, effective_policy)
    if lookup is not None and lookup.status in {"HIT", "STALE"} and lookup.result is not None:
        reproj_rows = qcache.reproject_rows(lookup.result.rows, effective_cols)
        apply_hit_headers(response, lookup=lookup, freshness=freshness, policy=effective_policy)
        latency_ms = int((time.monotonic() - start_ts) * 1000)
        governance.record_audit(
            correlation_id=cid,
            caller=caller,
            action="admin.dataset.try_query",
            resource=dataset_id,
            table_full_name=dataset_id,
            query_id=lookup.result.query_id,
            rows_returned=len(reproj_rows),
            bytes_returned=lookup.result.byte_count,
            latency_ms=latency_ms,
            outcome="success",
            details={"page_size": capped_ps, "preset_name": req.preset_name, "cache_status": lookup.status.lower()},
        )
        return {
            "query_id": lookup.result.query_id,
            "table": dataset_id,
            "snapshot_id": lookup.result.snapshot_id,
            "columns": effective_cols,
            "rows": reproj_rows,
            "row_count": len(reproj_rows),
            "page_size": capped_ps,
            "has_more": lookup.result.has_more,
            "masked_columns": lookup.result.masked_columns,
            "applied_row_filters": lookup.result.applied_row_filters,
        }

    scoped_token = await obo_adapter.exchange_for_databricks(caller)
    extra_kwargs: dict[str, Any] = {"order_by": effective_order_by} if effective_order_by else {}
    with governance.execution_slot(caller, execution_type="query", enforce_limit=False):
        res = await warehouse.execute_query(
            caller=caller,
            scoped_token=scoped_token,
            catalog=policy["catalog_name"],
            schema=policy["schema_name"],
            table=policy["table_name"],
            columns=effective_cols,
            filters=effective_filters,
            offset=0,
            limit=capped_ps,
            timeout_seconds=min(30, int(quotas.get("query_timeout_seconds") or 30)),
            **extra_kwargs,
        )

    freshness = resolve_data_freshness(request, effective_policy, snapshot_id=res.snapshot_id)
    store_and_annotate_cache(
        qcache=qcache,
        lookup=lookup,
        caller=caller,
        policy=effective_policy,
        cache_fp=cache_fp,
        wrapped_result=res,
        response=response,
        freshness=freshness,
    )
    if "ETag" not in response.headers:
        response.headers["ETag"] = f'W/"{dataset_id}:admin-try:{res.query_id}"'
    apply_lifecycle_headers(response, effective_policy)

    latency_ms = int((time.monotonic() - start_ts) * 1000)
    governance.record_audit(
        correlation_id=cid,
        caller=caller,
        action="admin.dataset.try_query",
        resource=dataset_id,
        table_full_name=dataset_id,
        query_id=res.query_id,
        rows_returned=len(res.rows),
        bytes_returned=res.byte_count,
        latency_ms=latency_ms,
        outcome="success",
        details={
            "page_size": capped_ps,
            "preset_name": req.preset_name,
            "masked_columns": res.masked_columns,
            "cache_status": response.headers.get("X-Cache", "BYPASS").lower(),
        },
    )
    return {
        "query_id": res.query_id,
        "table": dataset_id,
        "snapshot_id": res.snapshot_id,
        "columns": res.columns,
        "rows": res.rows,
        "row_count": len(res.rows),
        "page_size": capped_ps,
        "has_more": res.has_more,
        "masked_columns": res.masked_columns,
        "applied_row_filters": res.applied_row_filters,
    }
