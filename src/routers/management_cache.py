"""Admin endpoints for daily cache refresh, dataset pre-warming, invalidation, and hot queries."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from platform_core.auth import AuthError
from pydantic import BaseModel, Field

from src.auth import OPERATOR_ROLES, READER_ADMIN_ROLES, STEWARD_APPROVER_ROLES, CallerIdentity, require_admin_roles
from src.governance import validate_identifier
from src.routers.management_common import _correlation_id, _enforce_target_environment, _run_idempotent

router = APIRouter(tags=["Management & Onboarding"])
_CACHE_ADMIN_ROLES = OPERATOR_ROLES | STEWARD_APPROVER_ROLES


class CacheRefreshRequest(BaseModel):
    dataset_ids: list[str] | None = Field(default=None, max_length=200)
    trigger: str = Field(default="daily_etl", min_length=1, max_length=64)
    async_mode: bool = False
    dq_status_by_dataset: dict[str, str] | None = None


class DatasetWarmRequest(BaseModel):
    trigger: str = Field(default="manual", min_length=1, max_length=64)
    dq_status: str | None = None


async def _resolve_dq_statuses(
    *,
    settings: Any,
    policies: list[dict[str, Any]],
    explicit: dict[str, str] | None,
    caller_token: str,
    caller: CallerIdentity | None = None,
    token_validator: Any = None,
) -> dict[str, str]:
    statuses = dict(explicit or {})
    base_url = (getattr(settings, "data_dictionary_url", "") or "").rstrip("/")
    if not base_url:
        return statuses
    targets = [
        p for p in policies
        if p.get("require_dq_pass") and p["dataset_id"] not in statuses
    ]
    if not targets:
        return statuses

    is_mock = bool(getattr(settings, "is_mock_auth_active", False) and (caller is None or caller.is_mock))
    outbound_token = ""
    if is_mock:
        outbound_token = caller_token
    elif caller_token and getattr(settings, "data_dictionary_scope", "") and token_validator is not None:
        try:
            exchanged = await token_validator.exchange_obo_token(caller_token, [settings.data_dictionary_scope])
            outbound_token = str(exchanged.get("access_token") or "")
        except AuthError:
            return statuses
    else:
        return statuses

    headers = {"Authorization": f"Bearer {outbound_token}"} if outbound_token else {}
    try:
        async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
            for pol in targets:
                cat = quote(validate_identifier(str(pol["catalog_name"]), "catalog"), safe="")
                sch = quote(validate_identifier(str(pol["schema_name"]), "schema"), safe="")
                tbl = quote(validate_identifier(str(pol["table_name"]), "table"), safe="")
                resp = await client.get(f"{base_url}/api/v1/tables/{cat}/{sch}/{tbl}", headers=headers)
                if resp.status_code == 200:
                    dq = resp.json().get("dq_status")
                    if dq:
                        statuses[pol["dataset_id"]] = str(dq)
    except httpx.HTTPError:
        return statuses
    return statuses


@router.post(
    "/api/v1/admin/cache/refresh",
    summary="Trigger Blue/Green daily cache refresh & pre-warming (all or selected datasets)",
)
async def admin_refresh_cache(
    request: Request,
    response: Response,
    body: CacheRefreshRequest | None = None,
    caller: CallerIdentity = Depends(require_admin_roles(_CACHE_ADMIN_ROLES)),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> dict[str, Any]:
    cid = _correlation_id(request, response)
    _enforce_target_environment(request, required=True)
    req = body or CacheRefreshRequest()
    store = request.app.state.store
    settings = request.app.state.settings
    governance = request.app.state.governance
    qcache = request.app.state.query_cache
    warehouse = request.app.state.warehouse
    payload = req.model_dump(mode="json")

    async def _op() -> tuple[int, dict[str, Any]]:
        policies = store.list_dataset_policies(approval_status="approved")
        validator = getattr(getattr(request.app.state, "authenticator", None), "token_validator", None)
        dq_statuses = await _resolve_dq_statuses(
            settings=settings,
            policies=policies,
            explicit=req.dq_status_by_dataset,
            caller_token=caller.raw_token,
            caller=caller,
            token_validator=validator,
        )
        if req.async_mode and qcache.results_enabled:
            job_id = qcache.enqueue_warmup(
                dataset_ids=req.dataset_ids,
                trigger=req.trigger,
                requested_by=caller.email,
                dq_status_by_dataset=dq_statuses,
            )
            res = {"status": "queued", "job_id": job_id, "trigger": req.trigger, "dataset_ids": req.dataset_ids}
            governance.record_audit(
                correlation_id=cid,
                caller=caller,
                action="admin.cache.refresh",
                resource=job_id,
                outcome="success",
                details={"async_mode": True, "trigger": req.trigger},
            )
            return status.HTTP_202_ACCEPTED, res

        grants_by_ds = {
            pol["dataset_id"]: store.list_uc_grants_for_dataset(pol["dataset_id"])
            for pol in policies
        }
        quotas = store.get_quotas("default")
        res = await qcache.refresh_all(
            policies=policies,
            warehouse=warehouse,
            dataset_ids=req.dataset_ids,
            max_rows_per_query=int(quotas["max_rows_per_query"]),
            query_timeout_seconds=int(quotas["query_timeout_seconds"]),
            tenant_id=settings.tenant_id,
            trigger=req.trigger,
            grants_by_dataset=grants_by_ds,
            dq_status_by_dataset=dq_statuses,
        )
        governance.record_audit(
            correlation_id=cid,
            caller=caller,
            action="admin.cache.refresh",
            resource="all" if not req.dataset_ids else ",".join(req.dataset_ids[:5]),
            outcome="success",
            details={
                "status": res["status"],
                "datasets_processed": res["datasets_processed"],
                "pages_warmed": res["pages_warmed"],
                "trigger": req.trigger,
            },
        )
        return status.HTTP_200_OK, res

    code, out, replayed = await store.execute_idempotent_async(
        _op,
        actor_oid=caller.oid,
        action="POST:/api/v1/admin/cache/refresh",
        idempotency_key=idempotency_key,
        payload=payload,
    )
    response.status_code = code
    if replayed:
        response.headers["X-Idempotency-Replayed"] = "true"
    return out


@router.post(
    "/api/v1/admin/datasets/{dataset_id}/cache/warm",
    summary="Pre-warm one dataset into staging epoch and flip atomically",
)
async def admin_warm_dataset(
    dataset_id: str,
    request: Request,
    response: Response,
    body: DatasetWarmRequest | None = None,
    caller: CallerIdentity = Depends(require_admin_roles(_CACHE_ADMIN_ROLES)),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> dict[str, Any]:
    cid = _correlation_id(request, response)
    _enforce_target_environment(request, required=True)
    req = body or DatasetWarmRequest()
    store = request.app.state.store
    settings = request.app.state.settings
    governance = request.app.state.governance
    qcache = request.app.state.query_cache
    warehouse = request.app.state.warehouse
    payload = {"dataset_id": dataset_id, **req.model_dump(mode="json")}

    async def _op() -> tuple[int, dict[str, Any]]:
        policy = store.get_dataset_policy(dataset_id)
        if not policy:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Dataset policy not found")
        quotas = store.get_quotas("default")
        validator = getattr(getattr(request.app.state, "authenticator", None), "token_validator", None)
        dq_statuses = await _resolve_dq_statuses(
            settings=settings,
            policies=[policy],
            explicit={dataset_id: req.dq_status} if req.dq_status else None,
            caller_token=caller.raw_token,
            caller=caller,
            token_validator=validator,
        )
        res = await qcache.warm_dataset(
            dataset_id=dataset_id,
            policy=policy,
            warehouse=warehouse,
            max_rows_per_query=int(quotas["max_rows_per_query"]),
            query_timeout_seconds=int(quotas["query_timeout_seconds"]),
            tenant_id=settings.tenant_id,
            trigger=req.trigger,
            uc_grants=store.list_uc_grants_for_dataset(dataset_id),
            dq_status=dq_statuses.get(dataset_id),
        )
        governance.record_audit(
            correlation_id=cid,
            caller=caller,
            action="admin.cache.warm",
            resource=dataset_id,
            table_full_name=dataset_id,
            outcome="success",
            details={"status": res.get("status"), "pages_warmed": res.get("pages_warmed", 0)},
        )
        return status.HTTP_200_OK, res

    _code, out, replayed = await store.execute_idempotent_async(
        _op,
        actor_oid=caller.oid,
        action=f"POST:/api/v1/admin/datasets/{dataset_id}/cache/warm",
        idempotency_key=idempotency_key,
        payload=payload,
    )
    if replayed:
        response.headers["X-Idempotency-Replayed"] = "true"
    return out


@router.post(
    "/api/v1/admin/datasets/{dataset_id}/cache/invalidate",
    summary="Invalidate all cached pages for a dataset in O(1) via epoch bump",
)
async def admin_invalidate_dataset_cache(
    dataset_id: str,
    request: Request,
    response: Response,
    caller: CallerIdentity = Depends(require_admin_roles(_CACHE_ADMIN_ROLES)),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> dict[str, Any]:
    cid = _correlation_id(request, response)
    _enforce_target_environment(request, required=True)
    store = request.app.state.store
    governance = request.app.state.governance
    qcache = request.app.state.query_cache

    def _op() -> tuple[int, dict[str, Any]]:
        if not store.get_dataset_policy(dataset_id):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Dataset policy not found")
        new_epoch = qcache.invalidate_dataset(dataset_id)
        if not new_epoch:
            raise HTTPException(503, "Could not invalidate the dataset cache.")
        governance.record_audit(
            correlation_id=cid,
            caller=caller,
            action="admin.cache.invalidate",
            resource=dataset_id,
            table_full_name=dataset_id,
            outcome="success",
            details={"active_epoch": new_epoch},
        )
        return status.HTTP_200_OK, {"dataset_id": dataset_id, "active_epoch": new_epoch, "invalidated": True}

    return _run_idempotent(
        request,
        response,
        actor_oid=caller.oid,
        action=f"POST:/api/v1/admin/datasets/{dataset_id}/cache/invalidate",
        idempotency_key=idempotency_key,
        payload={"dataset_id": dataset_id},
        operation=_op,
    )


@router.get(
    "/api/v1/admin/datasets/{dataset_id}/cache/hot-queries",
    summary="List top normalized hot query shapes observed for a dataset",
)
async def admin_dataset_hot_queries(
    dataset_id: str,
    request: Request,
    response: Response,
    limit: int = Query(default=10, ge=1, le=30),
    caller: CallerIdentity = Depends(require_admin_roles(READER_ADMIN_ROLES)),
) -> list[dict[str, Any]]:
    _correlation_id(request, response)
    _enforce_target_environment(request, required=False)
    if not request.app.state.store.get_dataset_policy(dataset_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Dataset policy not found")
    return request.app.state.query_cache.get_hot_queries(dataset_id, limit=limit)
