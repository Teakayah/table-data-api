"""Admin endpoints for managed workload registrations and quota configurations."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status

from src.auth import READER_ADMIN_ROLES, STEWARD_APPROVER_ROLES, CallerIdentity, require_admin_roles
from src.routers.management_common import (
    _correlation_id,
    _enforce_target_environment,
    _run_idempotent,
)
from src.schemas.management import (
    QuotaConfigResponse,
    QuotaUpdateRequest,
    WorkloadCreateRequest,
    WorkloadResponse,
    WorkloadUpdateRequest,
)

router = APIRouter()


@router.get(
    "/api/v1/admin/workloads",
    response_model=list[WorkloadResponse],
    summary="List registered managed workloads",
)
async def admin_list_workloads(
    request: Request,
    response: Response,
    caller: CallerIdentity = Depends(require_admin_roles(READER_ADMIN_ROLES)),
) -> list[WorkloadResponse]:
    _correlation_id(request, response)
    _enforce_target_environment(request, required=False)
    return [WorkloadResponse(**w) for w in request.app.state.store.list_workloads()]


@router.post(
    "/api/v1/admin/workloads",
    response_model=WorkloadResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a managed workload mapping Entra app_id to UC principal",
)
async def admin_create_workload(
    body: WorkloadCreateRequest,
    request: Request,
    response: Response,
    caller: CallerIdentity = Depends(require_admin_roles(STEWARD_APPROVER_ROLES)),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> WorkloadResponse:
    cid = _correlation_id(request, response)
    _enforce_target_environment(request, required=True)
    store = request.app.state.store
    governance = request.app.state.governance
    action = "POST:/api/v1/admin/workloads"
    payload = body.model_dump(mode="json")

    def _op() -> tuple[int, dict[str, Any]]:
        wl_data = dict(payload)
        if not wl_data.get("name"):
            wl_data["name"] = body.uc_principal or body.entra_app_id
        created = store.upsert_workload({**wl_data, "created_by": caller.email})
        governance.record_audit(
            correlation_id=cid,
            caller=caller,
            action="admin.workload.create",
            resource=created["workload_id"],
            outcome="success",
            details={"entra_app_id": created["entra_app_id"], "uc_principal": created["uc_principal"]},
        )
        return status.HTTP_201_CREATED, created

    result = _run_idempotent(
        request,
        response,
        actor_oid=caller.oid,
        action=action,
        idempotency_key=idempotency_key,
        payload=payload,
        operation=_op,
    )
    return WorkloadResponse(**result)


@router.put(
    "/api/v1/admin/workloads",
    response_model=WorkloadResponse,
    summary="Update or upsert a managed workload registration by body",
)
async def admin_update_workload_by_body(
    body: WorkloadUpdateRequest,
    request: Request,
    response: Response,
    caller: CallerIdentity = Depends(require_admin_roles(STEWARD_APPROVER_ROLES)),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> WorkloadResponse:
    cid = _correlation_id(request, response)
    _enforce_target_environment(request, required=True)
    store = request.app.state.store
    governance = request.app.state.governance
    action = "PUT:/api/v1/admin/workloads"
    payload = body.model_dump(mode="json")

    def _op() -> tuple[int, dict[str, Any]]:
        existing = None
        if body.workload_id:
            existing = store.get_workload(body.workload_id)
        if existing is None and body.entra_app_id:
            existing = store.get_workload_by_app_id(body.entra_app_id)
        if existing is None:
            if not body.entra_app_id or not body.uc_principal:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Workload not found")
            existing = {"created_by": caller.email, "name": body.name or body.uc_principal}

        updates = {k: v for k, v in payload.items() if v is not None}
        updated = store.upsert_workload({**existing, **updates})
        governance.record_audit(
            correlation_id=cid,
            caller=caller,
            action="admin.workload.update",
            resource=updated["workload_id"],
            outcome="success",
            details={"status": updated["status"]},
        )
        return status.HTTP_200_OK, updated

    result = _run_idempotent(
        request,
        response,
        actor_oid=caller.oid,
        action=action,
        idempotency_key=idempotency_key,
        payload=payload,
        operation=_op,
    )
    return WorkloadResponse(**result)


@router.put(
    "/api/v1/admin/workloads/{workload_id}",
    response_model=WorkloadResponse,
    summary="Update or revoke a managed workload registration",
)
async def admin_update_workload(
    workload_id: str,
    body: WorkloadUpdateRequest,
    request: Request,
    response: Response,
    caller: CallerIdentity = Depends(require_admin_roles(STEWARD_APPROVER_ROLES)),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> WorkloadResponse:
    cid = _correlation_id(request, response)
    _enforce_target_environment(request, required=True)
    store = request.app.state.store
    governance = request.app.state.governance
    action = f"PUT:/api/v1/admin/workloads/{workload_id}"
    payload = body.model_dump(mode="json")

    def _op() -> tuple[int, dict[str, Any]]:
        existing = store.get_workload(workload_id)
        if not existing:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Workload not found")
        updates = {k: v for k, v in payload.items() if v is not None}
        updated = store.upsert_workload({**existing, **updates})
        governance.record_audit(
            correlation_id=cid,
            caller=caller,
            action="admin.workload.update",
            resource=workload_id,
            outcome="success",
            details={"status": updated["status"]},
        )
        return status.HTTP_200_OK, updated

    result = _run_idempotent(
        request,
        response,
        actor_oid=caller.oid,
        action=action,
        idempotency_key=idempotency_key,
        payload=payload,
        operation=_op,
    )
    return WorkloadResponse(**result)


@router.delete(
    "/api/v1/admin/workloads/{workload_id}",
    summary="Delete a managed workload registration",
)
async def admin_delete_workload(
    workload_id: str,
    request: Request,
    response: Response,
    caller: CallerIdentity = Depends(require_admin_roles(STEWARD_APPROVER_ROLES)),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> dict[str, Any]:
    cid = _correlation_id(request, response)
    _enforce_target_environment(request, required=True)
    store = request.app.state.store
    governance = request.app.state.governance
    action = f"DELETE:/api/v1/admin/workloads/{workload_id}"
    payload = {"workload_id": workload_id}

    def _op() -> tuple[int, dict[str, Any]]:
        deleted = store.delete_workload(workload_id)
        if not deleted:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Workload not found")
        res = {"deleted": True, "workload_id": workload_id}
        governance.record_audit(
            correlation_id=cid,
            caller=caller,
            action="admin.workload.delete",
            resource=workload_id,
            outcome="success",
        )
        return status.HTTP_200_OK, res

    return _run_idempotent(
        request,
        response,
        actor_oid=caller.oid,
        action=action,
        idempotency_key=idempotency_key,
        payload=payload,
        operation=_op,
    )


def _quota_response(raw: dict[str, Any]) -> QuotaConfigResponse:
    return QuotaConfigResponse(
        **raw,
        max_concurrent_queries_per_caller=raw["max_concurrent_queries"],
        max_concurrent_exports_per_caller=raw["max_concurrent_exports"],
        default_query_timeout_seconds=raw["query_timeout_seconds"],
    )


@router.get(
    "/api/v1/admin/quotas",
    response_model=QuotaConfigResponse,
    summary="Read active query and export quotas",
)
async def admin_get_quotas(
    request: Request,
    response: Response,
    scope: str = Query(default="default"),
    caller: CallerIdentity = Depends(require_admin_roles(READER_ADMIN_ROLES)),
) -> QuotaConfigResponse:
    _correlation_id(request, response)
    _enforce_target_environment(request, required=False)
    return _quota_response(request.app.state.store.get_quotas(scope))


@router.put(
    "/api/v1/admin/quotas",
    response_model=QuotaConfigResponse,
    summary="Update query and export concurrency/row/byte quotas",
)
async def admin_update_quotas(
    body: QuotaUpdateRequest,
    request: Request,
    response: Response,
    caller: CallerIdentity = Depends(require_admin_roles(STEWARD_APPROVER_ROLES)),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> QuotaConfigResponse:
    cid = _correlation_id(request, response)
    _enforce_target_environment(request, required=True)
    store = request.app.state.store
    governance = request.app.state.governance
    action = "PUT:/api/v1/admin/quotas"
    payload = body.model_dump(mode="json")

    def _op() -> tuple[int, dict[str, Any]]:
        raw_updates = {k: v for k, v in payload.items() if v is not None and k != "scope"}
        alias_map = {
            "max_concurrent_queries_per_caller": "max_concurrent_queries",
            "max_concurrent_exports_per_caller": "max_concurrent_exports",
            "default_query_timeout_seconds": "query_timeout_seconds",
        }
        updates: dict[str, Any] = {}
        for k, v in raw_updates.items():
            canonical_k = alias_map.get(k, k)
            if canonical_k not in updates or k == canonical_k:
                updates[canonical_k] = v

        updated = store.update_quotas(updates, updated_by=caller.email, scope=body.scope)
        governance.record_audit(
            correlation_id=cid,
            caller=caller,
            action="admin.quotas.update",
            resource=body.scope,
            outcome="success",
            details=updates,
        )
        return status.HTTP_200_OK, updated

    result = _run_idempotent(
        request,
        response,
        actor_oid=caller.oid,
        action=action,
        idempotency_key=idempotency_key,
        payload=payload,
        operation=_op,
    )
    return _quota_response(result)
