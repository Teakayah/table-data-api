"""Admin endpoints for dataset policy and synthetic Unity Catalog grant management."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status

from src.auth import READER_ADMIN_ROLES, STEWARD_APPROVER_ROLES, CallerIdentity, require_admin_roles
from src.routers.management_common import (
    _correlation_id,
    _enforce_target_environment,
    _run_idempotent,
)
from src.schemas.management import (
    DatasetPolicyCreateRequest,
    DatasetPolicyResponse,
    DatasetPolicyUpdateRequest,
    GrantUpsertRequest,
)

router = APIRouter()


@router.get(
    "/api/v1/admin/datasets",
    response_model=list[DatasetPolicyResponse],
    summary="List all dataset policies",
)
async def admin_list_datasets(
    request: Request,
    response: Response,
    caller: CallerIdentity = Depends(require_admin_roles(READER_ADMIN_ROLES)),
) -> list[DatasetPolicyResponse]:
    _correlation_id(request, response)
    _enforce_target_environment(request, required=False)
    return [DatasetPolicyResponse(**d) for d in request.app.state.store.list_dataset_policies()]


@router.post(
    "/api/v1/admin/datasets",
    response_model=DatasetPolicyResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create or register a dataset policy",
)
async def admin_create_dataset(
    body: DatasetPolicyCreateRequest,
    request: Request,
    response: Response,
    caller: CallerIdentity = Depends(require_admin_roles(STEWARD_APPROVER_ROLES)),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> DatasetPolicyResponse:
    cid = _correlation_id(request, response)
    _enforce_target_environment(request, required=True)
    store = request.app.state.store
    governance = request.app.state.governance
    action = "POST:/api/v1/admin/datasets"
    payload = body.model_dump(mode="json")

    def _op() -> tuple[int, dict[str, Any]]:
        resolved = body.resolved_fields()
        dataset_id = f"{resolved['catalog_name']}.{resolved['schema_name']}.{resolved['table_name']}"
        created = store.upsert_dataset_policy(
            {
                **resolved,
                "dataset_id": dataset_id,
                "updated_by": caller.email,
            }
        )
        governance.record_audit(
            correlation_id=cid,
            caller=caller,
            action="admin.dataset.upsert",
            resource=dataset_id,
            table_full_name=dataset_id,
            outcome="success",
            details={"approval_status": created["approval_status"], "classification": created["classification"]},
        )
        if (qcache := getattr(request.app.state, "query_cache", None)) is not None:
            qcache.invalidate_dataset(dataset_id)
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
    return DatasetPolicyResponse(**result)


@router.put(
    "/api/v1/admin/datasets",
    response_model=DatasetPolicyResponse,
    summary="Upsert a dataset policy by body catalog/schema/table",
)
async def admin_upsert_dataset_put(
    body: DatasetPolicyCreateRequest,
    request: Request,
    response: Response,
    caller: CallerIdentity = Depends(require_admin_roles(STEWARD_APPROVER_ROLES)),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> DatasetPolicyResponse:
    cid = _correlation_id(request, response)
    _enforce_target_environment(request, required=True)
    store = request.app.state.store
    governance = request.app.state.governance
    resolved = body.resolved_fields()
    dataset_id = f"{resolved['catalog_name']}.{resolved['schema_name']}.{resolved['table_name']}"
    action = f"PUT:/api/v1/admin/datasets:{dataset_id}"
    payload = body.model_dump(mode="json")

    def _op() -> tuple[int, dict[str, Any]]:
        existing = store.get_dataset_policy(dataset_id) or {}
        if not resolved["allowed_columns"] and existing.get("allowed_columns"):
            resolved["allowed_columns"] = existing["allowed_columns"]
        updated = store.upsert_dataset_policy(
            {
                **existing,
                **resolved,
                "dataset_id": dataset_id,
                "updated_by": caller.email,
            }
        )
        governance.record_audit(
            correlation_id=cid,
            caller=caller,
            action="admin.dataset.update",
            resource=dataset_id,
            table_full_name=dataset_id,
            outcome="success",
            details={"approval_status": updated["approval_status"]},
        )
        if (qcache := getattr(request.app.state, "query_cache", None)) is not None:
            qcache.invalidate_dataset(dataset_id)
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
    return DatasetPolicyResponse(**result)


@router.put(
    "/api/v1/admin/datasets/{dataset_id}",
    response_model=DatasetPolicyResponse,
    summary="Update or approve/revoke a dataset policy",
)
async def admin_update_dataset(
    dataset_id: str,
    body: DatasetPolicyUpdateRequest,
    request: Request,
    response: Response,
    caller: CallerIdentity = Depends(require_admin_roles(STEWARD_APPROVER_ROLES)),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> DatasetPolicyResponse:
    cid = _correlation_id(request, response)
    _enforce_target_environment(request, required=True)
    store = request.app.state.store
    governance = request.app.state.governance
    action = f"PUT:/api/v1/admin/datasets/{dataset_id}"
    payload = body.model_dump(mode="json")

    def _op() -> tuple[int, dict[str, Any]]:
        existing = store.get_dataset_policy(dataset_id)
        if not existing:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Dataset policy not found")
        updates = {k: v for k, v in payload.items() if v is not None}
        merged = {**existing, **updates, "updated_by": caller.email}
        updated = store.upsert_dataset_policy(merged)
        governance.record_audit(
            correlation_id=cid,
            caller=caller,
            action="admin.dataset.update",
            resource=dataset_id,
            table_full_name=dataset_id,
            outcome="success",
            details={"approval_status": updated["approval_status"]},
        )
        if (qcache := getattr(request.app.state, "query_cache", None)) is not None:
            qcache.invalidate_dataset(dataset_id)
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
    return DatasetPolicyResponse(**result)


@router.put(
    "/api/v1/admin/grants",
    summary="Upsert or revoke a Unity Catalog synthetic grant (for local governance testing)",
)
async def admin_upsert_grant(
    body: GrantUpsertRequest,
    request: Request,
    response: Response,
    caller: CallerIdentity = Depends(require_admin_roles(STEWARD_APPROVER_ROLES)),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> dict[str, Any]:
    cid = _correlation_id(request, response)
    _enforce_target_environment(request, required=True)
    settings = request.app.state.settings
    if settings.warehouse_backend != "synthetic" or settings.environment != "development":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Synthetic UC grant management is only permitted in development with synthetic backend",
        )

    store = request.app.state.store
    governance = request.app.state.governance
    action = f"PUT:/api/v1/admin/grants:{body.principal}:{body.dataset_id}"
    payload = body.model_dump(mode="json")

    async def _op() -> tuple[int, dict[str, Any]]:
        grant = store.set_uc_grant(
            principal=body.principal,
            dataset_id=body.dataset_id,
            privilege=body.privilege,
            row_filter=body.row_filter,
            masked_columns=body.masked_columns,
            status=body.status,
        )
        governance.record_audit(
            correlation_id=cid,
            caller=caller,
            action="admin.grant.upsert",
            resource=f"{body.principal}:{body.dataset_id}",
            table_full_name=body.dataset_id,
            outcome="success",
            details={"status": body.status},
        )
        if (qcache := getattr(request.app.state, "query_cache", None)) is not None:
            qcache.invalidate_dataset(body.dataset_id)
        return status.HTTP_200_OK, grant

    _code, grant, replayed = await store.execute_idempotent_async(
        _op,
        actor_oid=caller.oid,
        action=action,
        idempotency_key=idempotency_key,
        payload=payload,
    )
    if replayed:
        response.headers["X-Idempotency-Replayed"] = "true"
    return grant
