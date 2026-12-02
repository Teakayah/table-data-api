"""Developer onboarding and Scoped Admin / Stewardship endpoints."""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field

from src.auth import (
    OPERATOR_ROLES,
    READER_ADMIN_ROLES,
    STEWARD_APPROVER_ROLES,
    CallerIdentity,
    require_admin_roles,
)
from src.store import utc_iso

router = APIRouter(tags=["Management & Onboarding"])


# ------------------------------------------------------------------
# Pydantic Schemas
# ------------------------------------------------------------------
class ServiceStatusResponse(BaseModel):
    service: str
    environment: str
    version: str
    git_sha: str
    status: Literal["healthy", "degraded", "unavailable"]
    checked_at: str
    last_successful_sync_at: str | None = None
    last_failure: str | None = None
    metrics: dict[str, Any] = Field(default_factory=dict)
    diagnostics_url: str


class AuditEventResponse(BaseModel):
    event_id: str
    correlation_id: str
    service: str
    environment: str
    actor_email: str
    actor_role: str
    action: str
    resource: str
    outcome: str
    created_at: str
    details: dict[str, Any] = Field(default_factory=dict)


class DatasetPolicyCreateRequest(BaseModel):
    catalog_name: str | None = Field(default=None, min_length=1, max_length=128)
    schema_name: str | None = Field(default=None, min_length=1, max_length=128)
    table_name: str | None = Field(default=None, min_length=1, max_length=128)
    catalog: str | None = Field(default=None, min_length=1, max_length=128)
    schema_alias: str | None = Field(default=None, alias="schema", min_length=1, max_length=128)
    table: str | None = Field(default=None, min_length=1, max_length=128)
    classification: Literal["public", "internal", "restricted", "confidential"] = "internal"
    allowed_columns: list[str] = Field(default_factory=list)
    max_page_size: int = Field(default=100, ge=1, le=5000)
    export_enabled: bool = True
    max_export_rows: int = Field(default=50000, ge=0, le=1000000)
    max_export_bytes: int = Field(default=10485760, ge=0, le=536870912)
    approval_status: Literal["pending", "approved", "revoked"] | None = None
    status: Literal["pending", "approved", "revoked"] | None = None
    description: str = ""
    steward_email: str = ""

    model_config = {"populate_by_name": True}

    def resolved_fields(self) -> dict[str, Any]:
        cat = self.catalog_name or self.catalog
        sch = self.schema_name or self.schema_alias
        tbl = self.table_name or self.table
        if not cat or not sch or not tbl:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="catalog_name/catalog, schema_name/schema, and table_name/table are required",
            )
        return {
            "catalog_name": cat,
            "schema_name": sch,
            "table_name": tbl,
            "classification": self.classification,
            "allowed_columns": list(self.allowed_columns),
            "max_page_size": self.max_page_size,
            "export_enabled": self.export_enabled,
            "max_export_rows": self.max_export_rows,
            "max_export_bytes": self.max_export_bytes,
            "approval_status": self.approval_status or self.status or "pending",
            "description": self.description,
            "steward_email": self.steward_email,
        }


class DatasetPolicyUpdateRequest(BaseModel):
    classification: Literal["public", "internal", "restricted", "confidential"] | None = None
    allowed_columns: list[str] | None = Field(default=None, min_length=1)
    max_page_size: int | None = Field(default=None, ge=1, le=1000)
    export_enabled: bool | None = None
    max_export_rows: int | None = Field(default=None, ge=1, le=1000000)
    max_export_bytes: int | None = Field(default=None, ge=1024, le=536870912)
    approval_status: Literal["pending", "approved", "revoked"] | None = None
    description: str | None = None
    steward_email: str | None = None


class DatasetPolicyResponse(BaseModel):
    dataset_id: str
    catalog_name: str
    schema_name: str
    table_name: str
    classification: str
    allowed_columns: list[str]
    max_page_size: int
    export_enabled: bool
    max_export_rows: int
    max_export_bytes: int
    approval_status: str
    description: str
    steward_email: str
    updated_by: str
    updated_at: str


class WorkloadCreateRequest(BaseModel):
    workload_id: str | None = None
    name: str | None = Field(default=None, max_length=128)
    entra_app_id: str = Field(..., min_length=1, max_length=128)
    uc_principal: str = Field(..., min_length=1, max_length=128)
    allowed_datasets: list[str] = Field(default_factory=list)
    status: Literal["active", "revoked"] = "active"
    description: str = ""


class WorkloadUpdateRequest(BaseModel):
    workload_id: str | None = None
    name: str | None = None
    entra_app_id: str | None = None
    uc_principal: str | None = None
    allowed_datasets: list[str] | None = None
    status: Literal["active", "revoked"] | None = None
    description: str | None = None


class WorkloadResponse(BaseModel):
    workload_id: str
    name: str
    entra_app_id: str
    uc_principal: str
    allowed_datasets: list[str]
    status: str
    description: str
    created_by: str
    updated_at: str


class QuotaConfigResponse(BaseModel):
    scope: str
    max_concurrent_queries: int
    max_concurrent_exports: int
    max_rows_per_query: int
    max_bytes_per_query: int
    query_timeout_seconds: int
    warehouse_max_concurrency: int
    updated_by: str
    updated_at: str
    max_concurrent_queries_per_caller: int | None = None
    max_concurrent_exports_per_caller: int | None = None
    default_query_timeout_seconds: int | None = None


class QuotaUpdateRequest(BaseModel):
    scope: str = "default"
    max_concurrent_queries: int | None = Field(default=None, ge=1, le=100)
    max_concurrent_exports: int | None = Field(default=None, ge=1, le=50)
    max_rows_per_query: int | None = Field(default=None, ge=1, le=100000)
    max_bytes_per_query: int | None = Field(default=None, ge=1024, le=1073741824)
    query_timeout_seconds: int | None = Field(default=None, ge=1, le=600)
    warehouse_max_concurrency: int | None = Field(default=None, ge=1, le=500)
    max_concurrent_queries_per_caller: int | None = Field(default=None, ge=1, le=100)
    max_concurrent_exports_per_caller: int | None = Field(default=None, ge=1, le=50)
    default_query_timeout_seconds: int | None = Field(default=None, ge=1, le=600)


class GrantUpsertRequest(BaseModel):
    principal: str = Field(..., min_length=1, max_length=128)
    dataset_id: str = Field(..., min_length=1, max_length=386)
    privilege: Literal["SELECT"] = "SELECT"
    row_filter: dict[str, list[Any]] = Field(default_factory=dict)
    masked_columns: list[str] = Field(default_factory=list)
    status: Literal["active", "revoked"] = "active"


class DeveloperOnboardingResponse(BaseModel):
    service: str
    version: str
    openapi_url: str
    swagger_ui_url: str
    entra_auth: dict[str, Any]
    databricks_obo_target: str
    onboarding_steps: list[str]
    delegated_human_example: dict[str, Any]
    managed_workload_example: dict[str, Any]


# ------------------------------------------------------------------
# Helpers: Correlation ID, Target Environment Guard, Idempotency
# ------------------------------------------------------------------
def _correlation_id(request: Request, response: Response) -> str:
    cid = (
        getattr(request.state, "correlation_id", None)
        or request.headers.get("X-Correlation-ID")
        or str(uuid.uuid4())
    )
    response.headers["X-Correlation-ID"] = cid
    return cid


def _enforce_target_environment(
    request: Request,
    *,
    required: bool,
) -> None:
    settings = request.app.state.settings
    target_env = request.headers.get("X-Target-Environment")
    if required and (not target_env or not target_env.strip()):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="X-Target-Environment header is required on mutating admin actions",
        )
    if target_env and target_env.strip().lower() != settings.environment.lower():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Target environment '{target_env}' does not match service environment '{settings.environment}'",
        )


def _request_hash(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ------------------------------------------------------------------
# Developer Onboarding Endpoint
# ------------------------------------------------------------------
@router.get(
    "/api/v1/developer/onboarding",
    response_model=DeveloperOnboardingResponse,
    summary="Developer onboarding guide, Entra PKCE settings, and delegated/workload examples",
)
async def developer_onboarding(request: Request) -> DeveloperOnboardingResponse:
    settings = request.app.state.settings
    audience = settings.api_audience or "api://table-data-api"
    tenant_id = settings.tenant_id or "<ENTRA_TENANT_ID>"
    return DeveloperOnboardingResponse(
        service=settings.service_name,
        version=settings.service_version,
        openapi_url="/openapi.json",
        swagger_ui_url="/docs",
        entra_auth={
            "tenant_id": tenant_id,
            "api_audience": audience,
            "pkce_client_id": settings.entra_pkce_client_id or "<SPA_OR_SWAGGER_PKCE_CLIENT_ID>",
            "authorization_url": f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/authorize",
            "token_url": f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token",
            "delegated_scope": f"{settings.api_scope_uri or audience}/TableData.Read",
            "workload_app_role": "TableData.Workload.Read",
            "mfa_required": bool(settings.required_auth_context or settings.require_mfa_amr),
        },
        databricks_obo_target=settings.databricks_resource_id,
        onboarding_steps=[
            "1. Request dataset approval from an API Steward / Access Approver via Admin Console.",
            "2. For interactive apps/users: acquire an Entra delegated token with scope TableData.Read (MFA enforced if configured).",
            "3. For backend services/pipelines: register Entra App / Managed Identity in /api/v1/admin/workloads with TableData.Workload.Read app role and least-privilege UC principal.",
            "4. Call POST /api/v1/tables/{catalog}/{schema}/{table}/query via APIM gateway or private service URL, using signed next_cursor for pagination.",
            "5. For full datasets, call POST /api/v1/exports with Idempotency-Key and poll/download before TTL expiry.",
        ],
        delegated_human_example={
            "description": "Delegated human query with structured filter AST",
            "curl": (
                "curl -X POST https://api.example.com/table-data/api/v1/tables/prod_catalog/finance/gl_transactions/query \\\n"
                "  -H 'Authorization: Bearer <ENTRA_DELEGATED_JWT>' \\\n"
                "  -H 'Content-Type: application/json' \\\n"
                "  -d '{\"columns\":[\"transaction_id\",\"department\",\"amount\"],\"filters\":[{\"column\":\"region\",\"op\":\"eq\",\"value\":\"NA\"}],\"page_size\":50}'"
            ),
        },
        managed_workload_example={
            "description": "Managed Identity / Service Principal asynchronous CSV export",
            "python": (
                "import httpx\n"
                "token = acquire_mi_token(resource='api://table-data-api')\n"
                "resp = httpx.post(\n"
                "    'https://api.example.com/table-data/api/v1/exports',\n"
                "    headers={'Authorization': f'Bearer {token}', 'Idempotency-Key': 'etl-run-2026-12-01'},\n"
                "    json={'catalog': 'prod_catalog', 'schema': 'finance', 'table': 'gl_transactions', 'format': 'csv'},\n"
                ")\n"
            ),
        },
    )


# ------------------------------------------------------------------
# Scoped Admin Endpoints
# ------------------------------------------------------------------
@router.get(
    "/api/v1/admin/status",
    response_model=ServiceStatusResponse,
    summary="Standard Admin Console service health and metrics status",
)
async def admin_status(
    request: Request,
    response: Response,
    caller: CallerIdentity = Depends(require_admin_roles(READER_ADMIN_ROLES)),
) -> ServiceStatusResponse:
    _correlation_id(request, response)
    _enforce_target_environment(request, required=False)
    settings = request.app.state.settings
    store = request.app.state.store

    store_ok = False
    last_failure = None
    try:
        store_ok = store.ping()
        metrics = store.get_metrics_snapshot() if store_ok else {}
    except Exception as exc:
        last_failure = type(exc).__name__
        metrics = {}

    return ServiceStatusResponse(
        service=settings.service_name,
        environment=settings.environment,
        version=settings.service_version,
        git_sha=settings.git_sha,
        status="healthy" if store_ok else "unavailable",
        checked_at=utc_iso(),
        last_successful_sync_at=utc_iso() if store_ok else None,
        last_failure=last_failure,
        metrics=metrics,
        diagnostics_url="/health/ready",
    )


@router.get(
    "/api/v1/admin/audit",
    response_model=list[AuditEventResponse],
    summary="Query immutable audit events",
)
async def admin_audit(
    request: Request,
    response: Response,
    correlation_id: str | None = Query(default=None),
    actor: str | None = Query(default=None),
    action: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    caller: CallerIdentity = Depends(require_admin_roles(READER_ADMIN_ROLES)),
) -> list[AuditEventResponse]:
    _correlation_id(request, response)
    _enforce_target_environment(request, required=False)
    store = request.app.state.store
    events = store.query_audit_events(
        correlation_id=correlation_id,
        actor=actor,
        action=action,
        limit=limit,
    )
    return [AuditEventResponse(**e) for e in events]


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
    req_hash = _request_hash(body.model_dump(mode="json"))

    if idempotency_key:
        cached = store.get_idempotency_record(idempotency_key, caller.oid, action)
        if cached:
            if cached["request_hash"] != req_hash:
                raise HTTPException(status_code=409, detail="Idempotency-Key payload mismatch")
            response.status_code = cached["status_code"]
            response.headers["X-Idempotency-Replayed"] = "true"
            return DatasetPolicyResponse(**cached["response"])

    resolved = body.resolved_fields()
    dataset_id = f"{resolved['catalog_name']}.{resolved['schema_name']}.{resolved['table_name']}"
    created = store.upsert_dataset_policy(
        {
            **resolved,
            "dataset_id": dataset_id,
            "updated_by": caller.email,
        }
    )
    if idempotency_key:
        store.save_idempotency_record(idempotency_key, caller.oid, action, req_hash, status.HTTP_201_CREATED, created)

    governance.record_audit(
        correlation_id=cid,
        caller=caller,
        action="admin.dataset.upsert",
        resource=dataset_id,
        table_full_name=dataset_id,
        outcome="success",
        details={"approval_status": created["approval_status"], "classification": created["classification"]},
    )
    return DatasetPolicyResponse(**created)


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
    req_hash = _request_hash(body.model_dump(mode="json"))

    if idempotency_key:
        cached = store.get_idempotency_record(idempotency_key, caller.oid, action)
        if cached:
            if cached["request_hash"] != req_hash:
                raise HTTPException(status_code=409, detail="Idempotency-Key payload mismatch")
            response.headers["X-Idempotency-Replayed"] = "true"
            return DatasetPolicyResponse(**cached["response"])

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
    if idempotency_key:
        store.save_idempotency_record(idempotency_key, caller.oid, action, req_hash, status.HTTP_200_OK, updated)

    governance.record_audit(
        correlation_id=cid,
        caller=caller,
        action="admin.dataset.update",
        resource=dataset_id,
        table_full_name=dataset_id,
        outcome="success",
        details={"approval_status": updated["approval_status"]},
    )
    return DatasetPolicyResponse(**updated)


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
    req_hash = _request_hash(body.model_dump(mode="json"))

    if idempotency_key:
        cached = store.get_idempotency_record(idempotency_key, caller.oid, action)
        if cached:
            if cached["request_hash"] != req_hash:
                raise HTTPException(status_code=409, detail="Idempotency-Key payload mismatch")
            response.headers["X-Idempotency-Replayed"] = "true"
            return DatasetPolicyResponse(**cached["response"])

    existing = store.get_dataset_policy(dataset_id)
    if not existing:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Dataset policy not found")

    updates = {k: v for k, v in body.model_dump(mode="json").items() if v is not None}
    merged = {**existing, **updates, "updated_by": caller.email}
    updated = store.upsert_dataset_policy(merged)

    if idempotency_key:
        store.save_idempotency_record(idempotency_key, caller.oid, action, req_hash, status.HTTP_200_OK, updated)

    governance.record_audit(
        correlation_id=cid,
        caller=caller,
        action="admin.dataset.update",
        resource=dataset_id,
        table_full_name=dataset_id,
        outcome="success",
        details={"approval_status": updated["approval_status"]},
    )
    return DatasetPolicyResponse(**updated)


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
    req_hash = _request_hash(body.model_dump(mode="json"))

    if idempotency_key:
        cached = store.get_idempotency_record(idempotency_key, caller.oid, action)
        if cached:
            if cached["request_hash"] != req_hash:
                raise HTTPException(status_code=409, detail="Idempotency-Key payload mismatch")
            response.status_code = cached["status_code"]
            response.headers["X-Idempotency-Replayed"] = "true"
            return WorkloadResponse(**cached["response"])

    wl_data = body.model_dump(mode="json")
    if not wl_data.get("name"):
        wl_data["name"] = body.uc_principal or body.entra_app_id
    created = store.upsert_workload({**wl_data, "created_by": caller.email})
    if idempotency_key:
        store.save_idempotency_record(idempotency_key, caller.oid, action, req_hash, status.HTTP_201_CREATED, created)

    governance.record_audit(
        correlation_id=cid,
        caller=caller,
        action="admin.workload.create",
        resource=created["workload_id"],
        outcome="success",
        details={"entra_app_id": created["entra_app_id"], "uc_principal": created["uc_principal"]},
    )
    return WorkloadResponse(**created)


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
    req_hash = _request_hash(body.model_dump(mode="json"))

    if idempotency_key:
        cached = store.get_idempotency_record(idempotency_key, caller.oid, action)
        if cached:
            if cached["request_hash"] != req_hash:
                raise HTTPException(status_code=409, detail="Idempotency-Key payload mismatch")
            response.headers["X-Idempotency-Replayed"] = "true"
            return WorkloadResponse(**cached["response"])

    existing = None
    if body.workload_id:
        existing = store.get_workload(body.workload_id)
    if existing is None and body.entra_app_id:
        existing = store.get_workload_by_app_id(body.entra_app_id)
    if existing is None:
        if not body.entra_app_id or not body.uc_principal:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Workload not found")
        existing = {"created_by": caller.email, "name": body.name or body.uc_principal}

    updates = {k: v for k, v in body.model_dump(mode="json").items() if v is not None}
    updated = store.upsert_workload({**existing, **updates})
    if idempotency_key:
        store.save_idempotency_record(idempotency_key, caller.oid, action, req_hash, status.HTTP_200_OK, updated)

    governance.record_audit(
        correlation_id=cid,
        caller=caller,
        action="admin.workload.update",
        resource=updated["workload_id"],
        outcome="success",
        details={"status": updated["status"]},
    )
    return WorkloadResponse(**updated)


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
    req_hash = _request_hash(body.model_dump(mode="json"))

    if idempotency_key:
        cached = store.get_idempotency_record(idempotency_key, caller.oid, action)
        if cached:
            if cached["request_hash"] != req_hash:
                raise HTTPException(status_code=409, detail="Idempotency-Key payload mismatch")
            response.headers["X-Idempotency-Replayed"] = "true"
            return WorkloadResponse(**cached["response"])

    existing = store.get_workload(workload_id)
    if not existing:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Workload not found")

    updates = {k: v for k, v in body.model_dump(mode="json").items() if v is not None}
    updated = store.upsert_workload({**existing, **updates})
    if idempotency_key:
        store.save_idempotency_record(idempotency_key, caller.oid, action, req_hash, status.HTTP_200_OK, updated)

    governance.record_audit(
        correlation_id=cid,
        caller=caller,
        action="admin.workload.update",
        resource=workload_id,
        outcome="success",
        details={"status": updated["status"]},
    )
    return WorkloadResponse(**updated)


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
    req_hash = _request_hash({"workload_id": workload_id})

    if idempotency_key:
        cached = store.get_idempotency_record(idempotency_key, caller.oid, action)
        if cached:
            response.headers["X-Idempotency-Replayed"] = "true"
            return cached["response"]

    deleted = store.delete_workload(workload_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Workload not found")

    result = {"deleted": True, "workload_id": workload_id}
    if idempotency_key:
        store.save_idempotency_record(idempotency_key, caller.oid, action, req_hash, status.HTTP_200_OK, result)

    governance.record_audit(
        correlation_id=cid,
        caller=caller,
        action="admin.workload.delete",
        resource=workload_id,
        outcome="success",
    )
    return result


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
    req_hash = _request_hash(body.model_dump(mode="json"))

    if idempotency_key:
        cached = store.get_idempotency_record(idempotency_key, caller.oid, action)
        if cached:
            if cached["request_hash"] != req_hash:
                raise HTTPException(status_code=409, detail="Idempotency-Key payload mismatch")
            response.headers["X-Idempotency-Replayed"] = "true"
            return _quota_response(cached["response"])

    raw_updates = {k: v for k, v in body.model_dump(mode="json").items() if v is not None and k != "scope"}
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
    if idempotency_key:
        store.save_idempotency_record(idempotency_key, caller.oid, action, req_hash, status.HTTP_200_OK, updated)

    governance.record_audit(
        correlation_id=cid,
        caller=caller,
        action="admin.quotas.update",
        resource=body.scope,
        outcome="success",
        details=updates,
    )
    return _quota_response(updated)


@router.get(
    "/api/v1/admin/exports",
    summary="List export jobs for operational monitoring",
)
async def admin_list_exports(
    request: Request,
    response: Response,
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=500),
    caller: CallerIdentity = Depends(require_admin_roles(READER_ADMIN_ROLES)),
) -> list[dict[str, Any]]:
    _correlation_id(request, response)
    _enforce_target_environment(request, required=False)
    return request.app.state.store.list_export_jobs(status=status_filter, limit=limit)


@router.post(
    "/api/v1/admin/exports/{job_id}/cancel",
    summary="Cancel an active or queued export job as service operator",
)
async def admin_cancel_export(
    job_id: str,
    request: Request,
    response: Response,
    caller: CallerIdentity = Depends(require_admin_roles(OPERATOR_ROLES)),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> dict[str, Any]:
    cid = _correlation_id(request, response)
    _enforce_target_environment(request, required=True)
    store = request.app.state.store
    export_service = request.app.state.export_service
    action = f"POST:/api/v1/admin/exports/{job_id}/cancel"
    req_hash = _request_hash({"job_id": job_id})

    if idempotency_key:
        cached = store.get_idempotency_record(idempotency_key, caller.oid, action)
        if cached:
            response.headers["X-Idempotency-Replayed"] = "true"
            return cached["response"]

    result = await export_service.cancel_job(
        caller,
        job_id,
        correlation_id=cid,
        admin_override=True,
    )
    if idempotency_key:
        store.save_idempotency_record(idempotency_key, caller.oid, action, req_hash, status.HTTP_200_OK, result)
    return result


@router.put(
    "/api/v1/admin/grants",
    summary="Upsert or revoke a Unity Catalog synthetic grant (for local governance testing)",
)
async def admin_upsert_grant(
    body: GrantUpsertRequest,
    request: Request,
    response: Response,
    caller: CallerIdentity = Depends(require_admin_roles(STEWARD_APPROVER_ROLES)),
) -> dict[str, Any]:
    cid = _correlation_id(request, response)
    _enforce_target_environment(request, required=True)
    grant = request.app.state.store.set_uc_grant(
        principal=body.principal,
        dataset_id=body.dataset_id,
        privilege=body.privilege,
        row_filter=body.row_filter,
        masked_columns=body.masked_columns,
        status=body.status,
    )
    request.app.state.governance.record_audit(
        correlation_id=cid,
        caller=caller,
        action="admin.grant.upsert",
        resource=f"{body.principal}:{body.dataset_id}",
        table_full_name=body.dataset_id,
        outcome="success",
        details={"status": body.status},
    )
    return grant
