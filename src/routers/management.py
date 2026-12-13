"""Developer onboarding and Scoped Admin / Stewardship endpoints."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status

from src.auth import OPERATOR_ROLES, READER_ADMIN_ROLES, STEWARD_APPROVER_ROLES, CallerIdentity, require_admin_roles
from src.governance import validate_identifier
from src.monitoring import cache_metrics, incident_feed, read_worker_progress, request_metrics
from src.routers import management_cache, management_datasets, management_preflight, management_workloads
from src.routers.management_common import (
    _correlation_id,
    _enforce_target_environment,
    _run_idempotent,
)
from src.schemas.management import (
    AuditEventResponse,
    DatasetPolicyCreateRequest,
    DatasetPolicyResponse,
    DatasetPolicyUpdateRequest,
    DeveloperOnboardingResponse,
    GrantUpsertRequest,
    QuotaConfigResponse,
    QuotaUpdateRequest,
    ServiceStatusResponse,
    WorkloadCreateRequest,
    WorkloadResponse,
    WorkloadUpdateRequest,
)
from src.store import parse_utc, utc_iso, utc_now
from src.store_constants import _json_load_dict

__all__ = [
    "AuditEventResponse",
    "DatasetPolicyCreateRequest",
    "DatasetPolicyResponse",
    "DatasetPolicyUpdateRequest",
    "DeveloperOnboardingResponse",
    "GrantUpsertRequest",
    "QuotaConfigResponse",
    "QuotaUpdateRequest",
    "ServiceStatusResponse",
    "WorkloadCreateRequest",
    "WorkloadResponse",
    "WorkloadUpdateRequest",
    "_correlation_id",
    "_enforce_target_environment",
    "_run_idempotent",
    "router",
]

router = APIRouter(tags=["Management & Onboarding"])
router.include_router(management_preflight.router)
router.include_router(management_datasets.router)
router.include_router(management_workloads.router)
router.include_router(management_cache.router)


# ------------------------------------------------------------------
# Developer Onboarding Endpoint
# ------------------------------------------------------------------
@router.get(
    "/api/v1/developer/onboarding",
    response_model=DeveloperOnboardingResponse,
    summary="Developer onboarding guide, Entra PKCE settings, and delegated/workload examples",
    openapi_extra={"security": []},
)
async def developer_onboarding(request: Request) -> DeveloperOnboardingResponse:
    settings = request.app.state.settings
    audience = settings.api_audience or "api://table-data-api"
    scope_uri = (settings.api_scope_uri or audience).rstrip("/")
    workload_scope = f"{scope_uri}/.default"
    tenant_id = settings.tenant_id or "<ENTRA_TENANT_ID>"
    return DeveloperOnboardingResponse(
        service=settings.service_name,
        version=settings.service_version,
        openapi_url="/openapi.json",
        swagger_ui_url="/docs",
        entra_auth={
            "tenant_id": tenant_id,
            "api_audience": audience,
            "api_scope_uri": scope_uri,
            "pkce_client_id": settings.entra_pkce_client_id or "<SPA_OR_SWAGGER_PKCE_CLIENT_ID>",
            "authorization_url": f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/authorize",
            "token_url": f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token",
            "delegated_scope": f"{scope_uri}/TableData.Read",
            "workload_app_role": "TableData.Workload.Read",
            "workload_token_scope": workload_scope,
            "mfa_required": bool(settings.required_auth_context or settings.require_mfa_amr),
        },
        databricks_obo_target=settings.databricks_resource_id,
        onboarding_steps=[
            "Request dataset approval from an API Steward or Access Approver in Admin Console.",
            "Interactive callers acquire a delegated TableData.Read token and complete Conditional Access if required.",
            "Workload owners request the TableData.Workload.Read role and an approved Unity Catalog workload mapping in Admin Console.",
            "List approved datasets, then query a table through your APIM base URL. Reuse next_cursor with the same query parameters.",
            "For support, save the X-Correlation-ID response header and the environment.",
        ],
        delegated_human_example={
            "description": "Delegated human query with structured filter AST",
            "curl": (
                'curl -X POST "${TABLE_DATA_API_BASE_URL}/api/v1/tables/<catalog>/<schema>/<table>/query" \\\n'
                '  -H "Authorization: Bearer ${TABLE_DATA_DELEGATED_TOKEN}" \\\n'
                '  -H "Ocp-Apim-Subscription-Key: ${TABLE_DATA_APIM_SUBSCRIPTION_KEY}" \\\n'
                "  -H 'Content-Type: application/json' \\\n"
                "  -d '{\"columns\":[\"transaction_id\",\"department\",\"amount\"],\"filters\":[{\"column\":\"region\",\"op\":\"eq\",\"value\":\"NA\"}],\"page_size\":50}'"
            ),
        },
        managed_workload_example={
            "description": "List approved datasets using an Azure managed identity",
            "python": (
                "import os\n"
                "import httpx\n"
                "from azure.identity import ManagedIdentityCredential\n\n"
                "credential = ManagedIdentityCredential(client_id=os.getenv('AZURE_CLIENT_ID'))\n"
                f"token = credential.get_token({workload_scope!r}).token\n"
                "base_url = os.environ['TABLE_DATA_API_BASE_URL'].rstrip('/')\n"
                "headers = {'Authorization': f'Bearer {token}'}\n"
                "if key := os.getenv('TABLE_DATA_APIM_SUBSCRIPTION_KEY'):\n"
                "    headers['Ocp-Apim-Subscription-Key'] = key\n"
                "response = httpx.get(f'{base_url}/api/v1/tables', headers=headers, timeout=30)\n"
                "print('Correlation ID:', response.headers.get('X-Correlation-ID'))\n"
                "response.raise_for_status()\n"
            ),
        },
    )


# ------------------------------------------------------------------
# Scoped Admin Status, Audit & Export Operations Endpoints
# ------------------------------------------------------------------
@router.get(
    "/api/v1/admin/status",
    response_model=ServiceStatusResponse,
    summary="Standard Admin Console service health and metrics status",
)
def admin_status(
    request: Request,
    response: Response,
    trend_minutes: Literal["15", "60"] | None = None,
    include_notifications: bool = False,
    caller: CallerIdentity = Depends(require_admin_roles(READER_ADMIN_ROLES)),
) -> ServiceStatusResponse:
    _correlation_id(request, response)
    _enforce_target_environment(request, required=False)
    settings = request.app.state.settings
    store = request.app.state.store

    service_status: Literal["healthy", "degraded", "unavailable"] = "unavailable"
    last_failure = None
    last_snapshot = None
    metrics = {}
    try:
        if store.ping():
            service_status = "degraded"
            snapshot_at, sync_at, export_at = read_worker_progress(store.redis)
            last_snapshot = snapshot_at or store.db_manager.watermark_iso
            parsed_trend = int(trend_minutes) if trend_minutes else None
            qcache = getattr(request.app.state, "query_cache", None)
            cache_telemetry = (
                cache_metrics(
                    store.redis,
                    datasets=store.list_dataset_policies(),
                    query_cache=qcache,
                    trend_minutes=parsed_trend,
                )
                if qcache is not None
                else {}
            )
            metrics = {
                **store.get_metrics_snapshot(),
                **request_metrics(store.redis, trend_minutes=parsed_trend),
                **cache_telemetry,
                "sync_worker_at": sync_at,
                "export_worker_at": export_at,
            }
            if include_notifications:
                metrics["notification_events"] = incident_feed(store.redis, settings.environment).recent(now=utc_now())
            service_status = "healthy"
    except Exception as exc:
        last_failure = type(exc).__name__
        metrics = {}

    return ServiceStatusResponse(
        service=settings.service_name,
        environment=settings.environment,
        version=settings.service_version,
        git_sha=settings.git_sha,
        status=service_status,
        checked_at=utc_iso(),
        last_successful_sync_at=last_snapshot,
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


@router.get("/api/v1/admin/datasets/{dataset_id}/onboarding-evidence", summary="Verify a client query from its audit record")
async def onboarding_query_evidence(
    dataset_id: str,
    request: Request,
    response: Response,
    correlation_id: str = Query(pattern=r"^[A-Za-z0-9._-]{1,128}$"),
    caller_oid: str = Query(pattern=r"^[A-Za-z0-9._-]{1,128}$"),
    after: str = Query(max_length=64),
    expected: Literal["allowed", "denied"] = Query(),
    app_id: str | None = Query(default=None, max_length=128),
    group_id: str | None = Query(default=None, max_length=128),
    columns: list[str] | None = Query(default=None, max_length=100),
    caller: CallerIdentity = Depends(require_admin_roles(STEWARD_APPROVER_ROLES)),
) -> dict[str, Any]:
    _correlation_id(request, response)
    _enforce_target_environment(request, required=False)
    parts = dataset_id.split(".")
    if len(parts) != 3:
        raise HTTPException(400, "Invalid dataset identifier.")
    for part in parts:
        validate_identifier(part)
    try:
        cutoff = parse_utc(after)
    except ValueError as exc:
        raise HTTPException(422, "Invalid verification start time.") from exc
    if cutoff is None:
        raise HTTPException(422, "Verification start time is required.")
    if expected == "allowed" and (bool(app_id) == bool(group_id) or not columns):
        raise HTTPException(422, "Choose an Entra group or workload app and a column projection.")

    store = request.app.state.store
    policy = store.get_dataset_policy(dataset_id)
    if not policy or policy["approval_status"] != "approved":
        raise HTTPException(409, "The dataset must be approved before testing client access.")
    matches = store.find_onboarding_events(dataset_id, caller_oid, correlation_id)
    if not matches:
        return {"verified": False, "status": "not_found"}
    if len(matches) != 1:
        return {"verified": False, "status": "ambiguous"}
    event = matches[0]
    details = _json_load_dict(event.get("details_json"))
    event_time = parse_utc(event["created_at"])
    if event_time is None or event_time < cutoff or details.get("policy_updated_at") != policy["updated_at"]:
        return {"verified": False, "status": "outdated"}
    if expected == "allowed":
        identity_matches = (
            event["caller_type"] == "workload" and details.get("client_app_id") == app_id
            if app_id else
            event["caller_type"] == "human" and group_id in (details.get("matched_entra_groups") or [])
        )
        if event["outcome"] != "success":
            result = "request_failed"
        elif not identity_matches:
            result = "identity_mismatch"
        elif columns != details.get("columns"):
            result = "projection_mismatch"
        else:
            result = "verified"
    else:
        dataset_denial = details.get("stage") in {"dataset_access", "unity_catalog_access"}
        result = "verified" if event["outcome"] == "denied" and dataset_denial else "denial_not_confirmed"
    return {
        "verified": result == "verified", "status": result, "stage": details.get("stage"),
        "http_status": details.get("status_code", 200), "checked_at": event["created_at"],
        "policy_updated_at": policy["updated_at"],
    }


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
    payload = {"job_id": job_id}

    async def _op() -> tuple[int, dict[str, Any]]:
        res = await export_service.cancel_job(
            caller,
            job_id,
            correlation_id=cid,
            admin_override=True,
        )
        return status.HTTP_200_OK, res

    _code, result, replayed = await store.execute_idempotent_async(
        _op,
        actor_oid=caller.oid,
        action=action,
        idempotency_key=idempotency_key,
        payload=payload,
    )
    if replayed:
        response.headers["X-Idempotency-Replayed"] = "true"
    return result
