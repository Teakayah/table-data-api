"""FastAPI application factory, security middleware, and OpenAPI PKCE configuration."""

from __future__ import annotations

import os
import uuid
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.utils import get_openapi
from platform_core.auth import EntraJWTValidator
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

from src.auth import Authenticator, EntraOBOAdapter
from src.config import Settings
from src.exports import ExportService
from src.governance import GovernanceService
from src.routers import exports, health, management, tables
from src.store import StateStore
from src.warehouse import (
    DatabricksStatementExecutor,
    SyntheticUnityCatalogExecutor,
    WarehouseExecutor,
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach baseline HTTP security headers and propagate X-Correlation-ID."""

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        correlation_id = request.headers.get("X-Correlation-ID") or str(uuid.uuid4())
        request.state.correlation_id = correlation_id
        response = await call_next(request)
        response.headers["X-Correlation-ID"] = correlation_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response


def create_app(
    *,
    settings: Settings | None = None,
    store: StateStore | None = None,
    warehouse: WarehouseExecutor | None = None,
    token_validator: EntraJWTValidator | None = None,
    obo_adapter: EntraOBOAdapter | None = None,
) -> FastAPI:
    """Create and configure the Table Data API FastAPI application."""
    cfg = settings or Settings.from_env()
    cfg.validate_startup()

    state_store = store or StateStore(
        db_path=cfg.state_db_path,
        database_url=cfg.database_url,
        seed_defaults=cfg.seed_default_policies,
        default_warehouse_max_concurrency=cfg.warehouse_max_concurrency,
        default_per_caller_max_concurrency=cfg.per_caller_max_concurrency,
        default_query_timeout_seconds=cfg.query_timeout_seconds,
    )

    wh: WarehouseExecutor
    if warehouse is not None:
        wh = warehouse
    elif cfg.warehouse_backend == "databricks":
        wh = DatabricksStatementExecutor(cfg)
    else:
        wh = SyntheticUnityCatalogExecutor(state_store)

    validator = token_validator or EntraJWTValidator(
        tenant_id=cfg.tenant_id, allowed_audiences=(cfg.api_audience,), jwks_uri=cfg.jwks_uri
    )
    obo = obo_adapter or EntraOBOAdapter(cfg)
    authenticator = Authenticator(cfg, state_store, token_validator=validator)
    governance = GovernanceService(cfg, state_store)
    export_service = ExportService(cfg, state_store, governance, wh, obo)

    audience = cfg.api_audience or "api://table-data-api"
    scope_uri = cfg.api_scope_uri or audience
    tenant_id = cfg.tenant_id or "00000000-0000-0000-0000-000000000000"

    app = FastAPI(
        title="Table Data API",
        version=cfg.service_version,
        description=(
            "Governed, identity-scoped REST API for Unity Catalog table queries and asynchronous exports. "
            "Enforces Entra ID delegated OBO and managed workload RBAC, column projections, parameterized "
            "filter ASTs, HMAC-signed pagination cursors, and durable audit logging."
        ),
        swagger_ui_init_oauth={
            "clientId": cfg.entra_pkce_client_id or "00000000-0000-0000-0000-000000000001",
            "appName": "Table Data API Swagger UI",
            "usePkceWithAuthorizationCodeGrant": True,
            "scopes": f"{scope_uri}/TableData.Read",
        },
    )

    app.state.settings = cfg
    app.state.store = state_store
    app.state.warehouse = wh
    app.state.obo_adapter = obo
    app.state.authenticator = authenticator
    app.state.governance = governance
    app.state.export_service = export_service

    app.add_middleware(SecurityHeadersMiddleware)
    if cfg.allowed_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cfg.allowed_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
            allow_headers=[
                "Authorization",
                "Content-Type",
                "X-Correlation-ID",
                "X-Target-Environment",
                "Idempotency-Key",
            ],
            expose_headers=["WWW-Authenticate"],
        )

    app.include_router(health.router)
    app.include_router(tables.router)
    app.include_router(exports.router)
    app.include_router(management.router)

    def custom_openapi() -> dict[str, Any]:
        if app.openapi_schema:
            return app.openapi_schema
        schema = get_openapi(
            title=app.title,
            version=app.version,
            description=app.description,
            routes=app.routes,
        )
        components = schema.setdefault("components", {})
        schemes = components.setdefault("securitySchemes", {})
        schemes["BearerAuth"] = {
            "type": "http",
            "scheme": "bearer",
            "bearerFormat": "JWT",
            "description": "Entra ID JWT access token (delegated user or managed workload).",
        }
        schemes["EntraOAuth2PKCE"] = {
            "type": "oauth2",
            "flows": {
                "authorizationCode": {
                    "authorizationUrl": f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/authorize",
                    "tokenUrl": f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token",
                    "scopes": {
                        f"{scope_uri}/TableData.Read": "Read governed table data on behalf of signed-in user"
                    },
                }
            },
        }
        schema["security"] = [{"BearerAuth": []}, {"EntraOAuth2PKCE": [f"{scope_uri}/TableData.Read"]}]
        app.openapi_schema = schema
        return app.openapi_schema

    app.openapi = custom_openapi  # type: ignore[method-assign]
    return app


if os.getenv("TABLE_DATA_API_FACTORY_ONLY") != "1":
    app = create_app()
