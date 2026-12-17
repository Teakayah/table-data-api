"""FastAPI application factory, security middleware, and OpenAPI PKCE configuration."""

from __future__ import annotations

import asyncio
import logging
import os
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exception_handlers import http_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse, Response
from platform_core.auth import EntraJWTValidator
from platform_core.middleware import (
    CorrelationIDMiddleware,
    SecurityHeadersMiddleware,
    build_cors_origins,
    register_brand_asset_routes,
)
from platform_core.redis_client import RedisClient
from platform_core.sync_worker import WarehouseSink
from starlette.exceptions import HTTPException

from src.auth import Authenticator, EntraOBOAdapter
from src.config import Settings
from src.exports import ExportService
from src.governance import GovernanceService
from src.monitoring import RequestTelemetryMiddleware, monitor_alerts
from src.query_cache import QueryCacheService
from src.routers import exports, health, management, tables
from src.store import StateStore
from src.swagger import register_swagger_ui
from src.warehouse import (
    DatabricksStatementExecutor,
    SyntheticUnityCatalogExecutor,
    WarehouseExecutor,
)


_BRAND_FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">'
    '<rect x="4.5" y="6.5" width="55" height="51" rx="1" fill="#FAF7F0" stroke="#14110C" stroke-width="1.5"/>'
    '<line x1="4.5" y1="19" x2="59.5" y2="19" stroke="#14110C" stroke-width="1.25"/>'
    '<circle cx="11" cy="12.75" r="2.5" fill="#B8362A"/>'
    '<line x1="10" y1="28" x2="54" y2="28" stroke="#C9C2B4" stroke-width="1.25"/>'
    '<line x1="10" y1="36" x2="54" y2="36" stroke="#C9C2B4" stroke-width="1.25"/>'
    '<line x1="10" y1="44" x2="40" y2="44" stroke="#C9C2B4" stroke-width="1.25"/>'
    "</svg>"
)


def create_app(
    *,
    settings: Settings | None = None,
    store: StateStore | None = None,
    redis_client: RedisClient | None = None,
    snapshot_path: str | Path | None = None,
    warehouse_sink: WarehouseSink | None = None,
    warehouse: WarehouseExecutor | None = None,
    token_validator: EntraJWTValidator | None = None,
    obo_adapter: EntraOBOAdapter | None = None,
) -> FastAPI:
    """Create and configure the Table Data API FastAPI application."""
    cfg = settings or Settings.from_env()
    cfg.validate_startup()

    state_store = store or StateStore(
        redis_client=redis_client,
        redis_url=cfg.redis_url,
        redis_password=cfg.redis_password,
        redis_ca_certs=cfg.redis_ca_certs,
        snapshot_path=snapshot_path if snapshot_path is not None else cfg.snapshot_path,
        warehouse_sink=warehouse_sink,
        environment=cfg.environment,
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
        tenant_id=cfg.tenant_id, allowed_audiences=(cfg.api_audience,), jwks_uri=cfg.jwks_uri,
        client_id=cfg.client_id, client_secret=cfg.client_secret,
    )
    obo = obo_adapter or EntraOBOAdapter(cfg)
    authenticator = Authenticator(cfg, state_store, token_validator=validator)
    governance = GovernanceService(cfg, state_store)
    export_service = ExportService(cfg, state_store, governance, wh, obo)

    audience = cfg.api_audience or "api://table-data-api"
    scope_uri = cfg.api_scope_uri or audience
    tenant_id = cfg.tenant_id or "00000000-0000-0000-0000-000000000000"

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        _app.openapi()
        try:
            if not await asyncio.to_thread(state_store.ping):
                logging.getLogger(__name__).warning("Table API storage is not yet ready.")
        except Exception as exc:
            logging.getLogger(__name__).warning("Table API storage warmup failed (%s).", type(exc).__name__)
        task = asyncio.create_task(monitor_alerts(state_store, exports_enabled=cfg.warehouse_backend == "synthetic"))
        try:
            yield
        finally:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

    app = FastAPI(
        title="Table Data API",
        version=cfg.service_version,
        lifespan=lifespan,
        docs_url=None,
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
    app.state.idempotency_guard = state_store.idempotency_guard
    app.state.warehouse = wh
    app.state.obo_adapter = obo
    app.state.authenticator = authenticator
    app.state.governance = governance
    app.state.export_service = export_service
    app.state.query_cache = QueryCacheService(
        state_store.redis,
        results_enabled=cfg.warehouse_backend == "synthetic" and not isinstance(wh, DatabricksStatementExecutor),
    )

    @app.exception_handler(HTTPException)
    async def handle_http_error(request: Request, exc: HTTPException) -> Response:
        if exc.status_code < 400:
            return await http_exception_handler(request, exc)
        return JSONResponse(
            {"detail": exc.detail, "correlation_id": request.state.correlation_id},
            status_code=exc.status_code,
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            {"detail": jsonable_encoder(exc.errors()), "correlation_id": request.state.correlation_id},
            status_code=422,
        )

    app.add_middleware(RequestTelemetryMiddleware, redis=state_store.redis)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(CorrelationIDMiddleware)
    cors_origins = cfg.allowed_origins if cfg.allowed_origins else build_cors_origins()
    if cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cors_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
            allow_headers=[
                "Authorization",
                "Content-Type",
                "X-Correlation-ID",
                "X-Target-Environment",
                "Idempotency-Key",
            ],
            expose_headers=[
                "WWW-Authenticate",
                "X-Correlation-ID",
                "Retry-After",
                "X-Cache",
                "X-Cache-Age",
                "X-Cache-TTL",
            ],
        )

    app.include_router(health.router)
    app.include_router(tables.router)
    app.include_router(exports.router)
    app.include_router(management.router)
    register_swagger_ui(app, enable_mock_auth=cfg.enable_mock_auth)
    register_brand_asset_routes(
        app,
        favicon_path=Path(__file__).resolve().parent / "assets" / "favicon.png",
        logo_svg=_BRAND_FAVICON_SVG,
    )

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
