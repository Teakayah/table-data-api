"""Fail-closed runtime configuration for Table Data API."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID

from platform_core.config import (
    ConfigError,
    get_api_audience,
    get_client_id,
    get_environment,
    get_redis_url,
    get_tenant_id,
    is_mock_auth_enabled,
    validate_auth_config,
)
from platform_core.middleware import build_cors_origins

EnvironmentName = Literal["development", "staging", "production"]
WarehouseBackend = Literal["synthetic", "databricks"]

DEV_DEFAULT_CURSOR_SECRET = "dev-only-cursor-signing-secret-change-in-prod"
DATABRICKS_RESOURCE_APP_ID = "2ff814a6-3304-4ab8-85cb-cd0e6f879c1d"


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_origins(value: str | None, environment: str) -> list[str]:
    if not value or not value.strip():
        if environment == "development":
            origins = build_cors_origins()
            if "http://localhost:8000" not in origins:
                origins.append("http://localhost:8000")
            return origins
        return []
    origins = [item.strip() for item in value.split(",") if item.strip()]
    if environment != "development" and "*" in origins:
        raise ConfigError("Wildcard CORS origin '*' is forbidden outside development.")
    return origins


@dataclass
class Settings:
    """Application settings with fail-closed startup validation."""

    environment: str = "development"
    enable_mock_auth: bool = False
    service_name: str = "table-data-api"
    service_version: str = "1.0.0"
    git_sha: str = "unknown"

    # Entra ID / OIDC / OBO
    tenant_id: str = ""
    api_audience: str = ""
    api_scope_uri: str = ""
    entra_pkce_client_id: str = ""
    client_id: str = ""
    client_secret: str = ""
    require_mfa_amr: bool = False
    required_auth_context: str = ""
    required_admin_auth_context: str = ""
    databricks_resource_id: str = DATABRICKS_RESOURCE_APP_ID
    jwks_url_override: str = ""

    # Warehouse backend
    warehouse_backend: str = "synthetic"
    databricks_host: str = ""
    databricks_warehouse_id: str = ""
    databricks_workload_client_ids: dict[str, str] = field(default_factory=dict)

    # Mandatory Redis + RO DuckDB snapshot + Warehouse sync + exports
    redis_url: str = ""
    redis_password: str = ""
    redis_ca_certs: str = ""
    snapshot_path: str = "./data/table_data_api_snapshot.duckdb"
    warehouse_sync_catalog: str = ""
    warehouse_sync_schema: str = ""
    warehouse_sync_client_id: str = ""
    warehouse_sync_client_secret: str = field(default="", repr=False)
    export_dir: str = "./data/exports"
    export_artifact_ttl_seconds: int = 900
    export_job_timeout_seconds: int = 120
    cursor_ttl_seconds: int = 600
    cursor_signing_secret: str = DEV_DEFAULT_CURSOR_SECRET

    # Quotas, rate limits & concurrency
    warehouse_max_concurrency: int = 16
    per_caller_max_concurrency: int = 4
    query_timeout_seconds: int = 30
    rate_limit_per_minute: int = 1000
    permission_sync_interval_seconds: int = 3600
    seed_default_policies: bool = True
    data_dictionary_url: str = ""
    data_dictionary_scope: str = ""

    # CORS
    allowed_origins: list[str] = field(default_factory=list)

    @property
    def is_mock_auth_active(self) -> bool:
        """Mock auth is strictly permitted ONLY in development with explicit opt-in."""
        return self.environment == "development" and self.enable_mock_auth

    @property
    def jwks_uri(self) -> str:
        if self.jwks_url_override:
            return self.jwks_url_override
        return f"https://login.microsoftonline.com/{self.tenant_id}/discovery/v2.0/keys"

    @property
    def obo_token_url(self) -> str:
        return f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/token"

    def _validate_auth_and_secrets(self) -> None:
        if not self.is_mock_auth_active:
            if not self.tenant_id or not self.tenant_id.strip():
                raise ConfigError("TENANT_ID is required outside development mock auth mode.")
            if not self.api_audience or not self.api_audience.strip():
                raise ConfigError("API_AUDIENCE is required outside development mock auth mode.")
            if not self.cursor_signing_secret or self.cursor_signing_secret == DEV_DEFAULT_CURSOR_SECRET:
                raise ConfigError(
                    "CURSOR_SIGNING_SECRET must be explicitly configured outside development mock auth mode."
                )

    def _validate_transport_and_redis(self) -> None:
        if self.environment != "development" and "*" in self.allowed_origins:
            raise ConfigError("Wildcard CORS origin '*' is forbidden outside development.")

        if self.redis_url and self.environment != "development":
            parsed_redis = urlsplit(self.redis_url)
            if (
                parsed_redis.scheme != "rediss"
                or not parsed_redis.hostname
                or parsed_redis.query
                or not (self.redis_password or parsed_redis.password)
            ):
                raise ConfigError(
                    "REDIS_URL must use authenticated Redis over TLS (rediss://) outside development."
                )

    def _validate_databricks_settings(self) -> None:
        if not self.databricks_host or not self.databricks_warehouse_id:
            raise ConfigError(
                "DATABRICKS_HOST and DATABRICKS_WAREHOUSE_ID are required when WAREHOUSE_BACKEND=databricks."
            )
        if not self.is_mock_auth_active and (not self.client_id or not self.client_secret):
            raise ConfigError(
                "CLIENT_ID and CLIENT_SECRET are required for Entra OBO when WAREHOUSE_BACKEND=databricks."
            )
        host = urlsplit(self.databricks_host)
        if host.scheme != "https" or not host.hostname or any(
            (host.username, host.password, host.query, host.path, host.fragment)
        ):
            raise ConfigError("DATABRICKS_HOST must be an HTTPS workspace origin.")
        for source_oid, databricks_client_id in self.databricks_workload_client_ids.items():
            try:
                if str(UUID(source_oid)) != source_oid or str(UUID(databricks_client_id)) != databricks_client_id:
                    raise ValueError("Expected canonical UUIDs.")
            except (ValueError, TypeError, AttributeError):
                raise ConfigError("Databricks workload mappings must contain canonical UUIDs.") from None
        if len(set(self.databricks_workload_client_ids.values())) != len(self.databricks_workload_client_ids):
            raise ConfigError("Each Entra workload must have a distinct Databricks principal.")

    def validate_startup(self) -> None:
        """Fail closed if required security configuration is missing or unsafe."""
        valid_envs = {"development", "staging", "production"}
        if self.environment not in valid_envs:
            raise ConfigError(
                f"Invalid ENVIRONMENT={self.environment!r}; must be one of {sorted(valid_envs)}"
            )
        if self.environment != "development" and self.enable_mock_auth:
            raise ConfigError(
                f"ENABLE_MOCK_AUTH=true is forbidden when ENVIRONMENT={self.environment!r}"
            )

        self._validate_auth_and_secrets()
        self._validate_transport_and_redis()

        if self.warehouse_backend not in {"synthetic", "databricks"}:
            raise ConfigError(f"Invalid WAREHOUSE_BACKEND={self.warehouse_backend!r}")
        if self.warehouse_backend == "databricks":
            self._validate_databricks_settings()
        if self.data_dictionary_url:
            origin = urlsplit(self.data_dictionary_url)
            schemes = {"http", "https"} if self.is_mock_auth_active else {"https"}
            if origin.scheme not in schemes or not origin.hostname or any(
                (origin.username, origin.password, origin.path, origin.query, origin.fragment)
            ):
                raise ConfigError("DATA_DICTIONARY_URL must be a service origin using HTTPS outside mock development.")
            if not self.is_mock_auth_active and not (self.data_dictionary_scope and self.client_id and self.client_secret):
                raise ConfigError("Dictionary sync requires DATA_DICTIONARY_SCOPE and Table Data API OBO credentials.")

    @classmethod
    def from_env(cls) -> "Settings":
        env = get_environment()
        enable_mock = is_mock_auth_enabled() or (
            env == "development" and _parse_bool(os.getenv("ENABLE_MOCK_AUTH"), default=False)
        )
        workload_mappings = json.loads(os.getenv("DATABRICKS_WORKLOAD_CLIENT_IDS") or "{}")
        if not isinstance(workload_mappings, dict):
            raise ConfigError("DATABRICKS_WORKLOAD_CLIENT_IDS must be a JSON object.")

        tenant_id = get_tenant_id()
        api_audience = get_api_audience()
        client_id = get_client_id()
        redis_url = get_redis_url()
        if not enable_mock and env != "development":
            validate_auth_config(
                tenant_id=tenant_id,
                client_id=client_id or api_audience,
                api_audience=api_audience,
            )

        settings = cls(
            environment=env,
            enable_mock_auth=enable_mock,
            service_version=os.getenv("SERVICE_VERSION", "1.0.0"),
            git_sha=os.getenv("GIT_SHA", "unknown"),
            tenant_id=tenant_id,
            api_audience=api_audience,
            api_scope_uri=os.getenv("API_SCOPE_URI", "").strip().rstrip("/"),
            entra_pkce_client_id=os.getenv("ENTRA_PKCE_CLIENT_ID", "").strip(),
            client_id=client_id,
            client_secret=os.getenv("CLIENT_SECRET", "").strip(),
            require_mfa_amr=_parse_bool(os.getenv("REQUIRE_MFA_AMR"), default=False),
            required_auth_context=os.getenv("REQUIRED_AUTH_CONTEXT", "").strip(),
            required_admin_auth_context=os.getenv("REQUIRED_ADMIN_AUTH_CONTEXT", "").strip(),
            databricks_resource_id=os.getenv("DATABRICKS_RESOURCE_ID", DATABRICKS_RESOURCE_APP_ID).strip(),
            jwks_url_override=os.getenv("JWKS_URL_OVERRIDE", "").strip(),
            warehouse_backend=os.getenv("WAREHOUSE_BACKEND", "synthetic").strip().lower(),
            databricks_host=os.getenv("DATABRICKS_HOST", "").strip().rstrip("/"),
            databricks_warehouse_id=os.getenv("DATABRICKS_WAREHOUSE_ID", "").strip(),
            databricks_workload_client_ids=workload_mappings,
            redis_url=redis_url,
            redis_password=os.getenv("REDIS_PASSWORD", "").strip(),
            redis_ca_certs=os.getenv("REDIS_CA_CERTS", "").strip(),
            snapshot_path=os.getenv("DUCKDB_SNAPSHOT_PATH", "./data/table_data_api_snapshot.duckdb").strip(),
            warehouse_sync_catalog=os.getenv("WAREHOUSE_SYNC_CATALOG", "").strip(),
            warehouse_sync_schema=os.getenv("WAREHOUSE_SYNC_SCHEMA", "").strip(),
            warehouse_sync_client_id=os.getenv("WAREHOUSE_SYNC_CLIENT_ID", "").strip(),
            warehouse_sync_client_secret=os.getenv("WAREHOUSE_SYNC_CLIENT_SECRET", "").strip(),
            export_dir=os.getenv("EXPORT_DIR", "./data/exports").strip(),
            export_artifact_ttl_seconds=int(os.getenv("EXPORT_ARTIFACT_TTL_SECONDS", "900")),
            export_job_timeout_seconds=int(os.getenv("EXPORT_JOB_TIMEOUT_SECONDS", "120")),
            cursor_ttl_seconds=int(os.getenv("CURSOR_TTL_SECONDS", "600")),
            cursor_signing_secret=os.getenv("CURSOR_SIGNING_SECRET", DEV_DEFAULT_CURSOR_SECRET),
            warehouse_max_concurrency=int(os.getenv("WAREHOUSE_MAX_CONCURRENCY", "16")),
            per_caller_max_concurrency=int(os.getenv("PER_CALLER_MAX_CONCURRENCY", "4")),
            query_timeout_seconds=int(os.getenv("QUERY_TIMEOUT_SECONDS", "30")),
            rate_limit_per_minute=int(os.getenv("RATE_LIMIT_PER_MINUTE", "1000")),
            permission_sync_interval_seconds=int(os.getenv("PERMISSION_SYNC_INTERVAL_SECONDS", "3600")),
            seed_default_policies=_parse_bool(os.getenv("SEED_DEFAULT_POLICIES"), default=env == "development"),
            data_dictionary_url=os.getenv("DATA_DICTIONARY_URL", "").strip().rstrip("/"),
            data_dictionary_scope=os.getenv("DATA_DICTIONARY_SCOPE", "").strip(),
            allowed_origins=_parse_origins(os.getenv("ALLOWED_ORIGINS"), env),
        )
        settings.validate_startup()
        return settings
