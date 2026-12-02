"""Fail-closed runtime configuration for Table Data API."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from urllib.parse import urlsplit
from uuid import UUID
from typing import Literal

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
        return ["http://localhost:3000", "http://localhost:8000"] if environment == "development" else []
    origins = [item.strip() for item in value.split(",") if item.strip()]
    if environment != "development" and "*" in origins:
        raise ValueError("Wildcard CORS origin '*' is forbidden outside development.")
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

    # Durable shared store & exports
    state_db_path: str = "./data/table_data_api.db"
    database_url: str = ""
    export_dir: str = "./data/exports"
    export_artifact_ttl_seconds: int = 900
    export_job_timeout_seconds: int = 120
    cursor_ttl_seconds: int = 600
    cursor_signing_secret: str = DEV_DEFAULT_CURSOR_SECRET

    # Quotas & concurrency
    warehouse_max_concurrency: int = 16
    per_caller_max_concurrency: int = 4
    query_timeout_seconds: int = 30
    seed_default_policies: bool = True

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

    def validate_startup(self) -> None:
        """Fail closed if required security configuration is missing or unsafe."""
        valid_envs = {"development", "staging", "production"}
        if self.environment not in valid_envs:
            raise RuntimeError(f"Invalid ENVIRONMENT={self.environment!r}; must be one of {sorted(valid_envs)}")

        if self.environment != "development" and self.enable_mock_auth:
            raise RuntimeError(
                f"ENABLE_MOCK_AUTH=true is forbidden when ENVIRONMENT={self.environment!r}"
            )

        if not self.is_mock_auth_active:
            if not self.tenant_id or not self.tenant_id.strip():
                raise RuntimeError("TENANT_ID is required outside development mock auth mode.")
            if not self.api_audience or not self.api_audience.strip():
                raise RuntimeError("API_AUDIENCE is required outside development mock auth mode.")
            if not self.cursor_signing_secret or self.cursor_signing_secret == DEV_DEFAULT_CURSOR_SECRET:
                raise RuntimeError(
                    "CURSOR_SIGNING_SECRET must be explicitly configured outside development mock auth mode."
                )

        if self.environment != "development" and "*" in self.allowed_origins:
            raise RuntimeError("Wildcard CORS origin '*' is forbidden outside development.")

        if self.warehouse_backend not in {"synthetic", "databricks"}:
            raise RuntimeError(f"Invalid WAREHOUSE_BACKEND={self.warehouse_backend!r}")

        if self.warehouse_backend == "databricks":
            if not self.databricks_host or not self.databricks_warehouse_id:
                raise RuntimeError(
                    "DATABRICKS_HOST and DATABRICKS_WAREHOUSE_ID are required when WAREHOUSE_BACKEND=databricks."
                )
            if not self.is_mock_auth_active and (not self.client_id or not self.client_secret):
                raise RuntimeError(
                    "CLIENT_ID and CLIENT_SECRET are required for Entra OBO when WAREHOUSE_BACKEND=databricks."
                )
            host = urlsplit(self.databricks_host)
            if host.scheme != "https" or not host.hostname or any(
                (host.username, host.password, host.query, host.path, host.fragment)
            ):
                raise RuntimeError("DATABRICKS_HOST must be an HTTPS workspace origin.")
            for source_oid, databricks_client_id in self.databricks_workload_client_ids.items():
                try:
                    if str(UUID(source_oid)) != source_oid or str(UUID(databricks_client_id)) != databricks_client_id:
                        raise ValueError("Expected canonical UUIDs.")
                except (ValueError, TypeError, AttributeError):
                    raise RuntimeError("Databricks workload mappings must contain canonical UUIDs.") from None
            if len(set(self.databricks_workload_client_ids.values())) != len(self.databricks_workload_client_ids):
                raise RuntimeError("Each Entra workload must have a distinct Databricks principal.")

    @classmethod
    def from_env(cls) -> "Settings":
        env = os.getenv("ENVIRONMENT", "development").strip().lower()
        enable_mock = _parse_bool(os.getenv("ENABLE_MOCK_AUTH"), default=False)
        workload_mappings = json.loads(os.getenv("DATABRICKS_WORKLOAD_CLIENT_IDS") or "{}")
        if not isinstance(workload_mappings, dict):
            raise RuntimeError("DATABRICKS_WORKLOAD_CLIENT_IDS must be a JSON object.")
        settings = cls(
            environment=env,
            enable_mock_auth=enable_mock,
            service_version=os.getenv("SERVICE_VERSION", "1.0.0"),
            git_sha=os.getenv("GIT_SHA", "unknown"),
            tenant_id=os.getenv("TENANT_ID", "").strip(),
            api_audience=os.getenv("API_AUDIENCE", "").strip(),
            api_scope_uri=os.getenv("API_SCOPE_URI", "").strip().rstrip("/"),
            entra_pkce_client_id=os.getenv("ENTRA_PKCE_CLIENT_ID", "").strip(),
            client_id=os.getenv("CLIENT_ID", "").strip(),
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
            state_db_path=os.getenv("STATE_DB_PATH", "./data/table_data_api.db").strip(),
            database_url=os.getenv("DATABASE_URL", "").strip(),
            export_dir=os.getenv("EXPORT_DIR", "./data/exports").strip(),
            export_artifact_ttl_seconds=int(os.getenv("EXPORT_ARTIFACT_TTL_SECONDS", "900")),
            export_job_timeout_seconds=int(os.getenv("EXPORT_JOB_TIMEOUT_SECONDS", "120")),
            cursor_ttl_seconds=int(os.getenv("CURSOR_TTL_SECONDS", "600")),
            cursor_signing_secret=os.getenv("CURSOR_SIGNING_SECRET", DEV_DEFAULT_CURSOR_SECRET),
            warehouse_max_concurrency=int(os.getenv("WAREHOUSE_MAX_CONCURRENCY", "16")),
            per_caller_max_concurrency=int(os.getenv("PER_CALLER_MAX_CONCURRENCY", "4")),
            query_timeout_seconds=int(os.getenv("QUERY_TIMEOUT_SECONDS", "30")),
            seed_default_policies=_parse_bool(os.getenv("SEED_DEFAULT_POLICIES"), default=True),
            allowed_origins=_parse_origins(os.getenv("ALLOWED_ORIGINS"), env),
        )
        settings.validate_startup()
        return settings
