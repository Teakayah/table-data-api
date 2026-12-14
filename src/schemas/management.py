"""Pydantic request and response schemas for developer onboarding and admin endpoints."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import HTTPException, status
from platform_core.admin import AuditEvent, ServiceStatus
from pydantic import BaseModel, Field, model_validator

from src.governance import validate_identifier


class ServiceStatusResponse(ServiceStatus):
    pass


class AuditEventResponse(AuditEvent):
    pass


class WarmupQuerySpec(BaseModel):
    name: str = Field(default="default", min_length=1, max_length=128)
    columns: list[str] | None = None
    filters: list[dict[str, Any]] = Field(default_factory=list, max_length=25)
    page_size: int = Field(default=100, ge=1, le=5000)
    max_pages: int = Field(default=1, ge=1, le=20)


class CuratedQueryPreset(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    description: str = Field(default="", max_length=500)
    columns: list[str] | None = None
    filters: list[dict[str, Any]] = Field(default_factory=list, max_length=25)
    order_by: list[dict[str, str]] = Field(default_factory=list, max_length=5)
    page_size: int = Field(default=100, ge=1, le=5000)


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
    permission_mode: Literal["catalog_sync", "catalog_subset"] = "catalog_sync"
    allowed_entra_groups: list[str] = Field(default_factory=list)
    permissions_synced_at: str | None = None
    cache_enabled: bool = True
    cache_ttl_seconds: int = Field(default=86400, ge=0, le=604800)
    cache_scope: Literal["caller_private", "group_shared"] = "caller_private"
    stale_while_revalidate_seconds: int = Field(default=0, ge=0, le=86400)
    cache_max_entry_bytes: int = Field(default=1048576, ge=1024, le=10485760)
    warmup_enabled: bool = False
    warmup_max_pages: int = Field(default=1, ge=1, le=20)
    warmup_queries: list[WarmupQuerySpec] = Field(default_factory=list, max_length=20)
    auto_warm_top_n: int = Field(default=0, ge=0, le=25)
    query_mode: Literal["flexible", "curated_presets_only"] = "flexible"
    curated_presets: list[CuratedQueryPreset] = Field(default_factory=list, max_length=20)
    forced_filters: list[dict[str, Any]] = Field(default_factory=list, max_length=10)
    primary_key_column: str | None = Field(default=None, max_length=128)
    sortable_columns: list[str] = Field(default_factory=list)
    allow_sorting: bool = True
    allow_pk_lookup: bool = False
    allow_aggregates: bool = False
    require_dq_pass: bool = False
    deprecation_status: Literal["active", "deprecated"] = "active"
    sunset_at: str | None = Field(default=None, max_length=64)

    model_config = {"populate_by_name": True}

    def resolved_fields(self) -> dict[str, Any]:
        cat = self.catalog_name or self.catalog
        sch = self.schema_name or self.schema_alias
        tbl = self.table_name or self.table
        if not cat or not sch or not tbl:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="catalog_name/catalog, schema_name/schema, and table_name/table are required",
            )
        validate_identifier(cat, "catalog")
        validate_identifier(sch, "schema")
        validate_identifier(tbl, "table")
        for col in self.allowed_columns:
            validate_identifier(col, "column")
        if self.primary_key_column:
            validate_identifier(self.primary_key_column, "primary key")
        for col in self.sortable_columns:
            validate_identifier(col, "sortable column")
        for flt in self.forced_filters:
            if isinstance(flt, dict) and flt.get("column"):
                validate_identifier(str(flt["column"]), "forced filter column")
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
            "permission_mode": self.permission_mode,
            "allowed_entra_groups": list(self.allowed_entra_groups),
            "permissions_synced_at": self.permissions_synced_at,
            "cache_enabled": self.cache_enabled,
            "cache_ttl_seconds": self.cache_ttl_seconds,
            "cache_scope": self.cache_scope,
            "stale_while_revalidate_seconds": self.stale_while_revalidate_seconds,
            "cache_max_entry_bytes": self.cache_max_entry_bytes,
            "warmup_enabled": self.warmup_enabled,
            "warmup_max_pages": self.warmup_max_pages,
            "warmup_queries": [q.model_dump(mode="json") for q in self.warmup_queries],
            "auto_warm_top_n": self.auto_warm_top_n,
            "query_mode": self.query_mode,
            "curated_presets": [p.model_dump(mode="json") for p in self.curated_presets],
            "forced_filters": list(self.forced_filters),
            "primary_key_column": self.primary_key_column,
            "sortable_columns": list(self.sortable_columns),
            "allow_sorting": self.allow_sorting,
            "allow_pk_lookup": self.allow_pk_lookup,
            "allow_aggregates": self.allow_aggregates,
            "require_dq_pass": self.require_dq_pass,
            "deprecation_status": self.deprecation_status,
            "sunset_at": self.sunset_at,
        }


class DatasetPolicyUpdateRequest(BaseModel):
    classification: Literal["public", "internal", "restricted", "confidential"] | None = None
    allowed_columns: list[str] | None = Field(default=None, min_length=1)
    max_page_size: int | None = Field(default=None, ge=1, le=5000)
    export_enabled: bool | None = None
    max_export_rows: int | None = Field(default=None, ge=0, le=1000000)
    max_export_bytes: int | None = Field(default=None, ge=0, le=536870912)
    approval_status: Literal["pending", "approved", "revoked"] | None = None
    description: str | None = None
    steward_email: str | None = None
    permission_mode: Literal["catalog_sync", "catalog_subset"] | None = None
    allowed_entra_groups: list[str] | None = None
    permissions_synced_at: str | None = None
    cache_enabled: bool | None = None
    cache_ttl_seconds: int | None = Field(default=None, ge=0, le=604800)
    cache_scope: Literal["caller_private", "group_shared"] | None = None
    stale_while_revalidate_seconds: int | None = Field(default=None, ge=0, le=86400)
    cache_max_entry_bytes: int | None = Field(default=None, ge=1024, le=10485760)
    warmup_enabled: bool | None = None
    warmup_max_pages: int | None = Field(default=None, ge=1, le=20)
    warmup_queries: list[WarmupQuerySpec] | None = Field(default=None, max_length=20)
    auto_warm_top_n: int | None = Field(default=None, ge=0, le=25)
    query_mode: Literal["flexible", "curated_presets_only"] | None = None
    curated_presets: list[CuratedQueryPreset] | None = Field(default=None, max_length=20)
    forced_filters: list[dict[str, Any]] | None = Field(default=None, max_length=10)
    primary_key_column: str | None = Field(default=None, max_length=128)
    sortable_columns: list[str] | None = None
    allow_sorting: bool | None = None
    allow_pk_lookup: bool | None = None
    allow_aggregates: bool | None = None
    require_dq_pass: bool | None = None
    deprecation_status: Literal["active", "deprecated"] | None = None
    sunset_at: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def _validate_policy_identifiers(self) -> "DatasetPolicyUpdateRequest":
        for col in self.allowed_columns or []:
            validate_identifier(col, "column")
        if self.primary_key_column:
            validate_identifier(self.primary_key_column, "primary key")
        for col in self.sortable_columns or []:
            validate_identifier(col, "sortable column")
        for flt in self.forced_filters or []:
            if isinstance(flt, dict) and flt.get("column"):
                validate_identifier(str(flt["column"]), "forced filter column")
        return self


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
    permission_mode: str = "catalog_sync"
    allowed_entra_groups: list[str] = Field(default_factory=list)
    permissions_synced_at: str | None = None
    cache_enabled: bool = True
    cache_ttl_seconds: int = 86400
    cache_scope: str = "caller_private"
    stale_while_revalidate_seconds: int = 0
    cache_max_entry_bytes: int = 1048576
    warmup_enabled: bool = False
    warmup_max_pages: int = 1
    warmup_queries: list[WarmupQuerySpec] = Field(default_factory=list)
    auto_warm_top_n: int = 0
    query_mode: str = "flexible"
    curated_presets: list[CuratedQueryPreset] = Field(default_factory=list)
    forced_filters: list[dict[str, Any]] = Field(default_factory=list)
    primary_key_column: str | None = None
    sortable_columns: list[str] = Field(default_factory=list)
    allow_sorting: bool = True
    allow_pk_lookup: bool = False
    allow_aggregates: bool = False
    require_dq_pass: bool = False
    deprecation_status: str = "active"
    sunset_at: str | None = None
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
