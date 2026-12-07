"""Mandatory Redis + RO DuckDB + Warehouse Write-Behind state store.

Durable warehouse-backed tables (``dataset_policies``, ``workload_registrations``,
``quota_configs``, ``export_jobs``, ``audit_events``, ``uc_grants``) write atomically
to the Redis overlay + ``stream:pending_sync`` outbox + ``cache_epoch`` via
``WriteBehindStore``, and read by merging the ``ReadOnlyDuckDBManager`` snapshot
baseline with the Redis overlay (respecting delete tombstones and snapshot generations).

Ephemeral Redis-only state:
- ``active_executions`` concurrency leases (``exec:active`` + ``exec:lease:*`` TTL keys)
- API rate limit counters (``ratelimit:*`` TTL counters)
- ``idempotency_records`` via ``platform_core.admin.IdempotencyGuard``
- In-flight export job queue (``queue:export_jobs`` via ``rpush`` / ``lpop``)
"""

from __future__ import annotations

import json
import math
import os
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

from fastapi import HTTPException, status
from platform_core.admin import AuditEvent, IdempotencyGuard, sanitize_audit_details
from platform_core.config import ConfigError, get_environment, get_redis_url
from platform_core.db import ReadOnlyDuckDBManager
from platform_core.outbox import SnapshotOutOfDate, WriteBehindStore, WriteGuardExpired
from platform_core.redis_client import RedisClient, get_redis_client
from platform_core.sync_worker import (
    DrainResult,
    PlatformSyncWorker,
    RedisDemoWarehouseSink,
    SnapshotRebuildResult,
    WarehouseSink,
)

DURABLE_TABLES: tuple[str, ...] = (
    "dataset_policies",
    "workload_registrations",
    "quota_configs",
    "export_jobs",
    "audit_events",
    "uc_grants",
)

STATE_PREFIX = "table-data-api"
OUTBOX_STREAM = f"{STATE_PREFIX}:stream:pending_sync"
EXPORT_QUEUE_KEY = f"{STATE_PREFIX}:queue:export_jobs"
EXECUTIONS_HASH_KEY = f"{STATE_PREFIX}:exec:active"
EXECUTION_LEASE_PREFIX = f"{STATE_PREFIX}:exec:lease"
EXECUTION_LOCK_KEY = f"{STATE_PREFIX}:exec:lock"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso(dt: datetime | None = None) -> str:
    target = dt or utc_now()
    return target.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_utc(value: str | None) -> datetime | None:
    if not value:
        return None
    normalized = value.replace("Z", "+00:00")
    return datetime.fromisoformat(normalized).astimezone(timezone.utc)


def _json_load_list(raw: Any) -> list[Any]:
    if isinstance(raw, list):
        return list(raw)
    if isinstance(raw, str) and raw:
        parsed = json.loads(raw)
        return list(parsed) if isinstance(parsed, list) else []
    return []


def _json_load_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str) and raw:
        parsed = json.loads(raw)
        return dict(parsed) if isinstance(parsed, dict) else {}
    return {}


class StateStore:
    """Thread-safe, multi-replica state store backed by Redis + RO DuckDB + Warehouse outbox."""

    def __init__(
        self,
        *,
        redis_client: RedisClient | None = None,
        redis_url: str = "",
        redis_password: str = "",
        redis_ca_certs: str = "",
        snapshot_path: str | Path | None = None,
        duckdb_manager: ReadOnlyDuckDBManager | None = None,
        warehouse_sink: WarehouseSink | None = None,
        environment: str | None = None,
        seed_defaults: bool = True,
        default_warehouse_max_concurrency: int = 16,
        default_per_caller_max_concurrency: int = 4,
        default_query_timeout_seconds: int = 30,
    ) -> None:
        self._lock = threading.RLock()
        self.environment = (environment or get_environment()).strip().lower()

        if redis_client is not None:
            self.redis: RedisClient = redis_client
        else:
            resolved_url = (redis_url or get_redis_url()).strip()
            if self.environment != "development" and not resolved_url:
                raise ConfigError(
                    f"REDIS_URL is required in environment '{self.environment}'."
                )
            self.redis = get_redis_client(
                url=resolved_url or None,
                allow_in_memory_fallback=(self.environment == "development"),
                password=redis_password or None,
                ssl_ca_certs=redis_ca_certs or None,
            )

        self.snapshot_path: Path | None = Path(snapshot_path) if snapshot_path else None
        if duckdb_manager is not None:
            self.db_manager = duckdb_manager
        elif self.snapshot_path is not None and self.snapshot_path.exists():
            self.db_manager = ReadOnlyDuckDBManager(self.snapshot_path)
        else:
            self.db_manager = ReadOnlyDuckDBManager()

        self.outbox = WriteBehindStore(
            self.redis, stream_name=OUTBOX_STREAM, overlay_prefix=f"{STATE_PREFIX}:overlay",
            epoch_key=f"{STATE_PREFIX}:cache_epoch",
        )
        self.idempotency_guard = IdempotencyGuard(
            self.redis,
            key_prefix="table_data_api:idemp",
        )
        self.warehouse_sink = warehouse_sink
        if self.warehouse_sink is None and self.environment == "development":
            self.warehouse_sink = RedisDemoWarehouseSink(
                self.redis, key_prefix=f"{STATE_PREFIX}:demo-warehouse", tables=DURABLE_TABLES,
            )

        if seed_defaults and self.environment == "development":
            self._seed_defaults(
                warehouse_max_concurrency=default_warehouse_max_concurrency,
                per_caller_max_concurrency=default_per_caller_max_concurrency,
                query_timeout_seconds=default_query_timeout_seconds,
            )

    def close(self) -> None:
        self.db_manager.close()

    # ------------------------------------------------------------------
    # Merged Read Helpers (RO DuckDB baseline + Redis overlay)
    # ------------------------------------------------------------------
    def _read_durable_table(self, table: str, pk_field: str) -> list[dict[str, Any]]:
        for attempt in range(2):
            base_rows, generation = self.db_manager.read_table_with_generation(table)
            try:
                return self.outbox.read_merged(
                    table,
                    base_rows,
                    pk_field,
                    snapshot_generation=generation,
                )
            except SnapshotOutOfDate:
                if attempt == 0 and self.snapshot_path is not None and self.snapshot_path.exists():
                    self.db_manager.swap_snapshot(self.snapshot_path)
                    continue
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="State snapshot is refreshing; retry shortly.",
                ) from None
        return []

    def _read_durable_row(
        self,
        table: str,
        pk_field: str,
        pk_value: str,
    ) -> dict[str, Any] | None:
        for attempt in range(2):
            base_rows, generation = self.db_manager.read_row_with_generation(
                table, pk_field, pk_value
            )
            try:
                rows = self.outbox.read_merged(
                    table,
                    base_rows,
                    pk_field,
                    snapshot_generation=generation,
                    pk_value=pk_value,
                )
                return rows[0] if rows else None
            except SnapshotOutOfDate:
                if attempt == 0 and self.snapshot_path is not None and self.snapshot_path.exists():
                    self.db_manager.swap_snapshot(self.snapshot_path)
                    continue
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="State snapshot is refreshing; retry shortly.",
                ) from None
        return None

    # ------------------------------------------------------------------
    # Warehouse Sync Worker Hook / Snapshot Rebuild
    # ------------------------------------------------------------------
    def build_sync_worker(
        self,
        *,
        sink: WarehouseSink | None = None,
        consumer_name: str = "sync-worker-1",
        max_attempts: int = 3,
    ) -> PlatformSyncWorker:
        """Create a ``PlatformSyncWorker`` bound to this store's Redis outbox and sink."""
        resolved_sink = sink or self.warehouse_sink
        if resolved_sink is None:
            raise ConfigError("A durable warehouse sink is required for the sync worker.")
        return PlatformSyncWorker(
            redis_client=self.redis,
            sink=resolved_sink,
            outbox=self.outbox,
            stream_name=self.outbox.stream_name,
            dlq_stream=f"{self.outbox.stream_name}:dlq",
            consumer_name=consumer_name,
            max_attempts=max_attempts,
        )

    def sync_and_rebuild_snapshot(
        self,
        *,
        sink: WarehouseSink | None = None,
        snapshot_path: str | Path | None = None,
        watermark_iso: str | None = None,
        rebuild: bool = True,
    ) -> tuple[DrainResult, SnapshotRebuildResult | None]:
        """Drain ``stream:pending_sync`` to the warehouse sink and rebuild the RO DuckDB snapshot."""
        worker = self.build_sync_worker(sink=sink)
        total_acked = 0
        total_retried = 0
        total_dlq = 0
        acked_ids: list[str] = []
        dlq_ids: list[str] = []

        while True:
            res = worker.drain_once(count=100)
            total_acked += res.acked
            total_retried += res.retried
            total_dlq += res.dlq
            acked_ids.extend(res.acked_ids)
            dlq_ids.extend(res.dlq_ids)
            if res.acked == 0 and res.dlq == 0:
                break

        drain_summary = DrainResult(
            acked=total_acked,
            retried=total_retried,
            dlq=total_dlq,
            acked_ids=tuple(acked_ids),
            dlq_ids=tuple(dlq_ids),
        )
        target_snapshot = Path(snapshot_path) if snapshot_path else self.snapshot_path
        rebuild_summary: SnapshotRebuildResult | None = None
        if target_snapshot is not None and (rebuild or total_acked):
            self.snapshot_path = target_snapshot
            rebuild_summary = worker.rebuild_ro_snapshot(
                target_snapshot,
                DURABLE_TABLES,
                duckdb_manager=self.db_manager,
                watermark_iso=watermark_iso,
            )
        return drain_summary, rebuild_summary

    # ------------------------------------------------------------------
    # Seeding Defaults (Idempotent across replicas)
    # ------------------------------------------------------------------
    def _seed_defaults(
        self,
        warehouse_max_concurrency: int,
        per_caller_max_concurrency: int,
        query_timeout_seconds: int,
    ) -> None:
        now = utc_iso()

        existing_datasets = {
            r["dataset_id"] for r in self._read_durable_table("dataset_policies", "dataset_id")
        }
        datasets = [
            {
                "dataset_id": "prod_catalog.finance.gl_transactions",
                "catalog_name": "prod_catalog",
                "schema_name": "finance",
                "table_name": "gl_transactions",
                "classification": "restricted",
                "allowed_columns": json.dumps([
                    "transaction_id",
                    "account_id",
                    "department",
                    "region",
                    "amount",
                    "currency",
                    "posted_date",
                    "customer_email",
                ]),
                "max_page_size": 100,
                "export_enabled": True,
                "max_export_rows": 50000,
                "max_export_bytes": 10485760,
                "approval_status": "approved",
                "description": "General ledger posted transactions",
                "steward_email": "finance-steward@contoso.com",
                "updated_by": "system",
                "updated_at": now,
            },
            {
                "dataset_id": "prod_catalog.finance.customer_accounts",
                "catalog_name": "prod_catalog",
                "schema_name": "finance",
                "table_name": "customer_accounts",
                "classification": "confidential",
                "allowed_columns": json.dumps([
                    "customer_id",
                    "full_name",
                    "department",
                    "region",
                    "tier",
                    "email",
                    "ssn",
                    "balance",
                ]),
                "max_page_size": 100,
                "export_enabled": True,
                "max_export_rows": 10000,
                "max_export_bytes": 5242880,
                "approval_status": "approved",
                "description": "Customer financial accounts with PII columns",
                "steward_email": "finance-steward@contoso.com",
                "updated_by": "system",
                "updated_at": now,
            },
            {
                "dataset_id": "prod_catalog.research.clinical_trials",
                "catalog_name": "prod_catalog",
                "schema_name": "research",
                "table_name": "clinical_trials",
                "classification": "internal",
                "allowed_columns": json.dumps([
                    "trial_id",
                    "study_name",
                    "region",
                    "phase",
                    "participant_count",
                    "study_status",
                    "lead_email",
                ]),
                "max_page_size": 100,
                "export_enabled": True,
                "max_export_rows": 20000,
                "max_export_bytes": 5242880,
                "approval_status": "approved",
                "description": "Aggregated regional clinical trial metrics",
                "steward_email": "research-steward@contoso.com",
                "updated_by": "system",
                "updated_at": now,
            },
            {
                "dataset_id": "prod_catalog.hr.employee_roster",
                "catalog_name": "prod_catalog",
                "schema_name": "hr",
                "table_name": "employee_roster",
                "classification": "confidential",
                "allowed_columns": json.dumps([
                    "employee_id",
                    "full_name",
                    "department",
                    "region",
                    "salary_band",
                    "email",
                    "ssn",
                ]),
                "max_page_size": 50,
                "export_enabled": False,
                "max_export_rows": 1000,
                "max_export_bytes": 1048576,
                "approval_status": "approved",
                "description": "Employee roster (export disabled)",
                "steward_email": "hr-steward@contoso.com",
                "updated_by": "system",
                "updated_at": now,
            },
            {
                "dataset_id": "prod_catalog.staging.pending_metrics",
                "catalog_name": "prod_catalog",
                "schema_name": "staging",
                "table_name": "pending_metrics",
                "classification": "internal",
                "allowed_columns": json.dumps(["metric_id", "name", "value"]),
                "max_page_size": 100,
                "export_enabled": False,
                "max_export_rows": 1000,
                "max_export_bytes": 1048576,
                "approval_status": "pending",
                "description": "Unapproved staging metrics table",
                "steward_email": "platform-steward@contoso.com",
                "updated_by": "system",
                "updated_at": now,
            },
        ]
        for ds in datasets:
            if ds["dataset_id"] not in existing_datasets:
                self.outbox.write_upsert("dataset_policies", "dataset_id", ds, updated_at=now, actor="system")

        existing_workloads = {
            r["workload_id"] for r in self._read_durable_table("workload_registrations", "workload_id")
        }
        if "wl-etl-001" not in existing_workloads:
            self.outbox.write_upsert(
                "workload_registrations",
                "workload_id",
                {
                    "workload_id": "wl-etl-001",
                    "name": "finance-etl-pipeline",
                    "entra_app_id": "app-etl-001",
                    "uc_principal": "etl_service_principal",
                    "allowed_datasets": json.dumps([
                        "prod_catalog.finance.gl_transactions",
                        "prod_catalog.research.clinical_trials",
                    ]),
                    "status": "active",
                    "description": "Nightly finance & research ingestion workload",
                    "created_by": "system",
                    "updated_at": now,
                },
                updated_at=now,
                actor="system",
            )

        existing_quotas = {
            r["scope"] for r in self._read_durable_table("quota_configs", "scope")
        }
        if "default" not in existing_quotas:
            self.outbox.write_upsert(
                "quota_configs",
                "scope",
                {
                    "scope": "default",
                    "max_concurrent_queries": int(per_caller_max_concurrency),
                    "max_concurrent_exports": max(1, int(per_caller_max_concurrency) // 2),
                    "max_rows_per_query": 1000,
                    "max_bytes_per_query": 2097152,
                    "query_timeout_seconds": int(query_timeout_seconds),
                    "warehouse_max_concurrency": int(warehouse_max_concurrency),
                    "updated_by": "system",
                    "updated_at": now,
                },
                updated_at=now,
                actor="system",
            )

        existing_grants = {
            r["grant_id"] for r in self._read_durable_table("uc_grants", "grant_id")
        }
        grants = [
            ("finance_analysts", "prod_catalog.finance.gl_transactions", {"department": ["finance"]}, ["customer_email"]),
            ("finance_analysts", "prod_catalog.finance.customer_accounts", {"department": ["finance"]}, ["ssn", "email"]),
            ("research_analysts", "prod_catalog.research.clinical_trials", {"region": ["NA", "EU"]}, ["lead_email"]),
            ("etl_service_principal", "prod_catalog.finance.gl_transactions", {"region": ["NA"]}, ["customer_email"]),
            ("etl_service_principal", "prod_catalog.research.clinical_trials", {}, ["lead_email"]),
            ("admin_principals", "prod_catalog.finance.gl_transactions", {}, []),
            ("admin_principals", "prod_catalog.finance.customer_accounts", {}, ["ssn"]),
        ]
        for principal, dataset_id, row_filter, masked_cols in grants:
            grant_id = f"{principal}::{dataset_id}"
            if grant_id not in existing_grants:
                self.outbox.write_upsert(
                    "uc_grants",
                    "grant_id",
                    {
                        "grant_id": grant_id,
                        "principal": principal,
                        "dataset_id": dataset_id,
                        "privilege": "SELECT",
                        "row_filter_json": json.dumps(row_filter),
                        "masked_columns_json": json.dumps(masked_cols),
                        "status": "active",
                        "updated_at": now,
                    },
                    updated_at=now,
                    actor="system",
                )

    # ------------------------------------------------------------------
    # Health & diagnostics
    # ------------------------------------------------------------------
    def ping(self) -> bool:
        if not self.redis.ping():
            return False
        if self.environment != "development" and self.db_manager.snapshot_path is None:
            if self.snapshot_path is None or not self.snapshot_path.is_file():
                return False
            self.db_manager.swap_snapshot(self.snapshot_path)
        if self.db_manager.snapshot_path is not None:
            self.db_manager.query("SELECT 1")
        return True

    # ------------------------------------------------------------------
    # Dataset Policies (Durable)
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_dataset(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "dataset_id": str(row["dataset_id"]),
            "catalog_name": str(row["catalog_name"]),
            "schema_name": str(row["schema_name"]),
            "table_name": str(row["table_name"]),
            "classification": str(row["classification"]),
            "allowed_columns": _json_load_list(row.get("allowed_columns")),
            "max_page_size": int(row["max_page_size"]),
            "export_enabled": bool(row["export_enabled"]),
            "max_export_rows": int(row["max_export_rows"]),
            "max_export_bytes": int(row["max_export_bytes"]),
            "approval_status": str(row["approval_status"]),
            "description": str(row.get("description") or ""),
            "steward_email": str(row.get("steward_email") or ""),
            "updated_by": str(row.get("updated_by") or "system"),
            "updated_at": str(row.get("updated_at") or ""),
        }

    def list_dataset_policies(self, approval_status: str | None = None) -> list[dict[str, Any]]:
        rows = self._read_durable_table("dataset_policies", "dataset_id")
        datasets = [self._row_to_dataset(r) for r in rows]
        if approval_status:
            datasets = [d for d in datasets if d["approval_status"] == approval_status]
        datasets.sort(key=lambda d: d["dataset_id"])
        return datasets

    def get_dataset_policy(self, dataset_id: str) -> dict[str, Any] | None:
        row = self._read_durable_row("dataset_policies", "dataset_id", dataset_id)
        return self._row_to_dataset(row) if row else None

    def upsert_dataset_policy(self, policy: dict[str, Any]) -> dict[str, Any]:
        now = utc_iso()
        dataset_id = policy.get("dataset_id") or (
            f"{policy['catalog_name']}.{policy['schema_name']}.{policy['table_name']}"
        )
        updated_by = str(policy.get("updated_by", "system"))
        row = {
            "dataset_id": dataset_id,
            "catalog_name": policy["catalog_name"],
            "schema_name": policy["schema_name"],
            "table_name": policy["table_name"],
            "classification": policy["classification"],
            "allowed_columns": json.dumps(list(policy["allowed_columns"])),
            "max_page_size": int(policy["max_page_size"]),
            "export_enabled": bool(policy["export_enabled"]),
            "max_export_rows": int(policy["max_export_rows"]),
            "max_export_bytes": int(policy["max_export_bytes"]),
            "approval_status": policy["approval_status"],
            "description": policy.get("description", ""),
            "steward_email": policy.get("steward_email", ""),
            "updated_by": updated_by,
            "updated_at": now,
        }
        self.outbox.write_upsert(
            "dataset_policies",
            "dataset_id",
            row,
            updated_at=now,
            actor=updated_by,
        )
        return self._row_to_dataset(row)

    # ------------------------------------------------------------------
    # Managed Workloads (Durable)
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_workload(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "workload_id": str(row["workload_id"]),
            "name": str(row["name"]),
            "entra_app_id": str(row["entra_app_id"]),
            "uc_principal": str(row["uc_principal"]),
            "allowed_datasets": _json_load_list(row.get("allowed_datasets")),
            "status": str(row["status"]),
            "description": str(row.get("description") or ""),
            "created_by": str(row.get("created_by") or "system"),
            "updated_at": str(row.get("updated_at") or ""),
        }

    def list_workloads(self) -> list[dict[str, Any]]:
        rows = self._read_durable_table("workload_registrations", "workload_id")
        workloads = [self._row_to_workload(r) for r in rows]
        workloads.sort(key=lambda w: w["workload_id"])
        return workloads

    def get_workload(self, workload_id: str) -> dict[str, Any] | None:
        row = self._read_durable_row("workload_registrations", "workload_id", workload_id)
        return self._row_to_workload(row) if row else None

    def get_workload_by_app_id(self, app_id: str) -> dict[str, Any] | None:
        for w in self.list_workloads():
            if w["entra_app_id"] == app_id:
                return w
        return None

    def upsert_workload(self, workload: dict[str, Any]) -> dict[str, Any]:
        now = utc_iso()
        workload_id = workload.get("workload_id") or f"wl-{uuid.uuid4().hex[:10]}"
        created_by = str(workload.get("created_by", "system"))
        row = {
            "workload_id": workload_id,
            "name": workload["name"],
            "entra_app_id": workload["entra_app_id"],
            "uc_principal": workload["uc_principal"],
            "allowed_datasets": json.dumps(list(workload["allowed_datasets"])),
            "status": workload.get("status", "active"),
            "description": workload.get("description", ""),
            "created_by": created_by,
            "updated_at": now,
        }
        self.outbox.write_upsert(
            "workload_registrations",
            "workload_id",
            row,
            updated_at=now,
            actor=created_by,
        )
        return self._row_to_workload(row)

    def delete_workload(self, workload_id: str) -> bool:
        existing = self.get_workload(workload_id)
        if not existing:
            return False
        self.outbox.write_delete(
            "workload_registrations",
            "workload_id",
            workload_id,
            updated_at=utc_iso(),
        )
        return True

    # ------------------------------------------------------------------
    # UC Grants (Durable)
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_grant(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "principal": str(row["principal"]),
            "dataset_id": str(row["dataset_id"]),
            "privilege": str(row.get("privilege") or "SELECT"),
            "row_filter": _json_load_dict(row.get("row_filter_json")),
            "masked_columns": _json_load_list(row.get("masked_columns_json")),
            "status": str(row.get("status") or "active"),
            "updated_at": str(row.get("updated_at") or ""),
        }

    def get_uc_grant(self, principal: str, dataset_id: str) -> dict[str, Any] | None:
        grant_id = f"{principal}::{dataset_id}"
        row = self._read_durable_row("uc_grants", "grant_id", grant_id)
        return self._row_to_grant(row) if row else None

    def set_uc_grant(
        self,
        principal: str,
        dataset_id: str,
        privilege: str = "SELECT",
        row_filter: dict[str, list[Any]] | None = None,
        masked_columns: list[str] | None = None,
        status: str = "active",
    ) -> dict[str, Any]:
        now = utc_iso()
        grant_id = f"{principal}::{dataset_id}"
        row = {
            "grant_id": grant_id,
            "principal": principal,
            "dataset_id": dataset_id,
            "privilege": privilege,
            "row_filter_json": json.dumps(row_filter or {}),
            "masked_columns_json": json.dumps(masked_columns or []),
            "status": status,
            "updated_at": now,
        }
        self.outbox.write_upsert("uc_grants", "grant_id", row, updated_at=now)
        return self._row_to_grant(row)

    def revoke_uc_grant(self, principal: str, dataset_id: str) -> bool:
        existing = self.get_uc_grant(principal, dataset_id)
        if not existing:
            return False
        self.set_uc_grant(
            principal=principal,
            dataset_id=dataset_id,
            privilege=existing["privilege"],
            row_filter=existing["row_filter"],
            masked_columns=existing["masked_columns"],
            status="revoked",
        )
        return True

    # ------------------------------------------------------------------
    # Quotas (Durable) & Active Executions / Rate Limits (Ephemeral Redis-Only)
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_quota(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "scope": str(row["scope"]),
            "max_concurrent_queries": int(row["max_concurrent_queries"]),
            "max_concurrent_exports": int(row["max_concurrent_exports"]),
            "max_rows_per_query": int(row["max_rows_per_query"]),
            "max_bytes_per_query": int(row["max_bytes_per_query"]),
            "query_timeout_seconds": int(row["query_timeout_seconds"]),
            "warehouse_max_concurrency": int(row["warehouse_max_concurrency"]),
            "updated_by": str(row.get("updated_by") or "system"),
            "updated_at": str(row.get("updated_at") or ""),
        }

    def get_quotas(self, scope: str = "default") -> dict[str, Any]:
        row = self._read_durable_row("quota_configs", "scope", scope)
        if not row and scope != "default":
            row = self._read_durable_row("quota_configs", "scope", "default")
        if not row:
            return {
                "scope": "default",
                "max_concurrent_queries": 4,
                "max_concurrent_exports": 2,
                "max_rows_per_query": 1000,
                "max_bytes_per_query": 2097152,
                "query_timeout_seconds": 30,
                "warehouse_max_concurrency": 16,
                "updated_by": "system",
                "updated_at": utc_iso(),
            }
        return self._row_to_quota(row)

    def update_quotas(self, updates: dict[str, Any], updated_by: str, scope: str = "default") -> dict[str, Any]:
        current = self.get_quotas(scope)
        now = utc_iso()
        merged = {**current, **updates, "scope": scope, "updated_by": updated_by, "updated_at": now}
        row = {
            "scope": scope,
            "max_concurrent_queries": int(merged["max_concurrent_queries"]),
            "max_concurrent_exports": int(merged["max_concurrent_exports"]),
            "max_rows_per_query": int(merged["max_rows_per_query"]),
            "max_bytes_per_query": int(merged["max_bytes_per_query"]),
            "query_timeout_seconds": int(merged["query_timeout_seconds"]),
            "warehouse_max_concurrency": int(merged["warehouse_max_concurrency"]),
            "updated_by": updated_by,
            "updated_at": now,
        }
        self.outbox.write_upsert(
            "quota_configs",
            "scope",
            row,
            updated_at=now,
            actor=updated_by,
        )
        return self._row_to_quota(row)

    def _acquire_redis_lock(self, key: str, ttl_seconds: int = 10) -> str | None:
        token = uuid.uuid4().hex
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if self.redis.set(key, token, ex=ttl_seconds, nx=True):
                return token
            time.sleep(0.005)
        return None

    def _release_redis_lock(self, key: str, token: str) -> None:
        self.redis.execute_if_value(key, token, lambda pipe: pipe.delete(key))

    def _prune_and_load_active_executions(self) -> dict[str, dict[str, Any]]:
        now = utc_iso()
        raw = self.redis.hgetall(EXECUTIONS_HASH_KEY)
        active: dict[str, dict[str, Any]] = {}
        stale_ids: list[str] = []
        for exec_id, raw_meta in raw.items():
            meta = json.loads(raw_meta)
            lease_exists = self.redis.get(f"{EXECUTION_LEASE_PREFIX}:{exec_id}") is not None
            if not lease_exists or str(meta.get("expires_at") or "") <= now:
                stale_ids.append(exec_id)
            else:
                active[exec_id] = meta
        if stale_ids:
            self.redis.hdel(EXECUTIONS_HASH_KEY, *stale_ids)
        return active

    def acquire_execution_slot(
        self,
        caller_oid: str,
        execution_type: str,
        lease_seconds: int = 60,
    ) -> tuple[bool, str | None, str | None]:
        """Atomically reserve per-caller and global warehouse execution slots in Redis."""
        now_dt = utc_now()
        now = utc_iso(now_dt)
        expires = utc_iso(now_dt + timedelta(seconds=lease_seconds))
        exec_id = f"exec-{uuid.uuid4().hex[:16]}"
        ttl = max(1, int(lease_seconds))

        with self._lock:
            lock_token = self._acquire_redis_lock(EXECUTION_LOCK_KEY)
            if not lock_token:
                return False, None, "warehouse_busy"
            try:
                active = self._prune_and_load_active_executions()
                quotas = self.get_quotas(caller_oid)

                caller_active = sum(
                    1
                    for meta in active.values()
                    if meta.get("caller_oid") == caller_oid and meta.get("execution_type") == execution_type
                )
                limit = (
                    int(quotas["max_concurrent_exports"])
                    if execution_type == "export"
                    else int(quotas["max_concurrent_queries"])
                )
                if caller_active >= limit:
                    return False, None, "caller_quota"

                if len(active) >= int(quotas["warehouse_max_concurrency"]):
                    return False, None, "warehouse_busy"

                meta = {
                    "execution_id": exec_id,
                    "caller_oid": caller_oid,
                    "execution_type": execution_type,
                    "started_at": now,
                    "expires_at": expires,
                }
                meta_json = json.dumps(meta)
                def queue(pipe):
                    pipe.set(f"{EXECUTION_LEASE_PREFIX}:{exec_id}", meta_json, ex=ttl)
                    pipe.hset(EXECUTIONS_HASH_KEY, exec_id, meta_json)
                if self.redis.execute_if_value(EXECUTION_LOCK_KEY, lock_token, queue) is None:
                    return False, None, "warehouse_busy"
                return True, exec_id, None
            finally:
                self._release_redis_lock(EXECUTION_LOCK_KEY, lock_token)

    def release_execution_slot(self, execution_id: str | None) -> None:
        if not execution_id:
            return
        with self._lock:
            with self.redis.pipeline(transaction=True) as pipe:
                pipe.delete(f"{EXECUTION_LEASE_PREFIX}:{execution_id}")
                pipe.hdel(EXECUTIONS_HASH_KEY, execution_id)
                pipe.execute()

    def count_active_executions(
        self,
        caller_oid: str | None = None,
        execution_type: str | None = None,
    ) -> int:
        with self._lock:
            active = self._prune_and_load_active_executions()
            return sum(
                1
                for meta in active.values()
                if (not caller_oid or meta.get("caller_oid") == caller_oid)
                and (not execution_type or meta.get("execution_type") == execution_type)
            )

    def check_rate_limit(
        self,
        caller_oid: str,
        *,
        scope: str = "api",
        limit: int = 1000,
        window_seconds: int = 60,
    ) -> tuple[bool, int]:
        """Return whether the request is allowed and how many seconds to wait if denied."""
        if limit <= 0:
            return True, 0
        window_seconds = max(1, window_seconds)
        bucket = int(time.time()) // window_seconds
        key = f"{STATE_PREFIX}:ratelimit:{scope}:{caller_oid}:{bucket}"
        with self.redis.pipeline() as pipe:
            pipe.incr(key)
            pipe.expire(key, window_seconds + 5)
            count, _ = pipe.execute()
        if count <= limit:
            return True, 0
        return False, max(1, math.ceil((bucket + 1) * window_seconds - time.time()))

    # ------------------------------------------------------------------
    # Export Jobs (Metadata Durable + In-Flight Queue in Redis List)
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_export_job(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "job_id": str(row["job_id"]),
            "caller_oid": str(row["caller_oid"]),
            "caller_email": str(row["caller_email"]),
            "caller_type": str(row["caller_type"]),
            "uc_principal": str(row["uc_principal"]),
            "dataset_id": str(row["dataset_id"]),
            "catalog_name": str(row["catalog_name"]),
            "schema_name": str(row["schema_name"]),
            "table_name": str(row["table_name"]),
            "columns": _json_load_list(row.get("columns_json")),
            "filters": _json_load_list(row.get("filters_json")),
            "format": str(row["format"]),
            "status": str(row["status"]),
            "row_count": int(row.get("row_count") or 0),
            "byte_count": int(row.get("byte_count") or 0),
            "artifact_path": row.get("artifact_path"),
            "error_code": row.get("error_code"),
            "error_message": row.get("error_message"),
            "correlation_id": str(row["correlation_id"]),
            "created_at": str(row["created_at"]),
            "started_at": row.get("started_at"),
            "completed_at": row.get("completed_at"),
            "expires_at": row.get("expires_at"),
            "worker_id": row.get("worker_id"),
        }

    def _export_job_to_row(self, job: dict[str, Any]) -> dict[str, Any]:
        return {
            "job_id": job["job_id"],
            "caller_oid": job["caller_oid"],
            "caller_email": job["caller_email"],
            "caller_type": job["caller_type"],
            "uc_principal": job["uc_principal"],
            "dataset_id": job["dataset_id"],
            "catalog_name": job["catalog_name"],
            "schema_name": job["schema_name"],
            "table_name": job["table_name"],
            "columns_json": json.dumps(job["columns"]),
            "filters_json": json.dumps(job.get("filters", [])),
            "format": job["format"],
            "status": job["status"],
            "row_count": int(job.get("row_count") or 0),
            "byte_count": int(job.get("byte_count") or 0),
            "artifact_path": job.get("artifact_path"),
            "error_code": job.get("error_code"),
            "error_message": job.get("error_message"),
            "correlation_id": job["correlation_id"],
            "created_at": job["created_at"],
            "started_at": job.get("started_at"),
            "completed_at": job.get("completed_at"),
            "expires_at": job.get("expires_at"),
            "worker_id": job.get("worker_id"),
        }

    def create_export_job(self, job: dict[str, Any]) -> dict[str, Any]:
        now = utc_iso()
        job_id = job.get("job_id") or f"exp-{uuid.uuid4().hex[:14]}"
        row = {
            "job_id": job_id,
            "caller_oid": job["caller_oid"],
            "caller_email": job["caller_email"],
            "caller_type": job["caller_type"],
            "uc_principal": job["uc_principal"],
            "dataset_id": job["dataset_id"],
            "catalog_name": job["catalog_name"],
            "schema_name": job["schema_name"],
            "table_name": job["table_name"],
            "columns_json": json.dumps(job["columns"]),
            "filters_json": json.dumps(job.get("filters", [])),
            "format": job["format"],
            "status": job.get("status", "queued"),
            "row_count": 0,
            "byte_count": 0,
            "artifact_path": None,
            "error_code": None,
            "error_message": None,
            "correlation_id": job["correlation_id"],
            "created_at": now,
            "started_at": None,
            "completed_at": None,
            "expires_at": None,
            "worker_id": None,
        }
        self.outbox.write_upsert(
            "export_jobs",
            "job_id",
            row,
            updated_at=now,
            actor=job["caller_email"],
            correlation_id=job["correlation_id"],
            enqueue=EXPORT_QUEUE_KEY if row["status"] == "queued" else None,
        )
        return self._row_to_export_job(row)

    def get_export_job(self, job_id: str) -> dict[str, Any] | None:
        row = self._read_durable_row("export_jobs", "job_id", job_id)
        return self._row_to_export_job(row) if row else None

    def list_export_jobs(
        self,
        caller_oid: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        rows = self._read_durable_table("export_jobs", "job_id")
        jobs = [self._row_to_export_job(r) for r in rows]
        if caller_oid:
            jobs = [j for j in jobs if j["caller_oid"] == caller_oid]
        if status:
            jobs = [j for j in jobs if j["status"] == status]
        jobs.sort(key=lambda j: j["created_at"], reverse=True)
        return jobs[: min(max(1, limit), 500)]

    def count_active_exports_for_caller(self, caller_oid: str) -> int:
        jobs = self.list_export_jobs(caller_oid=caller_oid, limit=500)
        return sum(1 for j in jobs if j["status"] in {"queued", "running"})

    def claim_next_export_job(self, worker_id: str) -> dict[str, Any] | None:
        def claim(job_id: str) -> dict[str, Any] | None:
            return self.update_export_job(
                job_id, expected_statuses={"queued"}, status="running",
                started_at=utc_iso(), worker_id=worker_id,
            )

        while job_id := self.redis.lpop(EXPORT_QUEUE_KEY):
            if job := claim(str(job_id)):
                return job

        # Recover queued jobs after a process stops between LPOP and a claim.
        queued = self.list_export_jobs(status="queued", limit=50)
        for job in reversed(queued):
            if claimed := claim(job["job_id"]):
                return claimed
        return None

    def update_export_job(
        self, job_id: str, *, expected_statuses: set[str] | None = None,
        expected_worker: str | None = None, **fields: Any,
    ) -> dict[str, Any] | None:
        allowed_cols = {
            "status",
            "row_count",
            "byte_count",
            "artifact_path",
            "error_code",
            "error_message",
            "started_at",
            "completed_at",
            "expires_at",
            "worker_id",
        }
        updates = {k: v for k, v in fields.items() if k in allowed_cols}
        key = f"{STATE_PREFIX}:export-lock:{job_id}"
        token = self._acquire_redis_lock(key)
        if not token:
            raise HTTPException(status_code=503, detail="Export state is busy. Retry shortly.")
        try:
            existing = self.get_export_job(job_id)
            if not existing:
                return None
            if expected_statuses is not None and existing["status"] not in expected_statuses:
                return None
            if expected_worker is not None and existing["worker_id"] != expected_worker:
                return None
            if not updates:
                return existing
            row = self._export_job_to_row({**existing, **updates})
            self.outbox.write_upsert(
                "export_jobs", "job_id", row, updated_at=utc_iso(),
                actor=existing["caller_email"], correlation_id=existing["correlation_id"],
                guard=(key, token),
            )
            return self._row_to_export_job(row)
        except WriteGuardExpired:
            raise HTTPException(status_code=503, detail="Export state is busy. Retry shortly.") from None
        finally:
            self._release_redis_lock(key, token)

    def cancel_export_job(self, job_id: str, reason: str = "Cancelled by request") -> dict[str, Any] | None:
        return self.update_export_job(
            job_id,
            expected_statuses={"queued", "running"},
            status="cancelled",
            error_code="cancelled",
            error_message=reason,
            completed_at=utc_iso(),
        ) or self.get_export_job(job_id)

    def recover_timed_out_exports(self, timeout_seconds: int) -> list[str]:
        cutoff = utc_iso(utc_now() - timedelta(seconds=timeout_seconds))
        now = utc_iso()
        running = self.list_export_jobs(status="running", limit=500)
        timed_out_ids: list[str] = []
        for job in running:
            started_at = job.get("started_at")
            if started_at and started_at <= cutoff:
                updated = self.update_export_job(
                    job["job_id"],
                    expected_statuses={"running"},
                    expected_worker=job["worker_id"],
                    status="failed",
                    error_code="timeout",
                    error_message="Export job exceeded execution timeout",
                    completed_at=now,
                )
                if updated:
                    timed_out_ids.append(job["job_id"])
        return timed_out_ids

    def cleanup_expired_exports(self, *, export_dir: str | Path | None = None) -> list[dict[str, Any]]:
        now = utc_iso()
        completed = self.list_export_jobs(status="completed", limit=500)
        expired: list[dict[str, Any]] = []
        base_dir = Path(export_dir).resolve() if export_dir else None
        for job in completed:
            expires_at = job.get("expires_at")
            if expires_at and expires_at <= now:
                artifact_path = job.get("artifact_path")
                if artifact_path:
                    candidate = Path(artifact_path).resolve()
                    if (base_dir is None or candidate.is_relative_to(base_dir)) and candidate.exists():
                        try:
                            os.remove(candidate)
                        except OSError:
                            pass
                updated = self.update_export_job(
                    job["job_id"],
                    expected_statuses={"completed"},
                    status="expired",
                    artifact_path=None,
                )
                if updated:
                    expired.append(updated)
        return expired

    # ------------------------------------------------------------------
    # Idempotency (delegated to platform_core.admin.IdempotencyGuard)
    # ------------------------------------------------------------------
    async def execute_idempotent_async(
        self,
        operation: Callable[[], Awaitable[tuple[int, Any]]],
        *,
        actor_oid: str,
        action: str,
        idempotency_key: str | None,
        payload: Any,
    ) -> tuple[int, Any, bool]:
        """Atomically reserve an idempotency key via Redis SET NX + CAS for async mutations."""
        if not idempotency_key:
            code, body = await operation()
            return code, body, False

        guard = self.idempotency_guard
        key = guard._redis_key(actor_oid, action, idempotency_key)
        payload_hash = guard.compute_payload_hash(payload)
        reservation = json.dumps({"payload_hash": payload_hash, "pending": uuid.uuid4().hex})
        if not guard.redis.set(key, reservation, nx=True, ex=guard.ttl_seconds):
            cached = guard.check(
                actor=actor_oid,
                action=action,
                idempotency_key=idempotency_key,
                payload=payload,
            )
            if cached is None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Idempotency reservation changed. Retry the request.",
                )
            return int(cached["status_code"]), cached["body"], True

        code, body = await operation()
        completed = json.dumps(
            {"payload_hash": payload_hash, "status_code": int(code), "body": body},
            default=str,
        )
        if not guard.redis.compare_and_set(key, reservation, completed, ttl_seconds=guard.ttl_seconds):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Idempotency reservation expired before the response was saved.",
            )
        return int(code), body, False

    def get_idempotency_record(
        self,
        idempotency_key: str,
        actor_oid: str,
        action: str,
        payload: Any = None,
    ) -> dict[str, Any] | None:
        return self.idempotency_guard.check(
            actor=actor_oid,
            action=action,
            idempotency_key=idempotency_key,
            payload=payload,
        )

    def save_idempotency_record(
        self,
        idempotency_key: str,
        actor_oid: str,
        action: str,
        payload: Any,
        status_code: int,
        response: Any,
    ) -> None:
        self.idempotency_guard.record(
            actor=actor_oid,
            action=action,
            idempotency_key=idempotency_key,
            payload=payload,
            status_code=status_code,
            body=response,
        )

    # ------------------------------------------------------------------
    # Immutable Audit Log (Durable + platform_core.admin AuditEvent / sanitize_audit_details)
    # ------------------------------------------------------------------
    @staticmethod
    def _sanitize_details(details: dict[str, Any] | None) -> dict[str, Any]:
        return sanitize_audit_details(details)

    def append_audit_event(
        self,
        *,
        correlation_id: str,
        service: str,
        environment: str,
        actor_email: str,
        actor_oid: str,
        actor_role: str,
        caller_type: str,
        principal: str,
        action: str,
        resource: str,
        outcome: str,
        table_full_name: str | None = None,
        query_id: str | None = None,
        rows_returned: int = 0,
        bytes_returned: int = 0,
        latency_ms: int = 0,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        event_id = f"evt-{uuid.uuid4().hex[:16]}"
        created_at = utc_iso()
        safe_details = sanitize_audit_details(details)
        event = AuditEvent(
            event_id=event_id,
            correlation_id=correlation_id,
            service=service,
            environment=environment,
            actor_email=actor_email,
            actor_role=actor_role,
            action=action,
            resource=resource,
            outcome=outcome,
            created_at=created_at,
            details={
                **safe_details,
                "caller_type": caller_type,
                "principal": principal,
                "table_full_name": table_full_name,
                "query_id": query_id,
                "rows_returned": int(rows_returned),
                "bytes_returned": int(bytes_returned),
                "latency_ms": int(latency_ms),
            },
        )
        row = {
            "event_id": event.event_id,
            "correlation_id": event.correlation_id,
            "service": event.service,
            "environment": event.environment,
            "actor_email": event.actor_email,
            "actor_oid": actor_oid,
            "actor_role": event.actor_role,
            "caller_type": caller_type,
            "principal": principal,
            "action": event.action,
            "resource": event.resource,
            "table_full_name": table_full_name,
            "query_id": query_id,
            "rows_returned": int(rows_returned),
            "bytes_returned": int(bytes_returned),
            "latency_ms": int(latency_ms),
            "outcome": event.outcome,
            "created_at": event.created_at,
            "details_json": json.dumps(safe_details, sort_keys=True),
        }
        self.outbox.write_upsert(
            "audit_events",
            "event_id",
            row,
            updated_at=event.created_at,
            actor=actor_email,
            correlation_id=correlation_id,
        )
        return event.model_dump()

    def query_audit_events(
        self,
        *,
        correlation_id: str | None = None,
        actor: str | None = None,
        action: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        rows = self._read_durable_table("audit_events", "event_id")
        result: list[dict[str, Any]] = []
        for r in rows:
            if correlation_id and r.get("correlation_id") != correlation_id:
                continue
            if actor and r.get("actor_email") != actor and r.get("actor_oid") != actor:
                continue
            if action and r.get("action") != action:
                continue

            details = sanitize_audit_details(_json_load_dict(r.get("details_json")))
            details.setdefault("caller_type", r.get("caller_type", ""))
            details.setdefault("principal", r.get("principal", ""))
            if r.get("table_full_name"):
                details["table_full_name"] = r["table_full_name"]
            if r.get("query_id"):
                details["query_id"] = r["query_id"]
            details["rows_returned"] = int(r.get("rows_returned") or 0)
            details["bytes_returned"] = int(r.get("bytes_returned") or 0)
            details["latency_ms"] = int(r.get("latency_ms") or 0)

            result.append(
                AuditEvent(
                    event_id=str(r["event_id"]),
                    correlation_id=str(r.get("correlation_id") or ""),
                    service=str(r.get("service") or ""),
                    environment=str(r.get("environment") or ""),
                    actor_email=str(r.get("actor_email") or ""),
                    actor_role=str(r.get("actor_role") or ""),
                    action=str(r.get("action") or ""),
                    resource=str(r.get("resource") or ""),
                    outcome=str(r.get("outcome") or "success"),
                    created_at=str(r.get("created_at") or ""),
                    details=details,
                ).model_dump()
            )
        result.sort(key=lambda e: e["created_at"], reverse=True)
        capped = min(max(1, limit), 200)
        return result[:capped]

    def get_export_metrics(self, *, now: datetime) -> dict[str, Any]:
        jobs = self._read_durable_table("export_jobs", "job_id")
        queued = [j["created_at"] for j in jobs if j["status"] == "queued"]
        oldest = parse_utc(min(queued)) if queued else None
        recent_cutoff = utc_iso(now - timedelta(hours=1))
        return {
            "queued_exports": len(queued),
            "running_exports": sum(j["status"] == "running" for j in jobs),
            "oldest_queued_export_age_seconds": max(0, int((now - oldest).total_seconds())) if oldest else None,
            "failed_exports_last_hour": sum(
                j["status"] == "failed" and (j.get("completed_at") or "") >= recent_cutoff for j in jobs
            ),
            "last_export_started_at": max((j["started_at"] for j in jobs if j.get("started_at")), default=None),
        }

    def get_metrics_snapshot(self) -> dict[str, Any]:
        datasets = self.list_dataset_policies(approval_status="approved")
        workloads = [w for w in self.list_workloads() if w["status"] == "active"]
        audit_rows = self._read_durable_table("audit_events", "event_id")
        return {
            "approved_datasets": len(datasets),
            "active_workloads": len(workloads),
            **self.get_export_metrics(now=utc_now()),
            "active_executions": self.count_active_executions(),
            "audit_events_total": len(audit_rows),
            "cache_epoch": self.outbox.get_cache_epoch(),
        }
