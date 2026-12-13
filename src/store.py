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

import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import HTTPException, status
from platform_core.admin import IdempotencyGuard
from platform_core.config import ConfigError, get_environment, get_redis_url
from platform_core.db import ReadOnlyDuckDBManager
from platform_core.outbox import (
    WriteBehindStore,
    parse_utc_iso,
    run_with_snapshot_reload,
)
from platform_core.redis_client import RedisClient, get_redis_client
from platform_core.sync_worker import (
    DrainResult,
    PlatformSyncWorker,
    RedisDemoWarehouseSink,
    SnapshotRebuildResult,
    WarehouseSink,
)

from src.store_audit import AuditAndIdempotencyMixin
from src.store_constants import (
    DURABLE_TABLES,
    EXECUTION_LEASE_PREFIX,
    EXECUTION_LOCK_KEY,
    EXECUTIONS_HASH_KEY,
    EXPORT_QUEUE_KEY,
    OUTBOX_STREAM,
    STATE_PREFIX,
    _json_load_dict,
    _json_load_list,
)
from src.store_exports import ExportStoreMixin
from src.store_governance import GovernanceStoreMixin
from src.store_seed import seed_default_state

__all__ = [
    "DURABLE_TABLES",
    "EXECUTIONS_HASH_KEY",
    "EXECUTION_LEASE_PREFIX",
    "EXECUTION_LOCK_KEY",
    "EXPORT_QUEUE_KEY",
    "OUTBOX_STREAM",
    "STATE_PREFIX",
    "StateStore",
    "_json_load_dict",
    "_json_load_list",
    "parse_utc",
    "utc_iso",
    "utc_now",
]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso(dt: datetime | None = None) -> str:
    target = dt or utc_now()
    return target.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_utc(value: str | None) -> datetime | None:
    return parse_utc_iso(value)


class StateStore(GovernanceStoreMixin, ExportStoreMixin, AuditAndIdempotencyMixin):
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
            self.redis,
            stream_name=OUTBOX_STREAM,
            overlay_prefix=f"{STATE_PREFIX}:overlay",
            epoch_key=f"{STATE_PREFIX}:cache_epoch",
        )
        self.idempotency_guard = IdempotencyGuard(
            self.redis,
            key_prefix="table_data_api:idemp",
        )
        self.warehouse_sink = warehouse_sink
        if self.warehouse_sink is None and self.environment == "development":
            self.warehouse_sink = RedisDemoWarehouseSink(
                self.redis,
                key_prefix=f"{STATE_PREFIX}:demo-warehouse",
                tables=DURABLE_TABLES,
            )

        if seed_defaults and self.environment == "development":
            self._seed_defaults(
                warehouse_max_concurrency=default_warehouse_max_concurrency,
                per_caller_max_concurrency=default_per_caller_max_concurrency,
                query_timeout_seconds=default_query_timeout_seconds,
            )

    @staticmethod
    def _time_now() -> float:
        return time.time()

    @staticmethod
    def _utc_now() -> datetime:
        return utc_now()

    @staticmethod
    def _utc_iso(dt: datetime | None = None) -> str:
        return utc_iso(dt)

    @staticmethod
    def _parse_utc(value: str | None) -> datetime | None:
        return parse_utc(value)

    def close(self) -> None:
        self.db_manager.close()

    # ------------------------------------------------------------------
    # Merged Read Helpers (RO DuckDB baseline + Redis overlay)
    # ------------------------------------------------------------------
    def _reload_snapshot_if_present(self) -> bool:
        if self.snapshot_path is not None and self.snapshot_path.exists():
            self.db_manager.swap_snapshot(self.snapshot_path)
            return True
        return False

    def _raise_snapshot_refreshing(self) -> Any:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="State snapshot is refreshing; retry shortly.",
        )

    def _read_durable_table(self, table: str, pk_field: str) -> list[dict[str, Any]]:
        def _read() -> list[dict[str, Any]]:
            base_rows, generation = self.db_manager.read_table_with_generation(table)
            return self.outbox.read_merged(
                table,
                base_rows,
                pk_field,
                snapshot_generation=generation,
            )

        return run_with_snapshot_reload(
            _read,
            self._reload_snapshot_if_present,
            on_exhausted=self._raise_snapshot_refreshing,
        )

    def _read_durable_row(
        self,
        table: str,
        pk_field: str,
        pk_value: str,
    ) -> dict[str, Any] | None:
        def _read() -> dict[str, Any] | None:
            base_rows, generation = self.db_manager.read_row_with_generation(
                table, pk_field, pk_value
            )
            rows = self.outbox.read_merged(
                table,
                base_rows,
                pk_field,
                snapshot_generation=generation,
                pk_value=pk_value,
            )
            return rows[0] if rows else None

        return run_with_snapshot_reload(
            _read,
            self._reload_snapshot_if_present,
            on_exhausted=self._raise_snapshot_refreshing,
        )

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

    def _seed_defaults(
        self,
        warehouse_max_concurrency: int,
        per_caller_max_concurrency: int,
        query_timeout_seconds: int,
    ) -> None:
        seed_default_state(
            self,
            warehouse_max_concurrency=warehouse_max_concurrency,
            per_caller_max_concurrency=per_caller_max_concurrency,
            query_timeout_seconds=query_timeout_seconds,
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

    def get_metrics_snapshot(self) -> dict[str, Any]:
        datasets = self.list_dataset_policies(approval_status="approved")
        workloads = [w for w in self.list_workloads() if w["status"] == "active"]
        audit_rows = self._read_durable_table("audit_events", "event_id")
        return {
            "approved_datasets": len(datasets),
            "active_workloads": len(workloads),
            **self.get_export_metrics(now=self._utc_now()),
            "active_executions": self.count_active_executions(),
            "audit_events_total": len(audit_rows),
            "cache_epoch": self.outbox.get_cache_epoch(),
        }
