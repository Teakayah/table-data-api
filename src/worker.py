"""Standalone asynchronous export worker process.

Usage:
    python -m src.worker --once
    python -m src.worker --poll-interval 1.0
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import signal
import time
import uuid
from pathlib import Path
from typing import Any

from fastapi import HTTPException
from platform_core.sync_worker import (
    DatabricksSQLWarehouseSink,
    DrainResult,
    InMemoryWarehouseSink,
    SnapshotRebuildResult,
    WarehouseSink,
)

from src.auth import CallerIdentity
from src.config import Settings
from src.exports import compute_artifact_expiry, serialize_export_rows
from src.governance import GovernanceService
from src.store import StateStore, utc_iso
from src.warehouse import (
    DatabricksStatementExecutor,
    FilterCondition,
    SyntheticUnityCatalogExecutor,
    WarehouseExecutor,
)

logger = logging.getLogger("table_data_api.worker")


class ExportWorker:
    """Claims queued export jobs from shared StateStore and produces TTL-bounded artifacts."""

    def __init__(
        self,
        settings: Settings,
        store: StateStore,
        warehouse: WarehouseExecutor,
        worker_id: str | None = None,
        sync_sink: WarehouseSink | None = None,
    ) -> None:
        self.settings = settings
        self.store = store
        self.warehouse = warehouse
        self.governance = GovernanceService(settings, store)
        self.worker_id = worker_id or f"worker-{uuid.uuid4().hex[:8]}"
        self.sync_sink = sync_sink
        Path(self.settings.export_dir).mkdir(parents=True, exist_ok=True)

    def sync_once(
        self,
        *,
        sink: WarehouseSink | None = None,
        snapshot_path: str | Path | None = None,
        watermark_iso: str | None = None,
    ) -> tuple[DrainResult, SnapshotRebuildResult | None]:
        """Drain ``stream:pending_sync`` to warehouse sink and rebuild the RO DuckDB snapshot."""
        resolved_sink = sink or self.sync_sink or InMemoryWarehouseSink()
        return self.store.sync_and_rebuild_snapshot(
            sink=resolved_sink,
            snapshot_path=snapshot_path or self.settings.snapshot_path,
            watermark_iso=watermark_iso,
        )

    async def process_job(self, job: dict[str, Any]) -> dict[str, Any]:
        if self.settings.warehouse_backend == "databricks":
            return self.store.update_export_job(
                job["job_id"], status="failed", error_code="live_exports_disabled",
                error_message="Live export execution is unavailable.", completed_at=utc_iso(),
            ) or job
        start_ts = time.monotonic()
        job_id = job["job_id"]
        caller = CallerIdentity(
            caller_type=job["caller_type"],
            oid=job["caller_oid"],
            sub=job["caller_oid"],
            email=job["caller_email"],
            name=job["caller_email"],
            tenant_id=self.settings.tenant_id or "00000000-0000-0000-0000-000000000000",
            uc_principal=job["uc_principal"],
            app_id=job["caller_oid"] if job["caller_type"] == "workload" else "",
            scopes=("TableData.Read",) if job["caller_type"] == "human" else (),
            app_roles=("TableData.Workload.Read",) if job["caller_type"] == "workload" else (),
            amr=("mfa",),
            is_mock=self.settings.is_mock_auth_active,
        )

        try:
            policy, effective_cols = self.governance.resolve_and_authorize_dataset(
                caller,
                job["catalog_name"],
                job["schema_name"],
                job["table_name"],
                requested_columns=job["columns"],
                for_export=True,
            )
            await self.warehouse.check_select_grant(
                caller,
                job["catalog_name"],
                job["schema_name"],
                job["table_name"],
            )

            filters = [FilterCondition.model_validate(f) for f in job.get("filters", [])]
            max_rows = int(policy["max_export_rows"])
            max_bytes = int(policy["max_export_bytes"])
            chunk_size = min(int(policy["max_page_size"]), 500)

            all_rows: list[dict[str, Any]] = []
            offset = 0
            snapshot_id: str | None = None

            with self.governance.execution_slot(caller, execution_type="export"):
                while True:
                    current = self.store.get_export_job(job_id)
                    if current and current["status"] == "cancelled":
                        return current

                    result = await self.warehouse.execute_query(
                        caller=caller,
                        scoped_token=f"worker-scoped:{job['uc_principal']}",
                        catalog=job["catalog_name"],
                        schema=job["schema_name"],
                        table=job["table_name"],
                        columns=effective_cols,
                        filters=filters,
                        offset=offset,
                        limit=chunk_size,
                        timeout_seconds=self.settings.export_job_timeout_seconds,
                        snapshot_id=snapshot_id,
                    )
                    snapshot_id = result.snapshot_id
                    all_rows.extend(result.rows)

                    if len(all_rows) > max_rows:
                        raise HTTPException(
                            status_code=422,
                            detail=f"Export exceeds dataset max_export_rows ({max_rows})",
                        )

                    if not result.has_more or not result.rows:
                        break
                    offset += len(result.rows)

            current = self.store.get_export_job(job_id)
            if current and current["status"] == "cancelled":
                return current

            payload_bytes = serialize_export_rows(all_rows, effective_cols, job["format"])
            if len(payload_bytes) > max_bytes:
                raise HTTPException(
                    status_code=422,
                    detail=f"Export exceeds dataset max_export_bytes ({max_bytes})",
                )

            artifact_path = str(Path(self.settings.export_dir) / f"{job_id}.{job['format']}")
            Path(artifact_path).write_bytes(payload_bytes)

            completed_at = utc_iso()
            expires_at = compute_artifact_expiry(self.settings.export_artifact_ttl_seconds)
            updated = self.store.update_export_job(
                job_id,
                status="completed",
                row_count=len(all_rows),
                byte_count=len(payload_bytes),
                artifact_path=artifact_path,
                completed_at=completed_at,
                expires_at=expires_at,
            )
            latency_ms = int((time.monotonic() - start_ts) * 1000)
            self.governance.record_audit(
                correlation_id=job["correlation_id"],
                caller=caller,
                action="export.complete",
                resource=job_id,
                table_full_name=job["dataset_id"],
                rows_returned=len(all_rows),
                bytes_returned=len(payload_bytes),
                latency_ms=latency_ms,
                outcome="success",
                details={"worker_id": self.worker_id, "format": job["format"]},
            )
            return updated or job

        except HTTPException as exc:
            updated = self.store.update_export_job(
                job_id,
                status="failed",
                error_code=f"http_{exc.status_code}",
                error_message=str(exc.detail),
                completed_at=utc_iso(),
            )
            self.governance.record_audit(
                correlation_id=job["correlation_id"],
                caller=caller,
                action="export.complete",
                resource=job_id,
                table_full_name=job["dataset_id"],
                outcome="denied" if exc.status_code == 403 else "error",
                details={"worker_id": self.worker_id, "status_code": exc.status_code},
            )
            return updated or job
        except Exception as exc:
            logger.exception("Unexpected error processing export job %s", job_id)
            updated = self.store.update_export_job(
                job_id,
                status="failed",
                error_code="worker_error",
                error_message=f"Export execution failed ({type(exc).__name__})",
                completed_at=utc_iso(),
            )
            return updated or job

    async def run_once(self) -> bool:
        """Run housekeeping (timeouts & TTL cleanup) and process at most one queued job."""
        self.store.recover_timed_out_exports(self.settings.export_job_timeout_seconds)
        self.store.cleanup_expired_exports()

        job = self.store.claim_next_export_job(self.worker_id)
        if not job:
            return False
        await self.process_job(job)
        return True

    async def run_forever(self, poll_interval: float = 1.0, stop_event: asyncio.Event | None = None) -> None:
        stop = stop_event or asyncio.Event()
        while not stop.is_set():
            processed = await self.run_once()
            if not processed:
                try:
                    await asyncio.wait_for(stop.wait(), timeout=poll_interval)
                except asyncio.TimeoutError:
                    continue


def build_worker_from_env() -> ExportWorker:
    settings = Settings.from_env()
    sync_sink: WarehouseSink | None = None
    if settings.warehouse_sync_catalog and settings.warehouse_sync_schema:
        sync_sink = DatabricksSQLWarehouseSink(
            catalog=settings.warehouse_sync_catalog,
            schema=settings.warehouse_sync_schema,
            server_hostname=settings.databricks_host.replace("https://", ""),
            http_path=f"/sql/1.0/warehouses/{settings.databricks_warehouse_id}",
        )
    store = StateStore(
        redis_url=settings.redis_url,
        redis_password=settings.redis_password,
        redis_ca_certs=settings.redis_ca_certs,
        snapshot_path=settings.snapshot_path,
        warehouse_sink=sync_sink,
        environment=settings.environment,
        seed_defaults=settings.seed_default_policies,
        default_warehouse_max_concurrency=settings.warehouse_max_concurrency,
        default_per_caller_max_concurrency=settings.per_caller_max_concurrency,
        default_query_timeout_seconds=settings.query_timeout_seconds,
    )
    warehouse: WarehouseExecutor = (
        DatabricksStatementExecutor(settings)
        if settings.warehouse_backend == "databricks"
        else SyntheticUnityCatalogExecutor(store)
    )
    return ExportWorker(settings=settings, store=store, warehouse=warehouse, sync_sink=sync_sink)


def main() -> None:
    parser = argparse.ArgumentParser(description="Table Data API async export worker")
    parser.add_argument("--once", action="store_true", help="Process at most one job and exit")
    parser.add_argument("--sync-once", action="store_true", help="Drain pending warehouse sync stream and exit")
    parser.add_argument("--poll-interval", type=float, default=1.0, help="Idle poll interval in seconds")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    worker = build_worker_from_env()

    if args.sync_once:
        worker.sync_once()
        return

    if args.once:
        asyncio.run(worker.run_once())
        return

    stop_event = asyncio.Event()

    def _handle_signal(*_: Any) -> None:
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, _handle_signal)

    asyncio.run(worker.run_forever(poll_interval=args.poll_interval, stop_event=stop_event))


if __name__ == "__main__":
    main()
