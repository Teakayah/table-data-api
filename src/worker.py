"""Standalone asynchronous export worker process.

Usage:
    python -m src.worker --once
    python -m src.worker --poll-interval 1.0
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import signal
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
from fastapi import HTTPException
from platform_core.config import ConfigError
from platform_core.http_client import create_async_client
from platform_core.redis_client import RedisError
from platform_core.sync_worker import (
    DatabricksSQLWarehouseSink,
    DrainResult,
    SnapshotRebuildResult,
    WarehouseSink,
    WarehouseUnavailable,
)

from src.auth import CallerIdentity
from src.config import Settings
from src.exports import compute_artifact_expiry, serialize_export_rows
from src.governance import GovernanceService, validate_identifier
from src.monitoring import worker_tick
from src.query_cache import QueryCacheService
from src.store import StateStore, utc_iso
from src.warehouse import (
    DatabricksStatementExecutor,
    FilterCondition,
    SyntheticUnityCatalogExecutor,
    WarehouseExecutor,
)

logger = logging.getLogger("table_data_api.worker")
_SCHEMA_DRIFT_KEY = "table-data-api:monitor:schema_drift"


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
        self.query_cache = QueryCacheService(store.redis, results_enabled=settings.warehouse_backend == "synthetic")
        self.worker_id = worker_id or f"worker-{uuid.uuid4().hex[:8]}"
        self.sync_sink = sync_sink
        self._last_heartbeat = float("-inf")
        self._last_drift_sync = float("-inf")

    def _heartbeat(self, name: str) -> None:
        now = time.monotonic()
        if now - self._last_heartbeat >= 15:
            worker_tick(self.store.redis, name)
            self._last_heartbeat = now

    def sync_once(
        self,
        *,
        sink: WarehouseSink | None = None,
        snapshot_path: str | Path | None = None,
        watermark_iso: str | None = None,
        rebuild: bool = True,
    ) -> tuple[DrainResult, SnapshotRebuildResult | None]:
        """Drain ``stream:pending_sync`` to warehouse sink and rebuild the RO DuckDB snapshot."""
        drained, snapshot = self.store.sync_and_rebuild_snapshot(
            sink=sink or self.sync_sink,
            snapshot_path=snapshot_path or self.settings.snapshot_path,
            watermark_iso=watermark_iso,
            rebuild=rebuild,
        )
        if snapshot:
            worker_tick(self.store.redis, "snapshot_at")
        if not drained.retried and not drained.dlq:
            self._heartbeat("sync_worker_at")
        return drained, snapshot

    async def process_job(self, job: dict[str, Any]) -> dict[str, Any]:
        if self.settings.warehouse_backend == "databricks":
            return self.store.update_export_job(
                job["job_id"], expected_statuses={"running"}, expected_worker=self.worker_id,
                status="failed", error_code="live_exports_disabled",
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
            groups=tuple(job.get("caller_groups") or ()),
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

            if policy.get("query_mode") == "curated_presets_only":
                raise HTTPException(
                    status_code=403,
                    detail="Full-table exports are disabled for curated_presets_only datasets.",
                )
            forced_filters = [FilterCondition.model_validate(f) for f in (policy.get("forced_filters") or [])]
            job_filters = [FilterCondition.model_validate(f) for f in job.get("filters", [])]
            seen_filters = {json.dumps(f.model_dump(mode="json"), sort_keys=True) for f in job_filters}
            filters = list(job_filters)
            for ff in forced_filters:
                sig = json.dumps(ff.model_dump(mode="json"), sort_keys=True)
                if sig not in seen_filters:
                    filters.append(ff)
                    seen_filters.add(sig)
            max_rows = int(policy["max_export_rows"])
            max_bytes = int(policy["max_export_bytes"])
            chunk_size = min(int(policy["max_page_size"]), 500)

            all_rows: list[dict[str, Any]] = []
            header_bytes = len(serialize_export_rows([], effective_cols, job["format"])) if job["format"] == "csv" else 0
            cumulative_bytes = header_bytes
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
                    if result.rows:
                        chunk_bytes = len(serialize_export_rows(result.rows, effective_cols, job["format"])) - header_bytes
                        cumulative_bytes += max(0, chunk_bytes)
                        if cumulative_bytes > max_bytes:
                            raise HTTPException(
                                status_code=422,
                                detail=f"Export exceeds dataset max_export_bytes ({max_bytes})",
                            )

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
            Path(self.settings.export_dir).mkdir(parents=True, exist_ok=True)
            Path(artifact_path).write_bytes(payload_bytes)

            completed_at = utc_iso()
            expires_at = compute_artifact_expiry(self.settings.export_artifact_ttl_seconds)
            updated = self.store.update_export_job(
                job_id,
                expected_statuses={"running"}, expected_worker=self.worker_id,
                status="completed",
                row_count=len(all_rows),
                byte_count=len(payload_bytes),
                artifact_path=artifact_path,
                completed_at=completed_at,
                expires_at=expires_at,
            )
            if updated is None:
                Path(artifact_path).unlink(missing_ok=True)
                return self.store.get_export_job(job_id) or job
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
                expected_statuses={"running"}, expected_worker=self.worker_id,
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
            logger.warning("Export job %s failed (%s)", job_id, type(exc).__name__)
            updated = self.store.update_export_job(
                job_id,
                expected_statuses={"running"}, expected_worker=self.worker_id,
                status="failed",
                error_code="worker_error",
                error_message=f"Export execution failed ({type(exc).__name__})",
                completed_at=utc_iso(),
            )
            return updated or job

    async def process_warmup_once(self) -> dict[str, Any] | None:
        """Pop and run at most one queued daily cache refresh / pre-warming job."""
        job = self.query_cache.pop_warmup_job()
        if not job:
            return None
        policies = self.store.list_dataset_policies(approval_status="approved")
        grants_by_ds = {
            pol["dataset_id"]: self.store.list_uc_grants_for_dataset(pol["dataset_id"])
            for pol in policies
        }
        quotas = self.store.get_quotas("default")
        summary = await self.query_cache.refresh_all(
            policies=policies,
            warehouse=self.warehouse,
            dataset_ids=job.get("dataset_ids"),
            max_rows_per_query=int(quotas["max_rows_per_query"]),
            query_timeout_seconds=int(quotas["query_timeout_seconds"]),
            tenant_id=self.settings.tenant_id,
            trigger=str(job.get("trigger") or "worker"),
            grants_by_dataset=grants_by_ds,
            dq_status_by_dataset=job.get("dq_status_by_dataset") or None,
        )
        worker_tick(self.store.redis, "warmup_worker_at")
        return summary

    def _detect_policy_schema_drift(self, pol: dict[str, Any]) -> dict[str, Any] | None:
        describe_fn = getattr(self.warehouse, "describe_table_schema", None)
        if not callable(describe_fn):
            return None
        schema_rows = describe_fn(pol["catalog_name"], pol["schema_name"], pol["table_name"]) or []
        upstream = {str(col.get("column_name")) for col in schema_rows if col.get("column_name")}
        if not upstream:
            return None
        expected: set[str] = {str(c) for c in (pol.get("allowed_columns") or [])}
        if pk := pol.get("primary_key_column"):
            expected.add(str(pk))
        expected.update(str(c) for c in (pol.get("sortable_columns") or []))
        expected.update(str(f.get("column")) for f in (pol.get("forced_filters") or []) if f.get("column"))
        for warm in pol.get("warmup_queries") or []:
            expected.update(str(c) for c in (warm.get("columns") or []))
        missing = sorted(col for col in expected if col and col not in upstream)
        if not missing:
            return None
        return {
            "dataset_id": pol["dataset_id"],
            "missing_columns": missing,
            "detected_at": utc_iso(),
        }

    async def _acquire_dictionary_client_token(self) -> str:
        """Obtain a bearer token for background polling of Data Dictionary admin APIs."""
        if getattr(self.settings, "is_mock_auth_active", False):
            return (os.getenv("TABLE_DATA_API_MOCK_TOKEN") or "mock-api-steward").strip()
        scope = (getattr(self.settings, "data_dictionary_scope", "") or "").strip()
        client_id = (getattr(self.settings, "client_id", "") or "").strip()
        client_secret = (getattr(self.settings, "client_secret", "") or "").strip()
        tenant_id = (getattr(self.settings, "tenant_id", "") or "").strip()
        if not (scope and client_id and client_secret and tenant_id):
            return ""
        try:
            async with create_async_client(timeout=10.0) as client:
                resp = await client.post(
                    f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token",
                    data={
                        "grant_type": "client_credentials",
                        "client_id": client_id,
                        "client_secret": client_secret,
                        "scope": scope,
                    },
                )
            if resp.status_code == 200:
                return str(resp.json().get("access_token") or "")
        except Exception as exc:
            logger.warning("Failed to obtain Data Dictionary client token (%s)", type(exc).__name__)
        return ""

    async def _fetch_catalog_permissions_from_dictionary(
        self,
        pol: dict[str, Any],
        *,
        bearer_token: str | None = None,
    ) -> list[str] | None:
        base_url = (getattr(self.settings, "data_dictionary_url", "") or "").strip().rstrip("/")
        if not base_url:
            return None
        try:
            cat = validate_identifier(pol["catalog_name"], "catalog")
            sch = validate_identifier(pol["schema_name"], "schema")
            tbl = validate_identifier(pol["table_name"], "table")
        except HTTPException:
            return None

        token = bearer_token if bearer_token is not None else await self._acquire_dictionary_client_token()
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        url = f"{base_url}/api/v1/admin/catalog/tables/{cat}/{sch}/{tbl}/permissions"
        try:
            async with create_async_client(timeout=10.0) as client:
                resp = await client.get(url, headers=headers)
            if resp.status_code != 200:
                logger.warning(
                    "Drift sync skipped %s: Data Dictionary permissions returned HTTP %s",
                    pol.get("dataset_id"),
                    resp.status_code,
                )
                return None
            payload = resp.json()
            raw_list = payload.get("select_principals") if isinstance(payload, dict) else None
            if raw_list is None and isinstance(payload, dict):
                raw_list = payload.get("select_groups") or payload.get("groups")
            if not isinstance(raw_list, list) or any(not isinstance(item, str) for item in raw_list):
                return None
            return [item.strip() for item in raw_list if item and item.strip()]
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning(
                "Drift sync skipped %s: Data Dictionary unreachable (%s)",
                pol.get("dataset_id"),
                type(exc).__name__,
            )
            return None

    async def process_drift_sync_once(
        self,
        *,
        force: bool = False,
        catalog_permissions_fetcher: Any = None,
    ) -> dict[str, Any] | None:
        """Periodically verify upstream column integrity and Entra ID group drift."""
        interval = max(1, int(getattr(self.settings, "permission_sync_interval_seconds", 3600)))
        if not force and (time.monotonic() - self._last_drift_sync) < interval:
            return None
        self._last_drift_sync = time.monotonic()

        policies = self.store.list_dataset_policies(approval_status="approved")
        drift_map: dict[str, Any] = {}
        permissions_changed = 0

        use_default_http = (
            catalog_permissions_fetcher is None
            and bool((getattr(self.settings, "data_dictionary_url", "") or "").strip())
            and bool(policies)
        )
        dict_token = await self._acquire_dictionary_client_token() if use_default_http else None

        for pol in policies:
            ds_id = pol["dataset_id"]
            if drift := self._detect_policy_schema_drift(pol):
                drift_map[ds_id] = drift
            raw_groups: list[str] | None = None
            if catalog_permissions_fetcher is not None:
                fetched = catalog_permissions_fetcher(pol)
                if asyncio.iscoroutine(fetched):
                    fetched = await fetched
                raw_groups = fetched
            elif use_default_http:
                raw_groups = await self._fetch_catalog_permissions_from_dictionary(pol, bearer_token=dict_token)

            if raw_groups is not None:
                catalog_groups = sorted(dict.fromkeys(str(g) for g in raw_groups))
                current_groups = sorted(dict.fromkeys(str(g) for g in (pol.get("allowed_entra_groups") or [])))
                mode = str(pol.get("permission_mode") or "catalog_sync")
                next_groups = (
                    [g for g in current_groups if g in set(catalog_groups)]
                    if mode == "catalog_subset"
                    else catalog_groups
                )
                if sorted(next_groups) != current_groups:
                    self.store.upsert_dataset_policy(
                        {
                            **pol,
                            "allowed_entra_groups": next_groups,
                            "permissions_synced_at": utc_iso(),
                            "updated_by": "system:drift_sync",
                        }
                    )
                    self.query_cache.invalidate_dataset(ds_id)
                    permissions_changed += 1

        try:
            if drift_map:
                self.store.redis.set(_SCHEMA_DRIFT_KEY, json.dumps(drift_map), ex=max(300, interval * 2))
            else:
                self.store.redis.delete(_SCHEMA_DRIFT_KEY)
            worker_tick(self.store.redis, "drift_sync_worker_at")
        except RedisError:
            pass
        return {
            "checked": len(policies),
            "schema_drift_datasets": drift_map,
            "permissions_changed": permissions_changed,
        }

    async def run_once(self) -> bool:
        """Run housekeeping (timeouts & TTL cleanup) and process at most one queued job."""
        self.store.recover_timed_out_exports(self.settings.export_job_timeout_seconds)
        self.store.cleanup_expired_exports(export_dir=self.settings.export_dir)
        warmed = await self.process_warmup_once()
        await self.process_drift_sync_once()

        job = self.store.claim_next_export_job(self.worker_id)
        self._heartbeat("export_worker_at")
        if not job:
            return warmed is not None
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

    async def run_sync_forever(
        self,
        poll_interval: float = 5.0,
        stop_event: asyncio.Event | None = None,
    ) -> None:
        stop = stop_event or asyncio.Event()
        next_refresh = 0.0
        while not stop.is_set():
            try:
                drained, snapshot = await asyncio.to_thread(self.sync_once, rebuild=time.monotonic() >= next_refresh)
                if drained.dlq:
                    logger.error("Warehouse sync moved %d write(s) to the dead-letter queue", drained.dlq)
                if snapshot:
                    next_refresh = time.monotonic() + 300
            except (WarehouseUnavailable, RedisError, OSError) as exc:
                next_refresh = 0.0
                logger.warning("Warehouse sync deferred (%s)", type(exc).__name__)
            try:
                await asyncio.wait_for(stop.wait(), timeout=poll_interval)
            except asyncio.TimeoutError:
                continue


def build_worker_from_env(*, sync: bool = False) -> ExportWorker:
    settings = Settings.from_env()
    sync_sink: WarehouseSink | None = None
    if sync and (settings.environment != "development" or settings.warehouse_backend == "databricks"):
        if not all((settings.databricks_host, settings.databricks_warehouse_id,
                    settings.warehouse_sync_catalog, settings.warehouse_sync_schema,
                    settings.warehouse_sync_client_id, settings.warehouse_sync_client_secret,
                    settings.snapshot_path)):
            raise ConfigError("Warehouse sync requires a SQL warehouse, target schema, OAuth service principal, and snapshot path.")
        sync_sink = DatabricksSQLWarehouseSink.from_service_principal(
            catalog=settings.warehouse_sync_catalog,
            schema=settings.warehouse_sync_schema,
            host=settings.databricks_host,
            warehouse_id=settings.databricks_warehouse_id,
            client_id=settings.warehouse_sync_client_id,
            client_secret=settings.warehouse_sync_client_secret,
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
    parser.add_argument("--sync-forever", action="store_true", help="Continuously drain pending warehouse sync stream")
    parser.add_argument("--poll-interval", type=float, default=1.0, help="Idle poll interval in seconds")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    worker = build_worker_from_env(sync=args.sync_once or args.sync_forever)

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

    if args.sync_forever:
        asyncio.run(worker.run_sync_forever(poll_interval=args.poll_interval, stop_event=stop_event))
        return

    asyncio.run(worker.run_forever(poll_interval=args.poll_interval, stop_event=stop_event))


if __name__ == "__main__":
    main()
