"""Tests for async exports, independent worker, grant revocation, TTL cleanup, and quota backpressure."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import os
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from platform_core.redis_client import InMemoryRedisClient

from src.config import Settings
from src.main import create_app
from src.store import EXPORT_QUEUE_KEY, StateStore, utc_iso, utc_now
from src.warehouse import SyntheticUnityCatalogExecutor
from tests.conftest import build_worker_for_settings


def test_cross_replica_export_jsonl_csv_and_idempotency(
    dev_settings: Settings,
    redis_client: InMemoryRedisClient,
) -> None:
    app_a = create_app(settings=dev_settings, redis_client=redis_client)
    app_b = create_app(settings=dev_settings, redis_client=redis_client)
    worker = build_worker_for_settings(dev_settings, redis_client=redis_client)

    with TestClient(app_a) as client_a, TestClient(app_b) as client_b:
        # 1. Create JSONL export on Replica A with Idempotency-Key
        req_body = {
            "catalog": "prod_catalog",
            "schema": "finance",
            "table": "gl_transactions",
            "columns": ["transaction_id", "department", "customer_email", "amount"],
            "filters": [{"column": "region", "op": "eq", "value": "NA"}],
            "format": "jsonl",
        }
        r1 = client_a.post(
            "/api/v1/exports",
            headers={"Authorization": "Bearer mock-human-finance", "Idempotency-Key": "exp-idem-1"},
            json=req_body,
        )
        assert r1.status_code == 202
        job_id = r1.json()["job_id"]

        # Repeated Idempotency-Key returns same job_id without re-creating
        r_dup = client_a.post(
            "/api/v1/exports",
            headers={"Authorization": "Bearer mock-human-finance", "Idempotency-Key": "exp-idem-1"},
            json=req_body,
        )
        assert r_dup.status_code == 202
        assert r_dup.json()["job_id"] == job_id
        assert r_dup.headers.get("X-Idempotency-Replayed") == "true"

        # Mismatched payload with same Idempotency-Key -> 409
        r_mismatch = client_a.post(
            "/api/v1/exports",
            headers={"Authorization": "Bearer mock-human-finance", "Idempotency-Key": "exp-idem-1"},
            json={**req_body, "format": "csv"},
        )
        assert r_mismatch.status_code == 409

        # 2. Worker processes job independently
        processed = asyncio.run(worker.run_once())
        assert processed is True

        # 3. Replica B serves status & download (verifying UC row filter & PII mask)
        r_status = client_b.get(f"/api/v1/exports/{job_id}", headers={"Authorization": "Bearer mock-human-finance"})
        assert r_status.status_code == 200
        assert r_status.json()["status"] == "completed"
        assert r_status.json()["row_count"] > 0

        r_dl = client_b.get(
            f"/api/v1/exports/{job_id}/download",
            headers={"Authorization": "Bearer mock-human-finance"},
        )
        assert r_dl.status_code == 200
        lines = [json.loads(line) for line in r_dl.text.strip().splitlines()]
        assert all(row["department"] == "finance" for row in lines)
        assert all("***@" in row["customer_email"] for row in lines)

        # 4. CSV export works as well
        r_csv_create = client_a.post(
            "/api/v1/exports",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={**req_body, "format": "csv"},
        )
        assert r_csv_create.status_code == 202
        csv_job_id = r_csv_create.json()["job_id"]
        assert asyncio.run(worker.run_once()) is True
        r_csv_dl = client_b.get(
            f"/api/v1/exports/{csv_job_id}/download",
            headers={"Authorization": "Bearer mock-human-finance"},
        )
        assert r_csv_dl.status_code == 200
        parsed_csv = list(csv.DictReader(io.StringIO(r_csv_dl.text)))
        assert len(parsed_csv) == len(lines)


def test_export_ownership_and_post_creation_grant_revocation(
    dev_settings: Settings,
    redis_client: InMemoryRedisClient,
) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    worker = build_worker_for_settings(dev_settings, redis_client=redis_client)

    with TestClient(app) as client:
        # Export disabled dataset -> 403
        r_disabled = client.post(
            "/api/v1/exports",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"catalog": "prod_catalog", "schema": "hr", "table": "employee_roster", "format": "csv"},
        )
        assert r_disabled.status_code == 403

        r_create = client.post(
            "/api/v1/exports",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={
                "catalog": "prod_catalog",
                "schema": "finance",
                "table": "gl_transactions",
                "columns": ["transaction_id", "department"],
                "format": "jsonl",
            },
        )
        assert r_create.status_code == 202
        job_id = r_create.json()["job_id"]
        assert asyncio.run(worker.run_once()) is True

        # Different caller cannot poll or download -> 403
        assert (
            client.get(f"/api/v1/exports/{job_id}", headers={"Authorization": "Bearer mock-human-research"}).status_code
            == 403
        )
        assert (
            client.get(
                f"/api/v1/exports/{job_id}/download",
                headers={"Authorization": "Bearer mock-human-research"},
            ).status_code
            == 403
        )

        # Revoke UC grant AFTER export completed -> poll & download immediately fail with 403!
        app.state.store.revoke_uc_grant("finance_analysts", "prod_catalog.finance.gl_transactions")
        assert (
            client.get(f"/api/v1/exports/{job_id}", headers={"Authorization": "Bearer mock-human-finance"}).status_code
            == 403
        )
        assert (
            client.get(
                f"/api/v1/exports/{job_id}/download",
                headers={"Authorization": "Bearer mock-human-finance"},
            ).status_code
            == 403
        )


def test_export_cancellation_timeout_recovery_and_ttl_cleanup(
    dev_settings: Settings,
    redis_client: InMemoryRedisClient,
) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    worker = build_worker_for_settings(dev_settings, redis_client=redis_client)

    with TestClient(app) as client:
        # 1. Caller cancels queued job
        r_c = client.post(
            "/api/v1/exports",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"catalog": "prod_catalog", "schema": "finance", "table": "gl_transactions", "format": "jsonl"},
        )
        job_cancel = r_c.json()["job_id"]
        r_cancel = client.post(
            f"/api/v1/exports/{job_cancel}/cancel",
            headers={"Authorization": "Bearer mock-human-finance"},
        )
        assert r_cancel.status_code == 200
        assert r_cancel.json()["status"] == "cancelled"

        # 2. Timeout recovery marks stale running jobs failed
        r_t = client.post(
            "/api/v1/exports",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"catalog": "prod_catalog", "schema": "finance", "table": "gl_transactions", "format": "jsonl"},
        )
        job_timeout = r_t.json()["job_id"]
        # Pop from queue so worker doesn't consume it before timeout recovery test, and mark stale running
        redis_client.lpop(EXPORT_QUEUE_KEY)
        old_ts = utc_iso(utc_now() - timedelta(seconds=600))
        app.state.store.update_export_job(job_timeout, status="running", started_at=old_ts)
        recovered = app.state.store.recover_timed_out_exports(timeout_seconds=30)
        assert job_timeout in recovered
        assert app.state.store.get_export_job(job_timeout)["status"] == "failed"

        # 3. TTL expiry removes artifact and returns 410 Gone
        r_e = client.post(
            "/api/v1/exports",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"catalog": "prod_catalog", "schema": "finance", "table": "gl_transactions", "format": "jsonl"},
        )
        job_exp = r_e.json()["job_id"]
        assert asyncio.run(worker.run_once()) is True
        artifact_path = app.state.store.get_export_job(job_exp)["artifact_path"]
        assert artifact_path and os.path.exists(artifact_path)

        # Backdate expires_at
        app.state.store.update_export_job(job_exp, expires_at=utc_iso(utc_now() - timedelta(seconds=10)))
        expired_items = app.state.store.cleanup_expired_exports()
        assert any(item["job_id"] == job_exp for item in expired_items)
        assert not os.path.exists(artifact_path)
        r_gone = client.get(
            f"/api/v1/exports/{job_exp}/download",
            headers={"Authorization": "Bearer mock-human-finance"},
        )
        assert r_gone.status_code == 410


def test_concurrent_export_and_query_quota_backpressure_and_timeout(
    tmp_db_and_exports: tuple[str, str],
    redis_client: InMemoryRedisClient,
) -> None:
    snapshot_path, export_dir = tmp_db_and_exports
    settings = Settings(
        environment="development",
        enable_mock_auth=True,
        snapshot_path=snapshot_path,
        export_dir=export_dir,
        warehouse_max_concurrency=2,
        per_caller_max_concurrency=2,
        query_timeout_seconds=1,
    )
    app = create_app(settings=settings, redis_client=redis_client)
    store = app.state.store

    with TestClient(app) as client:
        # 1. Per-caller export concurrency quota (default max_concurrent_exports = 1)
        r1 = client.post(
            "/api/v1/exports",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"catalog": "prod_catalog", "schema": "finance", "table": "gl_transactions", "format": "jsonl"},
        )
        assert r1.status_code == 202
        r2 = client.post(
            "/api/v1/exports",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"catalog": "prod_catalog", "schema": "finance", "table": "gl_transactions", "format": "csv"},
        )
        assert r2.status_code == 429
        assert "Retry-After" in r2.headers

        # 2. Per-caller query concurrency quota -> 429 with Retry-After
        ok1, exec1, _ = store.acquire_execution_slot("oid-human-finance", "query", 60)
        ok2, exec2, _ = store.acquire_execution_slot("oid-human-finance", "query", 60)
        assert ok1 and ok2
        r_q_429 = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"columns": ["transaction_id"], "page_size": 5},
        )
        assert r_q_429.status_code == 429
        assert "Retry-After" in r_q_429.headers

        # 3. Global warehouse capacity saturated (2 slots held) -> 503 with Retry-After for another caller
        r_q_503 = client.post(
            "/api/v1/tables/prod_catalog/research/clinical_trials/query",
            headers={"Authorization": "Bearer mock-human-research"},
            json={"columns": ["trial_id"], "page_size": 5},
        )
        assert r_q_503.status_code == 503
        assert "Retry-After" in r_q_503.headers
        store.release_execution_slot(exec1)
        store.release_execution_slot(exec2)

    # 4. Warehouse query timeout -> 504
    slow_store = StateStore(redis_client=redis_client, snapshot_path=snapshot_path, seed_defaults=False)
    slow_wh = SyntheticUnityCatalogExecutor(slow_store, simulated_delay_seconds=5.0)
    slow_app = create_app(settings=settings, store=slow_store, warehouse=slow_wh)
    with TestClient(slow_app) as slow_client:
        r_to = slow_client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"columns": ["transaction_id"], "page_size": 5},
        )
        assert r_to.status_code == 504


def test_export_worker_limits_cancellation_databricks_guard_and_loops(
    dev_settings: Settings,
    redis_client: InMemoryRedisClient,
) -> None:
    from src.worker import ExportWorker

    app = create_app(settings=dev_settings, redis_client=redis_client)
    store = app.state.store
    worker = build_worker_for_settings(dev_settings, redis_client=redis_client)

    with TestClient(app) as client:
        # 1. Cancelled job mid-flight returns cancelled cleanly
        r1 = client.post(
            "/api/v1/exports",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"catalog": "prod_catalog", "schema": "finance", "table": "gl_transactions", "format": "jsonl"},
        )
        job1_id = r1.json()["job_id"]
        job1 = store.get_export_job(job1_id)
        store.cancel_export_job(job1_id)
        res_cancel = asyncio.run(worker.process_job(job1))
        assert res_cancel["status"] == "cancelled"

        # 2. max_export_rows exceeded -> failed http_422
        store.upsert_dataset_policy(
            {
                **store.get_dataset_policy("prod_catalog.finance.gl_transactions"),
                "max_export_rows": 2,
                "updated_by": "test",
            }
        )
        r2 = client.post(
            "/api/v1/exports",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"catalog": "prod_catalog", "schema": "finance", "table": "gl_transactions", "format": "jsonl"},
        )
        job2_id = r2.json()["job_id"]
        assert asyncio.run(worker.run_once()) is True
        j2 = store.get_export_job(job2_id)
        assert j2["status"] == "failed"
        assert j2["error_code"] == "http_422"

        # 3. max_export_bytes exceeded -> failed http_422
        store.upsert_dataset_policy(
            {
                **store.get_dataset_policy("prod_catalog.finance.gl_transactions"),
                "max_export_rows": 50000,
                "max_export_bytes": 10,
                "updated_by": "test",
            }
        )
        r3 = client.post(
            "/api/v1/exports",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"catalog": "prod_catalog", "schema": "finance", "table": "gl_transactions", "format": "jsonl"},
        )
        job3_id = r3.json()["job_id"]
        assert asyncio.run(worker.run_once()) is True
        j3 = store.get_export_job(job3_id)
        assert j3["status"] == "failed"
        assert j3["error_code"] == "http_422"

        # 4. Unexpected warehouse exception -> failed worker_error
        class FailingWarehouse(SyntheticUnityCatalogExecutor):
            async def execute_query(self, **kwargs):  # type: ignore[override]
                raise RuntimeError("boom")

        failing_worker = ExportWorker(
            settings=dev_settings,
            store=store,
            warehouse=FailingWarehouse(store),
            worker_id="failing-worker",
        )
        store.upsert_dataset_policy(
            {
                **store.get_dataset_policy("prod_catalog.finance.gl_transactions"),
                "max_export_bytes": 10485760,
                "updated_by": "test",
            }
        )
        r4 = client.post(
            "/api/v1/exports",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"catalog": "prod_catalog", "schema": "finance", "table": "gl_transactions", "format": "jsonl"},
        )
        job4_id = r4.json()["job_id"]
        assert asyncio.run(failing_worker.run_once()) is True
        j4 = store.get_export_job(job4_id)
        assert j4["status"] == "failed"
        assert j4["error_code"] == "worker_error"

    # 5. Databricks backend fails closed for live exports
    dbx_settings = Settings(
        environment="development",
        enable_mock_auth=True,
        warehouse_backend="databricks",
        databricks_host="https://adb-12345.azuredatabricks.net",
        databricks_warehouse_id="wh-001",
        snapshot_path=dev_settings.snapshot_path,
        export_dir=dev_settings.export_dir,
    )
    dbx_worker = ExportWorker(settings=dbx_settings, store=store, warehouse=worker.warehouse)
    response = client.post(
        "/api/v1/exports", headers={"Authorization": "Bearer mock-human-finance"},
        json={"catalog": "prod_catalog", "schema": "finance", "table": "gl_transactions", "format": "jsonl"},
    )
    assert response.status_code == 202
    assert asyncio.run(dbx_worker.run_once())
    res_dbx = store.get_export_job(response.json()["job_id"])
    assert res_dbx["status"] == "failed"
    assert res_dbx["error_code"] == "live_exports_disabled"

    # 6. run_forever & run_sync_forever stop cleanly via stop_event (including WarehouseUnavailable deferral)
    async def _run_loops() -> None:
        from platform_core.sync_worker import WarehouseUnavailable

        # Exercise run_forever processing a real queued job and then stopping
        with TestClient(app) as client2:
            r_loop = client2.post(
                "/api/v1/exports",
                headers={"Authorization": "Bearer mock-human-finance"},
                json={"catalog": "prod_catalog", "schema": "finance", "table": "gl_transactions", "format": "jsonl"},
            )
            assert r_loop.status_code == 202
            loop_job_id = r_loop.json()["job_id"]

        stop1 = asyncio.Event()

        async def _stop_after_job() -> None:
            for _ in range(50):
                j = store.get_export_job(loop_job_id)
                if j and j["status"] == "completed":
                    break
                await asyncio.sleep(0.01)
            stop1.set()

        asyncio.create_task(_stop_after_job())
        await worker.run_forever(poll_interval=0.01, stop_event=stop1)
        assert store.get_export_job(loop_job_id)["status"] == "completed"

        # Exercise run_sync_forever handling WarehouseUnavailable gracefully
        class FlakySink:
            def __init__(self) -> None:
                self.calls = 0

            def apply_batch(self, operations):
                self.calls += 1
                if self.calls == 1:
                    raise WarehouseUnavailable("transient warehouse outage")

            def fetch_table_rows(self, table: str):
                return []

        flaky_worker = ExportWorker(
            settings=dev_settings,
            store=store,
            warehouse=worker.warehouse,
            sync_sink=FlakySink(),
        )
        stop2 = asyncio.Event()

        async def _trigger_stop() -> None:
            await asyncio.sleep(0.05)
            stop2.set()

        asyncio.create_task(_trigger_stop())
        await flaky_worker.run_sync_forever(poll_interval=0.01, stop_event=stop2)

    asyncio.run(_run_loops())


def test_export_artifact_path_containment_and_build_worker_from_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from platform_core.config import ConfigError
    from src.worker import build_worker_from_env

    export_dir = tmp_path / "exports"
    export_dir.mkdir(parents=True, exist_ok=True)
    outside_file = tmp_path / "secret_outside_export_dir.txt"
    outside_file.write_text("DO_NOT_READ_OR_DELETE", encoding="utf-8")

    settings = Settings(
        environment="development",
        enable_mock_auth=True,
        snapshot_path=str(tmp_path / "snap.duckdb"),
        export_dir=str(export_dir),
    )
    redis = InMemoryRedisClient()
    app = create_app(settings=settings, redis_client=redis)
    worker = build_worker_for_settings(settings, redis_client=redis)

    with TestClient(app) as client:
        r_create = client.post(
            "/api/v1/exports",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"catalog": "prod_catalog", "schema": "finance", "table": "gl_transactions", "format": "jsonl"},
        )
        assert r_create.status_code == 202
        job_id = r_create.json()["job_id"]
        assert asyncio.run(worker.run_once()) is True

        # Poison artifact_path to point outside export_dir -> download MUST fail with 403
        app.state.store.update_export_job(job_id, artifact_path=str(outside_file))
        r_dl = client.get(
            f"/api/v1/exports/{job_id}/download",
            headers={"Authorization": "Bearer mock-human-finance"},
        )
        assert r_dl.status_code == 403

        # Also poison expires_at -> lazy expiry MUST refuse os.remove() and fail with 403
        app.state.store.update_export_job(
            job_id,
            expires_at=utc_iso(utc_now() - timedelta(seconds=10)),
        )
        r_exp = client.get(
            f"/api/v1/exports/{job_id}",
            headers={"Authorization": "Bearer mock-human-finance"},
        )
        assert r_exp.status_code == 403
        assert outside_file.exists()

    # build_worker_from_env in development + fail-closed sync in staging without warehouse sync config
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    monkeypatch.setenv("DUCKDB_SNAPSHOT_PATH", str(tmp_path / "env_snap.duckdb"))
    monkeypatch.setenv("EXPORT_DIR", str(export_dir))
    w_env = build_worker_from_env(sync=False)
    assert w_env.settings.environment == "development"

    monkeypatch.setenv("ENVIRONMENT", "staging")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "false")
    monkeypatch.setenv("TENANT_ID", "11111111-1111-1111-1111-111111111111")
    monkeypatch.setenv("API_AUDIENCE", "api://table-data-api")
    monkeypatch.setenv("CURSOR_SIGNING_SECRET", "staging-high-entropy-secret-0123456")
    monkeypatch.setenv("REDIS_URL", "rediss://:pass@redis.example.test:6379/0")
    monkeypatch.delenv("DATABRICKS_HOST", raising=False)
    with pytest.raises(ConfigError, match="Warehouse sync requires"):
        build_worker_from_env(sync=True)

