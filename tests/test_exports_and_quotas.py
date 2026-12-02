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
