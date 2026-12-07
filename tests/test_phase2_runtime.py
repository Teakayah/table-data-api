"""Regression checks through the Phase 2 deployment and storage boundaries."""
from __future__ import annotations

import os
import shutil
import sqlite3
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest
import yaml
from platform_core.config import ConfigError
from platform_core.redis_client import InMemoryRedisClient, LiveRedisClient, RedisError
from platform_core.sync_worker import DatabricksSQLWarehouseSink, WarehouseUnavailable

from scripts.migrate_sqlite import PRIMARY_KEYS, import_backup, load_backup
from src.monitoring import record_request, request_metrics
from src.store import EXPORT_QUEUE_KEY, StateStore

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def real_redis():
    executable = os.getenv("REDIS_SERVER_BIN") or shutil.which("redis-server")
    if not executable:
        pytest.skip("A local redis-server executable is required.")
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="tdapi-") as name:
        socket = Path(name) / "redis.sock"
        with subprocess.Popen(
            [executable, "--port", "0", "--unixsocket", str(socket), "--unixsocketperm", "700",
             "--dir", name, "--appendonly", "yes", "--appendfsync", "always"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
        ) as server:
            client = LiveRedisClient(f"unix://{socket}")
            try:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline and server.poll() is None:
                    try:
                        if client.ping():
                            break
                    except RedisError:
                        time.sleep(0.05)
                else:
                    pytest.fail("Disposable Redis did not start.")
                yield client
            finally:
                client.raw_client.close()
                if server.poll() is None:
                    server.terminate()
                    server.wait(timeout=5)


def test_replica_coordination_and_worker_rehydration(real_redis, tmp_path: Path):
    path = tmp_path / "phase2.duckdb"
    stores = [
        StateStore(redis_client=real_redis, snapshot_path=path, seed_defaults=False)
        for _ in range(2)
    ]
    primary, replica = stores
    principal, dataset = "phase2-reader", "catalog.team.events"
    try:
        primary.set_uc_grant(principal, dataset)
        primary.sync_and_rebuild_snapshot()
        assert replica.get_uc_grant(principal, dataset)["status"] == "active"
        assert primary.revoke_uc_grant(principal, dataset)
        assert replica.get_uc_grant(principal, dataset)["status"] == "revoked"

        with closing(StateStore(redis_client=real_redis, snapshot_path=path, seed_defaults=False)) as restarted_worker:
            result, snapshot = restarted_worker.sync_and_rebuild_snapshot()
            assert result.acked == 1
            assert snapshot.pruned_counts["uc_grants"] == 1
        assert replica.get_uc_grant(principal, dataset)["status"] == "revoked"
        assert real_redis.xlen("stream:pending_sync") == 0

        primary.update_quotas({"max_concurrent_queries": 1}, "test")
        with ThreadPoolExecutor(max_workers=2) as pool:
            attempts = list(pool.map(lambda store: store.acquire_execution_slot(principal, "query"), stores))
        assert sum(success for success, _, _ in attempts) == 1

        job = primary.create_export_job({
            "caller_oid": principal, "caller_email": "demo@example.test", "caller_type": "human",
            "uc_principal": principal, "dataset_id": dataset, "catalog_name": "catalog",
            "schema_name": "team", "table_name": "events", "columns": ["id"],
            "format": "csv", "correlation_id": "phase2",
        })
        # Model a worker stopping after dequeuing but before claiming.
        assert real_redis.lpop(EXPORT_QUEUE_KEY) == job["job_id"]
        with ThreadPoolExecutor(max_workers=2) as pool:
            claims = list(pool.map(lambda pair: pair[1].claim_next_export_job(f"worker-{pair[0]}"), enumerate(stores)))
        claimed = [item for item in claims if item is not None]
        assert len(claimed) == 1
        replica.cancel_export_job(job["job_id"])
        assert primary.update_export_job(
            job["job_id"], expected_statuses={"running"}, expected_worker=claimed[0]["worker_id"],
            status="completed",
        ) is None
        assert primary.get_export_job(job["job_id"])["status"] == "cancelled"
    finally:
        for store in stores:
            store.close()


def test_live_redis_aggregates_requests_from_concurrent_writers(real_redis):
    def observe(index: int) -> None:
        code = 200 if index < 18 else 429 if index == 18 else 503
        latency = 20 if code == 200 else 200
        record_request(real_redis, "POST", "/api/v1/exports", code, latency, f"support-{index}")

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(observe, range(20)))

    metrics = request_metrics(real_redis)
    row, = metrics["request_traffic"]
    assert row["status_counts"] == {200: 18, 429: 1, 503: 1}
    assert (row["requests"], row["p95_ms"], row["server_errors"], row["throttled"]) == (20, 250, 1, 1)
    assert {item["correlation_id"] for item in metrics["recent_request_errors"]} == {"support-18", "support-19"}


def test_sync_requires_a_durable_sink_in_staging(tmp_path: Path):
    store = StateStore(
        redis_client=InMemoryRedisClient(), environment="staging", snapshot_path=tmp_path / "state.duckdb",
    )
    try:
        assert store.list_dataset_policies() == []
        store.set_uc_grant("principal", "catalog.schema.table", status="revoked")
        with pytest.raises(ConfigError, match="durable warehouse sink"):
            store.sync_and_rebuild_snapshot()
        assert store.redis.xlen(store.outbox.stream_name) == 1
        assert not store.snapshot_path.exists()
    finally:
        store.close()


def test_warehouse_outage_keeps_revocation_pending(tmp_path: Path):
    def offline():
        raise ConnectionError("test warehouse offline")

    with closing(StateStore(
        redis_client=InMemoryRedisClient(), snapshot_path=tmp_path / "state.duckdb", seed_defaults=False,
    )) as store:
        store.set_uc_grant("reader", "demo.sales.orders", status="revoked")
        sink = DatabricksSQLWarehouseSink(catalog="governance", schema="table_api", connection_factory=offline)
        worker = store.build_sync_worker(sink=sink, max_attempts=1)
        with pytest.raises(WarehouseUnavailable):
            worker.drain_once()
        assert worker.inspect_dlq() == []
        assert store.sync_and_rebuild_snapshot()[0].acked == 1
        assert store.get_uc_grant("reader", "demo.sales.orders")["status"] == "revoked"


def test_sqlite_cutover_preserves_revocations_and_is_repeatable(tmp_path: Path):
    backup = tmp_path / "legacy.sqlite"
    with sqlite3.connect(backup) as connection:
        for table, key in PRIMARY_KEYS.items():
            if table != "uc_grants":
                connection.execute(f"CREATE TABLE {table} ({key} TEXT PRIMARY KEY)")
        connection.executescript("""
            CREATE TABLE uc_grants (
                principal TEXT, dataset_id TEXT, privilege TEXT, row_filter_json TEXT,
                masked_columns_json TEXT, status TEXT, updated_at TEXT
            );
            INSERT INTO uc_grants VALUES (
                'reader', 'demo.sales.orders', 'SELECT', '{}', '[]', 'revoked', '2026-11-29T10:00:00Z'
            );
        """)
    with closing(StateStore(
        redis_client=InMemoryRedisClient(), snapshot_path=tmp_path / "state.duckdb", seed_defaults=False,
    )) as store:
        rows = load_backup(backup)
        assert import_backup(rows, store)["uc_grants"] == 1
        store.sync_and_rebuild_snapshot()
        assert store.get_uc_grant("reader", "demo.sales.orders")["status"] == "revoked"
        assert all(count == 0 for count in import_backup(rows, store).values())


def test_helm_renders_all_components_with_one_digest_and_scoped_credentials(tmp_path: Path):
    helm = shutil.which("helm")
    if not helm:
        pytest.skip("Helm CLI is required.")
    chart = ROOT / "charts/table-data-api"
    common_chart = ROOT.parent / "data-platform-common/charts/platform-app"
    assert common_chart.is_dir(), "Check out data-platform-common beside table-data-api."
    target = tmp_path / "app/charts/table-data-api"
    shutil.copytree(chart, target, ignore=shutil.ignore_patterns("charts", "Chart.lock"))
    shutil.copytree(common_chart, tmp_path / "data-platform-common/charts/platform-app")
    subprocess.run([helm, "dependency", "build", str(target)], check=True, timeout=20)
    subprocess.run([helm, "lint", "--strict", str(target)], check=True, timeout=20)
    digest = "sha256:" + "c" * 64
    rendered = subprocess.check_output([
        helm, "template", "phase2", str(target), "--set-string", f"platform-app.image.digest={digest}",
    ], text=True, timeout=20)
    manifests = [doc for doc in yaml.safe_load_all(rendered) if doc]
    deployments = {
        doc["metadata"]["labels"]["app.kubernetes.io/component"]: doc["spec"]
        for doc in manifests if doc["kind"] == "Deployment"
    }
    assert set(deployments) == {"api", "worker", "sync-worker"}
    for component, deployment in deployments.items():
        container = deployment["template"]["spec"]["containers"][0]
        assert container["image"].endswith(f"@{digest}")
        env_names = [entry["name"] for entry in container["env"]]
        assert len(env_names) == len(set(env_names))
        assert ("WAREHOUSE_SYNC_CLIENT_SECRET" in env_names) == (component == "sync-worker")
    assert deployments["sync-worker"]["strategy"]["type"] == "Recreate"
    assert deployments["sync-worker"]["replicas"] == 1
