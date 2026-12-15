"""Tests for Redis write-behind outbox, RO DuckDB snapshot rebuild/rehydration, and ephemeral Redis state."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi import HTTPException
from platform_core.config import ConfigError
from platform_core.db import ReadOnlyDuckDBManager, build_snapshot_db
from platform_core.redis_client import InMemoryRedisClient
from platform_core.sync_worker import InMemoryWarehouseSink

from src.auth import CallerIdentity
from src.config import Settings
from src.governance import GovernanceService
from src.store import DURABLE_TABLES, EXPORT_QUEUE_KEY, StateStore
from src.warehouse import SyntheticUnityCatalogExecutor
from src.worker import ExportWorker

ROOT = Path(__file__).resolve().parent.parent

_DATASET = "prod_catalog.finance.gl_transactions"


def _evidence(event_id: str, **overrides) -> dict:
    return {
        "event_id": event_id,
        "action": "table.query",
        "table_full_name": _DATASET,
        "actor_oid": "reader-oid",
        "correlation_id": "corr-onboarding",
        **overrides,
    }


def test_audit_lookups_apply_overlay_before_matching_and_count_duplicate_rows(tmp_path, monkeypatch):
    path = tmp_path / "snapshot.duckdb"
    rows = [
        _evidence("id-1", outcome="success"),
        _evidence("id-2", actor_oid="other-oid"),
        _evidence("id-2", table_full_name="other.finance.table"),
        _evidence("id-3"),
        _evidence("id-3", action="table.lookup"),
        _evidence("id-4", correlation_id="other-correlation"),
        _evidence("id-8", actor_oid="other-oid"),
        _evidence("id-9", table_full_name="other.finance.table"),
    ]
    build_snapshot_db(path, {"audit_events": rows}, "2026-12-15T10:00:00Z")
    with_overlay = StateStore(redis_client=InMemoryRedisClient(), snapshot_path=path, seed_defaults=False)
    try:
        second = _evidence("id-2", outcome="denied")
        added = _evidence("id-5", outcome="success")
        with_overlay.outbox.write_upsert("audit_events", "event_id", _evidence("id-1", action="table.lookup"))
        with_overlay.outbox.write_upsert("audit_events", "event_id", second)
        with_overlay.outbox.write_upsert("audit_events", "event_id", added)
        with_overlay.outbox.write_upsert("audit_events", "event_id", _evidence("id-6", actor_oid="other-oid"))
        with_overlay.outbox.write_delete("audit_events", "event_id", "id-3")
        with_overlay.outbox.write_delete("audit_events", "event_id", "id-7")

        merged = with_overlay._read_durable_table("audit_events", "event_id")
        original_read = with_overlay.db_manager.read_table_with_generation

        def read_table(table):
            assert table != "audit_events", "audit history should stay in DuckDB"
            return original_read(table)

        monkeypatch.setattr(with_overlay.db_manager, "read_table_with_generation", read_table)
        assert with_overlay.find_onboarding_events(_DATASET, "reader-oid", "corr-onboarding") == [second, second, added]
        assert with_overlay.get_metrics_snapshot()["audit_events_total"] == len(merged) == 8
    finally:
        with_overlay.close()


def test_audit_lookups_survive_worker_drain_snapshot_reload_and_restart(tmp_path):
    redis = InMemoryRedisClient()
    path = tmp_path / "snapshot.duckdb"
    build_snapshot_db(path, {"audit_events": []}, "2026-12-15T10:00:00Z")
    writer = StateStore(redis_client=redis, snapshot_path=path, seed_defaults=False)
    reader = StateStore(redis_client=redis, snapshot_path=path, seed_defaults=False)
    event = _evidence("event-pending")

    def verify(store, expected):
        assert store.count_audit_events() == len(expected)
        assert store.find_onboarding_events(_DATASET, "reader-oid", "corr-onboarding") == expected

    try:
        verify(reader, [])
        writer.outbox.write_upsert("audit_events", "event_id", event)
        verify(reader, [event])
        worker = writer.build_sync_worker(sink=InMemoryWarehouseSink())
        assert worker.drain_once().acked == 1
        verify(reader, [event])
        rebuilt = worker.rebuild_ro_snapshot(path, DURABLE_TABLES, duckdb_manager=writer.db_manager)
        assert writer.outbox.read_overlay("audit_events", snapshot_generation=rebuilt.generation) == {}
        verify(reader, [event])
        restarted = StateStore(redis_client=InMemoryRedisClient(), snapshot_path=path, seed_defaults=False)
        try:
            verify(restarted, [event])
        finally:
            restarted.close()
    finally:
        writer.close()
        reader.close()


def test_audit_lookup_retries_if_snapshot_swaps_during_overlay_read(tmp_path, monkeypatch):
    path = tmp_path / "snapshot.duckdb"
    new_path = tmp_path / "new_snapshot.duckdb"
    build_snapshot_db(path, {"audit_events": [_evidence("old")]}, "2026-12-15T10:00:00Z")
    latest = _evidence("new")
    build_snapshot_db(new_path, {"audit_events": [latest]}, "2026-12-15T11:00:00Z")
    store = StateStore(redis_client=InMemoryRedisClient(), snapshot_path=path, seed_defaults=False)
    original_read = store.outbox.read_overlay
    calls = []

    def read_overlay(*args, **kwargs):
        overlay = original_read(*args, **kwargs)
        calls.append(args)
        if len(calls) == 1:
            store.db_manager.swap_snapshot(new_path)
        return overlay

    monkeypatch.setattr(store.outbox, "read_overlay", read_overlay)
    try:
        assert store.find_onboarding_events(_DATASET, "reader-oid", "corr-onboarding") == [latest]
        assert len(calls) == 2
    finally:
        store.close()


def test_no_sqlite3_in_source_and_fail_closed_redis_outside_dev() -> None:
    for py_file in (ROOT / "src").rglob("*.py"):
        assert "sqlite3" not in py_file.read_text(encoding="utf-8"), f"Found sqlite3 in {py_file}"

    with pytest.raises(ConfigError, match="REDIS_URL is required"):
        StateStore(environment="production", seed_defaults=False)

    with pytest.raises(ConfigError, match="rediss://"):
        Settings(
            environment="production",
            enable_mock_auth=False,
            tenant_id="11111111-1111-1111-1111-111111111111",
            api_audience="api://table-data-api",
            cursor_signing_secret="prod-secret-value-12345",
            redis_url="redis://insecure:6379/0",
        ).validate_startup()


def test_settings_from_env_development_and_fail_closed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "true")
    monkeypatch.setenv("DUCKDB_SNAPSHOT_PATH", str(tmp_path / "snap.duckdb"))
    monkeypatch.setenv("EXPORT_DIR", str(tmp_path / "exports"))
    cfg = Settings.from_env()
    assert cfg.environment == "development"
    assert cfg.is_mock_auth_active is True
    assert cfg.snapshot_path.endswith("snap.duckdb")

    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("ENABLE_MOCK_AUTH", "false")
    monkeypatch.delenv("TENANT_ID", raising=False)
    with pytest.raises(ConfigError):
        Settings.from_env()


def test_durable_write_behind_drain_and_ro_duckdb_rehydration(tmp_path: Path) -> None:
    redis = InMemoryRedisClient()
    snapshot_v1 = tmp_path / "snapshot_v1.duckdb"
    sink = InMemoryWarehouseSink()

    store = StateStore(
        redis_client=redis,
        snapshot_path=snapshot_v1,
        warehouse_sink=sink,
        environment="development",
        seed_defaults=True,
    )

    # Write across durable tables: dataset_policies, workload_registrations, quota_configs, export_jobs, audit_events, uc_grants
    store.upsert_dataset_policy(
        {
            "catalog_name": "prod_catalog",
            "schema_name": "sales",
            "table_name": "orders",
            "classification": "internal",
            "allowed_columns": ["order_id", "amount"],
            "max_page_size": 100,
            "export_enabled": True,
            "max_export_rows": 5000,
            "max_export_bytes": 1048576,
            "approval_status": "approved",
            "updated_by": "steward@contoso.com",
        }
    )
    wl_temp = store.upsert_workload(
        {
            "name": "temp-workload",
            "entra_app_id": "app-temp",
            "uc_principal": "temp_sp",
            "allowed_datasets": ["prod_catalog.sales.orders"],
            "created_by": "admin@contoso.com",
        }
    )
    wl_keep = store.upsert_workload(
        {
            "name": "keep-workload",
            "entra_app_id": "app-keep",
            "uc_principal": "keep_sp",
            "allowed_datasets": ["prod_catalog.sales.orders"],
            "created_by": "admin@contoso.com",
        }
    )
    assert store.delete_workload(wl_temp["workload_id"]) is True
    store.update_quotas({"max_concurrent_queries": 9}, updated_by="steward@contoso.com")
    job = store.create_export_job(
        {
            "caller_oid": "oid-1",
            "caller_email": "user@contoso.com",
            "caller_type": "human",
            "uc_principal": "finance_analysts",
            "dataset_id": "prod_catalog.sales.orders",
            "catalog_name": "prod_catalog",
            "schema_name": "sales",
            "table_name": "orders",
            "columns": ["order_id", "amount"],
            "filters": [],
            "format": "jsonl",
            "correlation_id": "corr-sync-1",
        }
    )
    assert redis.llen(EXPORT_QUEUE_KEY) == 1
    store.append_audit_event(
        correlation_id="corr-sync-1",
        service="table-data-api",
        environment="development",
        actor_email="steward@contoso.com",
        actor_oid="oid-steward",
        actor_role="api_steward",
        caller_type="admin",
        principal="steward@contoso.com",
        action="admin.dataset.upsert",
        resource="prod_catalog.sales.orders",
        outcome="success",
        details={"token": "secret-should-redact", "note": "sync-test"},
    )
    store.set_uc_grant("finance_analysts", "prod_catalog.sales.orders", row_filter={"region": ["NA"]})

    assert store.outbox.get_cache_epoch() > 0
    assert redis.xlen(store.outbox.stream_name) > 0

    # Drain stream:pending_sync -> WarehouseSink -> rebuild RO DuckDB snapshot
    worker = ExportWorker(
        settings=Settings(environment="development", enable_mock_auth=True, snapshot_path=str(snapshot_v1)),
        store=store,
        warehouse=SyntheticUnityCatalogExecutor(store),
        sync_sink=sink,
    )
    drain_res, rebuild_res = worker.sync_once(snapshot_path=snapshot_v1)
    assert drain_res.acked > 0
    assert drain_res.dlq == 0
    assert rebuild_res is not None
    assert rebuild_res.generation >= 1
    assert set(rebuild_res.table_counts.keys()) == set(DURABLE_TABLES)

    # Fresh empty Redis + fresh ReadOnlyDuckDBManager pointing to rebuilt snapshot rehydrates all durable state
    fresh_redis = InMemoryRedisClient()
    rehydrated_store = StateStore(
        redis_client=fresh_redis,
        duckdb_manager=ReadOnlyDuckDBManager(snapshot_v1),
        snapshot_path=snapshot_v1,
        environment="development",
        seed_defaults=False,
    )
    try:
        ds = rehydrated_store.get_dataset_policy("prod_catalog.sales.orders")
        assert ds is not None
        assert ds["allowed_columns"] == ["order_id", "amount"]
        assert rehydrated_store.get_workload(wl_temp["workload_id"]) is None
        assert rehydrated_store.get_workload(wl_keep["workload_id"]) is not None
        assert rehydrated_store.get_quotas()["max_concurrent_queries"] == 9
        rehydrated_job = rehydrated_store.get_export_job(job["job_id"])
        assert rehydrated_job is not None
        assert rehydrated_job["status"] == "queued"
        events = rehydrated_store.query_audit_events(correlation_id="corr-sync-1")
        assert len(events) == 1
        assert events[0]["details"]["token"] == "[REDACTED]"
        assert events[0]["details"]["note"] == "sync-test"
        grant = rehydrated_store.get_uc_grant("finance_analysts", "prod_catalog.sales.orders")
        assert grant is not None
        assert grant["row_filter"] == {"region": ["NA"]}
    finally:
        rehydrated_store.close()
        store.close()


def test_multi_replica_snapshot_out_of_date_auto_reload_and_rate_limit(tmp_path: Path) -> None:
    redis = InMemoryRedisClient()
    snapshot_path = tmp_path / "shared_ro.duckdb"
    sink = InMemoryWarehouseSink()

    # Seed & build generation 1 snapshot via standalone PlatformSyncWorker (separate process in prod)
    store_a = StateStore(
        redis_client=redis,
        duckdb_manager=ReadOnlyDuckDBManager(),
        environment="development",
        seed_defaults=True,
    )
    sync_worker = store_a.build_sync_worker(sink=sink)
    assert sync_worker.drain_once(count=100).acked > 0
    sync_worker.rebuild_ro_snapshot(snapshot_path, DURABLE_TABLES)

    # Replica B opens generation 1 snapshot
    store_b = StateStore(
        redis_client=redis,
        snapshot_path=snapshot_path,
        warehouse_sink=sink,
        environment="development",
        seed_defaults=False,
    )
    try:
        # Replica A writes a new policy and sync worker rebuilds snapshot to generation 2
        store_a.upsert_dataset_policy(
            {
                "catalog_name": "prod_catalog",
                "schema_name": "ops",
                "table_name": "events",
                "classification": "internal",
                "allowed_columns": ["id"],
                "max_page_size": 50,
                "export_enabled": False,
                "max_export_rows": 100,
                "max_export_bytes": 1024,
                "approval_status": "approved",
            }
        )
        assert sync_worker.drain_once(count=100).acked == 1
        rebuild_v2 = sync_worker.rebuild_ro_snapshot(snapshot_path, DURABLE_TABLES)
        assert rebuild_v2.generation >= 2

        # Replica B automatically detects SnapshotOutOfDate, swaps snapshot, and reads the new policy!
        loaded = store_b.get_dataset_policy("prod_catalog.ops.events")
        assert loaded is not None
        assert loaded["table_name"] == "events"

        # Ephemeral Redis rate limit check
        gov = GovernanceService(
            Settings(environment="development", enable_mock_auth=True, rate_limit_per_minute=2),
            store_b,
        )
        caller = CallerIdentity(
            caller_type="human",
            oid="oid-rate-test",
            sub="oid-rate-test",
            email="rate@contoso.com",
            name="Rate Test",
            tenant_id="t1",
        )
        gov.enforce_rate_limit(caller)
        gov.enforce_rate_limit(caller)
        with pytest.raises(HTTPException) as exc:
            gov.enforce_rate_limit(caller)
        assert exc.value.status_code == 429
    finally:
        store_b.close()
        store_a.close()
