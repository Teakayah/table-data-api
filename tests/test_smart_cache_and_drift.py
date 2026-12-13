"""Tests for Phase 2 Smart Daily Cache, ETag/304, DQ gate, drift sync, and overdue alerts."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi.testclient import TestClient
from platform_core.redis_client import InMemoryRedisClient

from src.config import Settings
from src.main import create_app
from src.monitoring import cache_metrics, evaluate_alerts
from src.worker import ExportWorker

_STEWARD = {"Authorization": "Bearer mock-api-steward", "X-Target-Environment": "development"}
_FINANCE = {"Authorization": "Bearer mock-human-finance"}
_RESEARCH = {"Authorization": "Bearer mock-human-research"}


def test_canonical_cache_hit_and_column_reprojection(
    dev_settings: Settings, redis_client: InMemoryRedisClient
) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        ds_id = "prod_catalog.finance.gl_transactions"
        pol = app.state.store.get_dataset_policy(ds_id)
        app.state.store.upsert_dataset_policy(
            {
                **pol,
                "cache_enabled": True,
                "cache_ttl_seconds": 3600,
                "cache_scope": "caller_private",
            }
        )

        # First query: columns [amount, transaction_id]
        r1 = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers=_FINANCE,
            json={
                "columns": ["amount", "transaction_id"],
                "filters": [
                    {"column": "department", "op": "eq", "value": "Finance"},
                    {"column": "region", "op": "eq", "value": "NA"},
                ],
                "page_size": 5,
            },
        )
        assert r1.status_code == 200
        assert r1.headers.get("X-Cache") == "MISS"
        assert r1.headers.get("ETag")
        assert r1.headers.get("X-Data-Freshness")

        # Second query: reversed columns AND reversed filters -> canonical HIT + reprojected order
        r2 = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers=_FINANCE,
            json={
                "columns": ["transaction_id", "amount"],
                "filters": [
                    {"column": "region", "op": "eq", "value": "NA"},
                    {"column": "department", "op": "eq", "value": "Finance"},
                ],
                "page_size": 5,
            },
        )
        assert r2.status_code == 200
        assert r2.headers.get("X-Cache") == "HIT"
        assert r2.headers.get("ETag") == r1.headers.get("ETag")
        assert r2.json()["columns"] == ["transaction_id", "amount"]
        if r2.json()["rows"]:
            assert list(r2.json()["rows"][0].keys()) == ["transaction_id", "amount"]


def test_etag_and_304_across_consumer_endpoints_after_auth(
    dev_settings: Settings, redis_client: InMemoryRedisClient
) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        # 1. /schema ETag -> 304; unauthorized gets 403 even with If-None-Match
        s1 = client.get("/api/v1/tables/prod_catalog/finance/gl_transactions/schema", headers=_FINANCE)
        assert s1.status_code == 200
        schema_etag = s1.headers["ETag"]
        assert s1.headers.get("X-Data-Freshness")
        s2 = client.get(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/schema",
            headers={**_FINANCE, "If-None-Match": schema_etag},
        )
        assert s2.status_code == 304
        assert s2.headers.get("ETag") == schema_etag
        assert s2.headers.get("Cache-Control") == "no-store"
        s_unauth = client.get(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/schema",
            headers={**_RESEARCH, "If-None-Match": schema_etag},
        )
        assert s_unauth.status_code == 403

        # 2. /query ETag -> 304 (and auth checked before 304)
        q_body = {"columns": ["transaction_id", "amount"], "page_size": 3}
        q1 = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers=_FINANCE,
            json=q_body,
        )
        assert q1.status_code == 200
        q_etag = q1.headers["ETag"]
        q2 = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers={**_FINANCE, "If-None-Match": q_etag},
            json=q_body,
        )
        assert q2.status_code == 304
        assert q2.headers.get("X-Cache") == "HIT"
        q_unauth = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers={**_RESEARCH, "If-None-Match": q_etag},
            json=q_body,
        )
        assert q_unauth.status_code == 403

        # 3. /records/{record_id} ETag -> HIT -> 304, plus RLS caller_private scoping
        pk_id = q1.json()["rows"][0]["transaction_id"]
        r1 = client.get(
            f"/api/v1/tables/prod_catalog/finance/gl_transactions/records/{pk_id}",
            headers=_FINANCE,
        )
        assert r1.status_code == 200
        assert r1.headers.get("X-Cache") == "MISS"
        r2 = client.get(
            f"/api/v1/tables/prod_catalog/finance/gl_transactions/records/{pk_id}",
            headers=_FINANCE,
        )
        assert r2.status_code == 200
        assert r2.headers.get("X-Cache") == "HIT"
        r3 = client.get(
            f"/api/v1/tables/prod_catalog/finance/gl_transactions/records/{pk_id}",
            headers={**_FINANCE, "If-None-Match": r2.headers["ETag"]},
        )
        assert r3.status_code == 304

        # 4. /aggregate ETag -> HIT -> 304 and never stored under shared: key when RLS applies
        agg_body = {
            "group_by": ["department"],
            "metrics": [{"op": "count", "alias": "row_cnt"}],
        }
        a1 = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/aggregate",
            headers=_FINANCE,
            json=agg_body,
        )
        assert a1.status_code == 200
        assert a1.headers.get("X-Cache") == "MISS"
        a2 = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/aggregate",
            headers=_FINANCE,
            json=agg_body,
        )
        assert a2.status_code == 200
        assert a2.headers.get("X-Cache") == "HIT"
        a3 = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/aggregate",
            headers={**_FINANCE, "If-None-Match": a2.headers["ETag"]},
            json=agg_body,
        )
        assert a3.status_code == 304
        # Ensure no shared: cache key was created for an RLS-restricted aggregate
        assert not any(":shared:prod_catalog.finance.gl_transactions:" in k for k in redis_client.keys("*"))


def test_dq_cutover_gate_holds_prior_epoch_when_dq_fails(
    dev_settings: Settings, redis_client: InMemoryRedisClient
) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        ds_id = "prod_catalog.research.clinical_trials"
        for grant in app.state.store.list_uc_grants_for_dataset(ds_id):
            app.state.store.outbox.write_upsert(
                "uc_grants",
                "grant_id",
                {
                    "grant_id": f"{grant['principal']}::{ds_id}",
                    "principal": grant["principal"],
                    "dataset_id": ds_id,
                    "privilege": grant.get("privilege", "SELECT"),
                    "row_filter_json": "{}",
                    "masked_columns_json": "[]",
                    "status": "active",
                },
                updated_at=app.state.store._utc_iso(),
                actor="test",
            )
        app.state.store.outbox.write_upsert(
            "uc_grants",
            "grant_id",
            {
                "grant_id": f"admin_principals::{ds_id}",
                "principal": "admin_principals",
                "dataset_id": ds_id,
                "privilege": "SELECT",
                "row_filter_json": "{}",
                "masked_columns_json": "[]",
                "status": "active",
            },
            updated_at=app.state.store._utc_iso(),
            actor="test",
        )
        pol = app.state.store.get_dataset_policy(ds_id)
        app.state.store.upsert_dataset_policy(
            {
                **pol,
                "require_dq_pass": True,
                "cache_enabled": True,
                "cache_scope": "group_shared",
                "warmup_enabled": True,
            }
        )

        # Initial PASS refresh establishes epoch N
        ok_resp = client.post(
            "/api/v1/admin/cache/refresh",
            headers=_STEWARD,
            json={"dataset_ids": [ds_id], "dq_status_by_dataset": {ds_id: "PASS"}},
        )
        assert ok_resp.status_code == 200
        ok_item = ok_resp.json()["results"][0]
        assert ok_item["status"] == "completed"
        epoch_before = ok_item["active_epoch"]

        # Next ETL webhook reports DQ FAIL -> prior verified epoch retained!
        fail_resp = client.post(
            "/api/v1/admin/cache/refresh",
            headers=_STEWARD,
            json={"dataset_ids": [ds_id], "dq_status_by_dataset": {ds_id: "FAIL"}},
        )
        assert fail_resp.status_code == 200
        fail_body = fail_resp.json()
        assert fail_body["status"] == "held_dq_failed"
        assert fail_body["results"][0]["active_epoch"] == epoch_before
        assert app.state.query_cache.get_active_epoch(ds_id) == epoch_before


def test_drift_sync_warmup_overdue_and_savings_monitoring(
    dev_settings: Settings, redis_client: InMemoryRedisClient
) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        store = app.state.store
        qcache = app.state.query_cache
        warehouse = app.state.warehouse
        ds_id = "prod_catalog.research.clinical_trials"
        pol = store.get_dataset_policy(ds_id)
        store.upsert_dataset_policy(
            {
                **pol,
                "allowed_columns": [*list(pol["allowed_columns"]), "dropped_legacy_col"],
                "cache_scope": "group_shared",
                "warmup_enabled": True,
            }
        )

        epoch_before = qcache.get_active_epoch(ds_id)
        worker = ExportWorker(settings=dev_settings, store=store, warehouse=warehouse)

        def _fake_catalog_groups(policy_row: dict[str, Any]) -> list[str]:
            if policy_row["dataset_id"] == ds_id:
                return [*list(policy_row["allowed_entra_groups"]), "entra-grp-new-auditor"]
            return list(policy_row["allowed_entra_groups"])

        sync_out = asyncio.run(worker.process_drift_sync_once(force=True, catalog_permissions_fetcher=_fake_catalog_groups))
        assert sync_out is not None
        assert sync_out["permissions_changed"] >= 1
        assert ds_id in sync_out["schema_drift_datasets"]
        assert sync_out["schema_drift_datasets"][ds_id]["missing_columns"] == ["dropped_legacy_col"]
        assert qcache.get_active_epoch(ds_id) > epoch_before

        # Simulate stale (>26h) warmup summary for warmup_overdue alert
        check_now = datetime.now(timezone.utc) + timedelta(minutes=2)
        stale_ts = (check_now - timedelta(hours=28)).isoformat()
        redis_client.set(
            f"table-data-api:qcache:warmup:ds:{ds_id}",
            json.dumps({"dataset_id": ds_id, "status": "completed", "completed_at": stale_ts}),
            ex=3600,
        )
        evaluate_alerts(store, exports_enabled=True, now=check_now)
        alerts = json.loads(redis_client.get("table-data-api:monitor:alerts") or "{}")
        assert "warmup_overdue" in alerts.get("active", [])
        assert "schema_drift_detected" in alerts.get("active", [])

        # Record realistic warehouse miss vs cache hit cycle and check compute savings & drift metrics
        from src.monitoring import record_cache_event

        record_cache_event(redis_client, dataset_id=ds_id, outcome="miss", elapsed_ms=400.0)
        record_cache_event(redis_client, dataset_id=ds_id, outcome="hit_warmed", elapsed_ms=5.0)
        metrics = cache_metrics(redis_client, datasets=store.list_dataset_policies(), query_cache=qcache)
        assert "schema_drift_datasets" in metrics
        assert ds_id in metrics["schema_drift_datasets"]
        assert metrics["cache_summary"]["estimated_warehouse_seconds_saved"] > 0
        assert metrics["cache_summary"]["estimated_dbu_saved"] > 0
