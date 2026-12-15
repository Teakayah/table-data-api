"""Phase 2 tests: permission-safe query cache, Blue/Green daily pre-warming, and telemetry."""

from __future__ import annotations

import asyncio
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from platform_core.redis_client import InMemoryRedisClient

from src.auth import CallerIdentity
from src.config import Settings
from src.main import create_app
from src.monitoring import evaluate_alerts, record_cache_event
from src.query_cache import QueryCacheService
from src.warehouse import FilterCondition, QueryExecutionResult
from src.worker import ExportWorker


class _CountingWarehouse:
    """Fake warehouse that counts invocations and supports configurable RLS/masking per caller."""

    def __init__(
        self,
        *,
        row_filters_by_principal: dict[str, dict[str, list[Any]]] | None = None,
        masked_by_principal: dict[str, list[str]] | None = None,
        delay_seconds: float = 0.0,
    ) -> None:
        self.calls: list[tuple[str, str, int, int]] = []
        self.row_filters_by_principal = row_filters_by_principal or {}
        self.masked_by_principal = masked_by_principal or {}
        self.delay_seconds = delay_seconds

    async def check_select_grant(self, caller: CallerIdentity, catalog: str, schema: str, table: str) -> dict[str, Any]:
        return {"privilege": "SELECT", "status": "active"}

    async def execute_query(
        self,
        *,
        caller: CallerIdentity,
        scoped_token: str,
        catalog: str,
        schema: str,
        table: str,
        columns: list[str],
        filters: list[FilterCondition],
        offset: int,
        limit: int,
        timeout_seconds: int,
        snapshot_id: str | None = None,
    ) -> QueryExecutionResult:
        if self.delay_seconds > 0:
            await asyncio.sleep(self.delay_seconds)
        ds_id = f"{catalog}.{schema}.{table}"
        principal = caller.uc_principal or caller.oid
        self.calls.append((principal, ds_id, offset, limit))
        rf = self.row_filters_by_principal.get(principal, {})
        masked = [c for c in columns if c in set(self.masked_by_principal.get(principal, []))]
        rows = [
            {c: ("***" if c in masked else f"{principal}:{c}:{offset}") for c in columns}
        ]
        return QueryExecutionResult(
            query_id=f"q-{len(self.calls)}",
            snapshot_id=snapshot_id or "snap-1",
            columns=columns,
            rows=rows,
            has_more=False,
            masked_columns=masked,
            applied_row_filters=rf,
            byte_count=sum(len(str(r)) for r in rows),
        )


@pytest.mark.parametrize("scope", ["caller_private", "group_shared"])
def test_same_oid_and_dataset_are_cache_isolated_across_tenants(dev_settings, redis_client, scope, monkeypatch):
    class TenantWarehouse(_CountingWarehouse):
        values = {dev_settings.tenant_id: dev_settings.tenant_id}

        async def execute_query(self, **kwargs):
            result = await super().execute_query(**kwargs)
            tenant = kwargs["caller"].tenant_id
            return replace(result, rows=[{"amount": self.values.get(tenant, tenant)}])

    warehouse = TenantWarehouse()
    other_settings = replace(dev_settings, tenant_id="33333333-3333-3333-3333-333333333333")
    app = create_app(settings=dev_settings, redis_client=redis_client, warehouse=warehouse)
    other_app = create_app(settings=other_settings, redis_client=redis_client, warehouse=warehouse)
    dataset = "prod_catalog.finance.tenant_isolation"
    policy = app.state.store.get_dataset_policy("prod_catalog.finance.gl_transactions")
    app.state.store.upsert_dataset_policy({
        **policy, "dataset_id": dataset, "table_name": "tenant_isolation", "cache_scope": scope,
        "cache_ttl_seconds": 60, "stale_while_revalidate_seconds": 120,
        "warmup_enabled": True, "warmup_queries": [{"columns": ["amount"], "page_size": 1, "max_pages": 1}],
    })
    path = "/api/v1/tables/prod_catalog/finance/tenant_isolation/query"
    headers = {"Authorization": "Bearer mock-human-finance"}
    body = {"columns": ["amount"], "page_size": 1}
    clock = [1_800_000_000.0]
    monkeypatch.setattr("src.query_cache.time.time", lambda: clock[0])

    with TestClient(app) as first, TestClient(other_app) as second:
        if scope == "group_shared":
            response = first.post(
                f"/api/v1/admin/datasets/{dataset}/cache/warm",
                headers={"Authorization": "Bearer mock-api-steward", "X-Target-Environment": "development"},
            )
            assert response.status_code == 200
            assert response.json()["status"] == "completed"

        left = first.post(path, headers=headers, json=body)
        assert left.headers["X-Cache"] == ("HIT" if scope == "group_shared" else "MISS")
        clock[0] += 30
        right = second.post(path, headers={**headers, "If-None-Match": left.headers["ETag"]}, json=body)
        assert left.status_code == right.status_code == 200
        assert left.json()["rows"] == [{"amount": dev_settings.tenant_id}]
        assert right.json()["rows"] == [{"amount": other_settings.tenant_id}]
        assert left.headers["ETag"] != right.headers["ETag"]
        assert right.headers["X-Cache"] == "MISS"
        calls = len(warehouse.calls)
        assert first.post(path, headers=headers, json=body).headers["X-Cache"] == "HIT"
        assert second.post(path, headers=headers, json=body).headers["X-Cache"] == "HIT"
        assert len(warehouse.calls) == calls

        warehouse.values[dev_settings.tenant_id] = "refreshed-first-tenant"
        clock[0] += 45
        stale = first.post(path, headers=headers, json=body)
        assert stale.headers["X-Cache"] == "STALE"
        assert stale.json()["rows"] == left.json()["rows"]

        async def wait_for_refresh():
            await asyncio.gather(*app.state._swr_tasks)

        first.portal.call(wait_for_refresh)
        assert first.post(path, headers=headers, json=body).json()["rows"] == [{"amount": "refreshed-first-tenant"}]
        assert second.post(path, headers=headers, json=body).json()["rows"] == right.json()["rows"]

        assert app.state.query_cache.invalidate_dataset(dataset) > 0
        assert first.post(path, headers=headers, json=body).headers["X-Cache"] == "MISS"
        assert second.post(path, headers=headers, json=body).headers["X-Cache"] == "MISS"


def test_concurrent_cache_misses_stay_bound_to_each_caller(dev_settings, redis_client):
    async def check():
        class ConcurrentWarehouse(_CountingWarehouse):
            started = 0
            both_started = asyncio.Event()

            async def execute_query(self, **kwargs):
                self.started += 1
                if self.started == 2:
                    self.both_started.set()
                await asyncio.wait_for(self.both_started.wait(), timeout=2)
                return await super().execute_query(**kwargs)

        warehouse = ConcurrentWarehouse(row_filters_by_principal={"finance_analysts": {"region": ["NA"]}})
        app = create_app(settings=dev_settings, redis_client=redis_client, warehouse=warehouse)
        dataset = "prod_catalog.finance.gl_transactions"
        app.state.store.upsert_dataset_policy({
            **app.state.store.get_dataset_policy(dataset), "cache_scope": "group_shared",
        })
        path = "/api/v1/tables/prod_catalog/finance/gl_transactions/query"
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            finance, admin = await asyncio.gather(*(
                client.post(path, json={"columns": ["amount"]}, headers={"Authorization": f"Bearer {token}"})
                for token in ("mock-human-finance", "mock-admin")
            ))
        assert finance.status_code == admin.status_code == 200
        assert finance.json()["applied_row_filters"] == {"region": ["NA"]}
        assert admin.json()["applied_row_filters"] == {}
        assert finance.json()["rows"] != admin.json()["rows"]

    asyncio.run(check())


def test_live_queries_and_warmup_bypass_result_cache(dev_settings, redis_client):
    class WarehouseToken:
        async def exchange_for_databricks(self, caller):
            return "fixture-warehouse-token"

    cfg = replace(
        dev_settings, warehouse_backend="databricks", client_id="fixture-client", client_secret="fixture-secret",
        databricks_host="https://warehouse.example.test", databricks_warehouse_id="fixture-warehouse",
    )
    warehouse = _CountingWarehouse()
    app = create_app(settings=cfg, redis_client=redis_client, warehouse=warehouse, obo_adapter=WarehouseToken())
    dataset = "prod_catalog.finance.gl_transactions"
    policy = {**app.state.store.get_dataset_policy(dataset), "cache_scope": "group_shared", "warmup_enabled": True}
    app.state.store.upsert_dataset_policy(policy)
    with TestClient(app) as client:
        for _ in range(2):
            response = client.post(
                "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
                json={"columns": ["amount"]}, headers={"Authorization": "Bearer mock-human-finance"},
            )
            assert response.status_code == 200
            assert response.headers["X-Cache"] == "BYPASS"
        warmup = client.post(
            f"/api/v1/admin/datasets/{dataset}/cache/warm",
            headers={"Authorization": "Bearer mock-api-steward", "X-Target-Environment": "development"},
        )
        assert warmup.status_code == 200
        assert warmup.json()["status"] == "skipped_live_backend"
    assert len(warehouse.calls) == 2


def test_filter_values_are_removed_from_monitoring_and_legacy_keys(dev_settings, redis_client):
    dataset = "prod_catalog.finance.gl_transactions"
    legacy_key = f"table-data-api:qcache:hot:{dataset}"
    redis_client.hset(legacy_key, "old", '{"filters":[{"value":"legacy-value"}]}')
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        result = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"columns": ["amount"], "filters": [
                {"column": "customer_email", "op": "eq", "value": "synthetic@example.test"},
            ]},
        )
        assert result.status_code == 200
        monitor = client.get(
            f"/api/v1/admin/datasets/{dataset}/cache/hot-queries",
            headers={"Authorization": "Bearer mock-ops-viewer"},
        )
    assert monitor.json()[0]["filters"] == [{"column": "customer_email", "op": "eq"}]
    assert "synthetic@example.test" not in monitor.text
    assert redis_client.hgetall(legacy_key) == {}


def test_failed_or_superseded_warmup_keeps_active_epoch(redis_client):
    async def check():
        class PausedWarehouse(_CountingWarehouse):
            started = asyncio.Event()
            resume = asyncio.Event()
            fail = False

            async def execute_query(self, **kwargs):
                self.started.set()
                await self.resume.wait()
                if self.fail:
                    raise RuntimeError("fixture warehouse outage")
                return await super().execute_query(**kwargs)

        cache = QueryCacheService(redis_client)
        warehouse = PausedWarehouse()
        dataset_id = "demo.finance.ledger"
        policy = {
            "dataset_id": dataset_id, "approval_status": "approved", "catalog_name": "demo",
            "schema_name": "finance", "table_name": "ledger", "allowed_columns": ["id"],
            "max_page_size": 5, "cache_scope": "group_shared", "cache_ttl_seconds": 60,
            "warmup_enabled": True,
        }
        args = {"dataset_id": dataset_id, "policy": policy, "warehouse": warehouse, "uc_grants": []}
        running = asyncio.create_task(cache.warm_dataset(**args))
        await asyncio.wait_for(warehouse.started.wait(), timeout=2)
        bumped = cache.invalidate_dataset(dataset_id)
        warehouse.resume.set()
        assert (await running)["status"] == "superseded"
        assert cache.get_active_epoch(dataset_id) == bumped

        warehouse.fail = True
        assert (await cache.warm_dataset(**args))["status"] == "failed"
        assert cache.get_active_epoch(dataset_id) == bumped

    asyncio.run(check())


def test_query_cache_hit_miss_bypass_and_caller_isolation(dev_settings: Settings, redis_client: InMemoryRedisClient) -> None:
    wh = _CountingWarehouse()
    app = create_app(settings=dev_settings, redis_client=redis_client, warehouse=wh)
    admin_hdrs = {"Authorization": "Bearer mock-api-steward", "X-Target-Environment": "development"}

    with TestClient(app) as client:
        # 1. Create a cached caller_private dataset authorized for finance & admin groups
        assert client.post(
            "/api/v1/admin/datasets",
            headers=admin_hdrs,
            json={
                "catalog_name": "prod_catalog",
                "schema_name": "finance",
                "table_name": "daily_ledger",
                "classification": "restricted",
                "allowed_columns": ["id", "amount"],
                "approval_status": "approved",
                "allowed_entra_groups": ["finance_analysts", "admin_principals"],
                "cache_enabled": True,
                "cache_ttl_seconds": 3600,
                "cache_scope": "caller_private",
            },
        ).status_code == 201

        body = {"columns": ["id", "amount"], "page_size": 10}
        r1 = client.post(
            "/api/v1/tables/prod_catalog/finance/daily_ledger/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json=body,
        )
        assert r1.status_code == 200
        assert r1.headers["X-Cache"] == "MISS"
        assert r1.headers["X-Cache-TTL"] == "3600"
        assert len(wh.calls) == 1

        # Same caller -> cache HIT, zero additional warehouse calls
        r2 = client.post(
            "/api/v1/tables/prod_catalog/finance/daily_ledger/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json=body,
        )
        assert r2.status_code == 200
        assert r2.headers["X-Cache"] == "HIT"
        assert len(wh.calls) == 1
        assert r2.json()["rows"] == r1.json()["rows"]

        # Different caller on caller_private -> MISS (strict isolation!)
        r_admin = client.post(
            "/api/v1/tables/prod_catalog/finance/daily_ledger/query",
            headers={"Authorization": "Bearer mock-admin"},
            json=body,
        )
        assert r_admin.status_code == 200
        assert r_admin.headers["X-Cache"] == "MISS"
        assert len(wh.calls) == 2
        assert r_admin.json()["rows"][0]["id"].startswith("admin_principals:")

        # Oversized entry -> BYPASS
        client.put(
            "/api/v1/admin/datasets/prod_catalog.finance.daily_ledger",
            headers=admin_hdrs,
            json={"cache_max_entry_bytes": 1024},
        )
        r_disabled = client.put(
            "/api/v1/admin/datasets/prod_catalog.finance.daily_ledger",
            headers=admin_hdrs,
            json={"cache_enabled": False},
        )
        assert r_disabled.status_code == 200
        r_byp = client.post(
            "/api/v1/tables/prod_catalog/finance/daily_ledger/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json=body,
        )
        assert r_byp.headers["X-Cache"] == "BYPASS"
        assert len(wh.calls) == 3


def test_group_shared_cache_and_automatic_rls_masking_downgrade(
    dev_settings: Settings, redis_client: InMemoryRedisClient
) -> None:
    wh = _CountingWarehouse(
        row_filters_by_principal={"finance_analysts": {"region": ["NA"]}},
        masked_by_principal={},
    )
    app = create_app(settings=dev_settings, redis_client=redis_client, warehouse=wh)
    admin_hdrs = {"Authorization": "Bearer mock-api-steward", "X-Target-Environment": "development"}

    with TestClient(app) as client:
        # 1. RLS-free dataset in group_shared mode shares cache across authorized callers
        client.post(
            "/api/v1/admin/datasets",
            headers=admin_hdrs,
            json={
                "catalog_name": "prod_catalog",
                "schema_name": "analytics",
                "table_name": "shared_ref",
                "classification": "public",
                "allowed_columns": ["code", "label"],
                "approval_status": "approved",
                "allowed_entra_groups": ["SELECT_ALL_USERS"],
                "cache_scope": "group_shared",
                "cache_ttl_seconds": 3600,
            },
        )
        assert client.post(
            "/api/v1/tables/prod_catalog/analytics/shared_ref/query",
            headers={"Authorization": "Bearer mock-human-research"},
            json={"columns": ["code", "label"], "page_size": 5},
        ).headers["X-Cache"] == "MISS"
        r_shared_hit = client.post(
            "/api/v1/tables/prod_catalog/analytics/shared_ref/query",
            headers={"Authorization": "Bearer mock-admin"},
            json={"columns": ["code", "label"], "page_size": 5},
        )
        assert r_shared_hit.headers["X-Cache"] == "HIT"
        assert len(wh.calls) == 1

        # 2. RLS-filtered response in group_shared MUST auto-downgrade to caller_private
        client.post(
            "/api/v1/admin/datasets",
            headers=admin_hdrs,
            json={
                "catalog_name": "prod_catalog",
                "schema_name": "finance",
                "table_name": "rls_shared_attempt",
                "classification": "internal",
                "allowed_columns": ["id", "region"],
                "approval_status": "approved",
                "allowed_entra_groups": ["finance_analysts", "admin_principals"],
                "cache_scope": "group_shared",
                "cache_ttl_seconds": 3600,
            },
        )
        r_fin = client.post(
            "/api/v1/tables/prod_catalog/finance/rls_shared_attempt/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"columns": ["id", "region"], "page_size": 5},
        )
        assert r_fin.status_code == 200
        assert r_fin.headers["X-Cache"] == "MISS"

        # Another caller MUST NOT receive finance_analysts's RLS-filtered rows -> MISS
        r_adm = client.post(
            "/api/v1/tables/prod_catalog/finance/rls_shared_attempt/query",
            headers={"Authorization": "Bearer mock-admin"},
            json={"columns": ["id", "region"], "page_size": 5},
        )
        assert r_adm.status_code == 200
        assert r_adm.headers["X-Cache"] == "MISS"
        assert r_adm.json()["rows"][0]["id"].startswith("admin_principals:")


def test_single_flight_stampede_coalescing_and_swr(
    dev_settings: Settings, redis_client: InMemoryRedisClient, monkeypatch: Any
) -> None:
    wh = _CountingWarehouse(delay_seconds=0.05)
    app = create_app(settings=dev_settings, redis_client=redis_client, warehouse=wh)

    # 1. Single-flight coalescing directly on QueryCacheService
    async def _run_coalesce() -> None:
        qcache = app.state.query_cache
        caller = CallerIdentity(
            caller_type="human", oid="oid-1", sub="oid-1", email="u@c.com", name="U",
            tenant_id="t1", uc_principal="p1",
        )

        async def _load():
            return await wh.execute_query(
                caller=caller, scoped_token="tok", catalog="c", schema="s", table="t",
                columns=["id"], filters=[], offset=0, limit=10, timeout_seconds=10,
            )

        results = await asyncio.gather(*[qcache.execute_coalesced("flight-1", _load) for _ in range(5)])
        assert len(wh.calls) == 1
        coalesced_flags = [flag for _, flag in results]
        assert coalesced_flags.count(False) == 1
        assert coalesced_flags.count(True) == 4

    asyncio.run(_run_coalesce())

    # 2. Stale-While-Revalidate (STALE) within grace window
    admin_hdrs = {"Authorization": "Bearer mock-api-steward", "X-Target-Environment": "development"}
    clock = [1_800_000_000.0]
    monkeypatch.setattr("src.query_cache.time.time", lambda: clock[0])

    with TestClient(app) as client:
        client.post(
            "/api/v1/admin/datasets",
            headers=admin_hdrs,
            json={
                "catalog_name": "prod_catalog",
                "schema_name": "analytics",
                "table_name": "swr_tbl",
                "classification": "public",
                "allowed_columns": ["id"],
                "approval_status": "approved",
                "allowed_entra_groups": ["SELECT_ALL_USERS"],
                "cache_scope": "group_shared",
                "cache_ttl_seconds": 60,
                "stale_while_revalidate_seconds": 120,
            },
        )
        r_miss = client.post(
            "/api/v1/tables/prod_catalog/analytics/swr_tbl/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"columns": ["id"], "page_size": 5},
        )
        assert r_miss.headers["X-Cache"] == "MISS"

        # Advance 90s: past 60s TTL, inside 60+120=180s SWR window -> X-Cache: STALE
        clock[0] += 90.0
        r_stale = client.post(
            "/api/v1/tables/prod_catalog/analytics/swr_tbl/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"columns": ["id"], "page_size": 5},
        )
        assert r_stale.status_code == 200
        assert r_stale.headers["X-Cache"] == "STALE"
        assert int(r_stale.headers["X-Cache-Age"]) >= 90


def test_daily_blue_green_prewarm_hot_queries_invalidation_and_telemetry(
    dev_settings: Settings, redis_client: InMemoryRedisClient
) -> None:
    wh = _CountingWarehouse()
    app = create_app(settings=dev_settings, redis_client=redis_client, warehouse=wh)
    admin_hdrs = {"Authorization": "Bearer mock-service-operator", "X-Target-Environment": "development"}
    steward_hdrs = {"Authorization": "Bearer mock-api-steward", "X-Target-Environment": "development"}

    with TestClient(app) as client:
        # 1. Create daily-refreshed group_shared dataset with pinned warmup query & Top-N auto_warm
        client.post(
            "/api/v1/admin/datasets",
            headers=steward_hdrs,
            json={
                "catalog_name": "prod_catalog",
                "schema_name": "analytics",
                "table_name": "daily_kpis",
                "classification": "internal",
                "allowed_columns": ["kpi_id", "region", "val"],
                "approval_status": "approved",
                "allowed_entra_groups": ["finance_analysts", "admin_principals"],
                "cache_scope": "group_shared",
                "cache_ttl_seconds": 86400,
                "warmup_enabled": True,
                "warmup_max_pages": 1,
                "warmup_queries": [
                    {
                        "name": "na_kpis",
                        "columns": ["kpi_id", "val"],
                        "filters": [{"column": "region", "op": "eq", "value": "NA"}],
                        "page_size": 25,
                        "max_pages": 1,
                    }
                ],
                "auto_warm_top_n": 3,
            },
        )

        # Observe an organic hot query before daily refresh
        r_org = client.post(
            "/api/v1/tables/prod_catalog/analytics/daily_kpis/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"columns": ["kpi_id", "region"], "page_size": 10},
        )
        assert r_org.headers["X-Cache"] == "MISS"

        hot = client.get(
            "/api/v1/admin/datasets/prod_catalog.analytics.daily_kpis/cache/hot-queries",
            headers=admin_hdrs,
        )
        assert hot.status_code == 200
        assert len(hot.json()) == 1 and hot.json()[0]["count"] == 1

        # 2. Trigger Blue/Green daily refresh (warms pinned + top-1 organic + flips epoch atomically)
        calls_before_warm = len(wh.calls)
        r_refresh = client.post(
            "/api/v1/admin/cache/refresh",
            headers={**admin_hdrs, "Idempotency-Key": "daily-refresh-1"},
            json={"dataset_ids": ["prod_catalog.analytics.daily_kpis"], "trigger": "daily_etl"},
        )
        assert r_refresh.status_code == 200
        body = r_refresh.json()
        assert body["status"] == "completed"
        assert body["pages_warmed"] == 2
        assert len(wh.calls) > calls_before_warm

        # 3. Both the pinned query and the auto-warmed hot query now serve from cache (0 WH calls!)
        calls_after_warm = len(wh.calls)
        r_hit_pinned = client.post(
            "/api/v1/tables/prod_catalog/analytics/daily_kpis/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={
                "columns": ["kpi_id", "val"],
                "filters": [{"column": "region", "op": "eq", "value": "NA"}],
                "page_size": 25,
            },
        )
        assert r_hit_pinned.status_code == 200
        assert r_hit_pinned.headers["X-Cache"] == "HIT"

        r_hit_hot = client.post(
            "/api/v1/tables/prod_catalog/analytics/daily_kpis/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"columns": ["kpi_id", "region"], "page_size": 10},
        )
        assert r_hit_hot.headers["X-Cache"] == "HIT"
        assert len(wh.calls) == calls_after_warm

        # 4. Manual O(1) cache invalidate drops epoch cleanly -> next query is MISS
        r_inv = client.post(
            "/api/v1/admin/datasets/prod_catalog.analytics.daily_kpis/cache/invalidate",
            headers=admin_hdrs,
        )
        assert r_inv.status_code == 200 and r_inv.json()["invalidated"] is True
        r_after_inv = client.post(
            "/api/v1/tables/prod_catalog/analytics/daily_kpis/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"columns": ["kpi_id", "region"], "page_size": 10},
        )
        assert r_after_inv.headers["X-Cache"] == "MISS"

        # 5. Async queue mode executed by worker.process_warmup_once()
        r_async = client.post(
            "/api/v1/admin/cache/refresh",
            headers=admin_hdrs,
            json={"dataset_ids": ["prod_catalog.analytics.daily_kpis"], "async_mode": True},
        )
        assert r_async.status_code == 202
        worker = ExportWorker(settings=dev_settings, store=app.state.store, warehouse=wh)
        worker_summary = asyncio.run(worker.process_warmup_once())
        assert worker_summary is not None and worker_summary["pages_warmed"] == 2

        # 6. Admin status exposes cache_summary, dataset_cache_metrics, warmup_summary, cache_trend
        status_resp = client.get(
            "/api/v1/admin/status?trend_minutes=15",
            headers={"Authorization": "Bearer mock-ops-viewer"},
        )
        assert status_resp.status_code == 200
        metrics = status_resp.json()["metrics"]
        assert metrics["cache_summary"]["hits_warmed"] >= 2
        assert metrics["cache_summary"]["warehouse_queries_avoided"] >= 2
        assert metrics["warmup_summary"]["pages_warmed"] == 2
        assert "cache_trend" in metrics
        ds_row = next(
            d for d in metrics["dataset_cache_metrics"] if d["dataset_id"] == "prod_catalog.analytics.daily_kpis"
        )
        assert ds_row["hits_warmed"] >= 2 and ds_row["cached_entries"] == 2

        # 7. Cache alerts evaluate cleanly in Redis
        for _ in range(25):
            record_cache_event(redis_client, dataset_id="prod_catalog.analytics.daily_kpis", outcome="miss", elapsed_ms=400.0)
        for _ in range(5):
            record_cache_event(redis_client, dataset_id="prod_catalog.analytics.daily_kpis", outcome="backend_error", elapsed_ms=10.0)
        redis_client.set("table-data-api:qcache:warmup:last", '{"status":"failed","completed_at":"2026-12-12T10:00:00Z"}')
        now_dt = datetime.fromtimestamp(int(time.time()), timezone.utc) + timedelta(minutes=1)
        evaluate_alerts(app.state.store, exports_enabled=True, now=now_dt)
        st_alerts = client.get("/api/v1/admin/status", headers={"Authorization": "Bearer mock-ops-viewer"}).json()["metrics"]["alert_evaluation"]
        assert set(st_alerts["active"]) >= {"cache_hit_rate_low", "cache_backend_bypass", "warmup_failed"}
