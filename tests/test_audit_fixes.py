"""Regression tests for v1.1 bug fixes and security/audit hardening in table-data-api."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi.testclient import TestClient
from platform_core.redis_client import InMemoryRedisClient

import src.worker as worker_mod

from src.auth import CallerIdentity
from src.config import Settings
from src.main import create_app
from src.warehouse import AggregateMetricSpec, DatabricksStatementExecutor
from src.worker import ExportWorker

_STEWARD = {"Authorization": "Bearer mock-api-steward", "X-Target-Environment": "development"}
_FINANCE = {"Authorization": "Bearer mock-human-finance"}
_WORKLOAD = {"Authorization": "Bearer mock-workload-etl"}


def test_admin_try_query_endpoint_enforces_roles_masks_and_audit(
    dev_settings: Settings, redis_client: InMemoryRedisClient
) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        # Consumer role (TableData.Read only) cannot invoke admin try-query -> 403
        denied = client.post(
            "/api/v1/admin/datasets/prod_catalog.finance.customer_accounts/try-query",
            headers=_FINANCE,
            json={"columns": ["customer_id", "ssn"], "page_size": 3},
        )
        assert denied.status_code == 403

        # Steward / admin role succeeds with bounded sample + UC mask + headers + audit event
        ok = client.post(
            "/api/v1/admin/datasets/prod_catalog.finance.customer_accounts/try-query",
            headers=_STEWARD,
            json={"columns": ["customer_id", "ssn"], "page_size": 3},
        )
        assert ok.status_code == 200
        body = ok.json()
        assert body["page_size"] == 3
        assert len(body["rows"]) == 3
        assert "ssn" in body["masked_columns"]
        assert body["rows"][0]["ssn"].startswith("***-**-")
        assert ok.headers.get("X-Cache") == "MISS"
        assert ok.headers.get("ETag")
        assert "X-Data-Freshness" in ok.headers

        audits = app.state.store.query_audit_events(limit=20)
        assert any(
            ev["action"] == "admin.dataset.try_query"
            and ev["resource"] == "prod_catalog.finance.customer_accounts"
            for ev in audits
        )


def test_sort_by_uc_masked_column_blocked_and_preset_in_flexible_mode(
    dev_settings: Settings, redis_client: InMemoryRedisClient
) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        # Sorting by masked column ssn -> 403
        masked_sort = client.post(
            "/api/v1/tables/prod_catalog/finance/customer_accounts/query",
            headers=_FINANCE,
            json={
                "columns": ["customer_id", "full_name"],
                "order_by": [{"column": "ssn", "direction": "asc"}],
                "page_size": 5,
            },
        )
        assert masked_sort.status_code == 403

        # Flexible mode still honors preset_name when specified and rejects unknown presets
        assert (
            client.put(
                "/api/v1/admin/datasets/prod_catalog.finance.gl_transactions",
                headers=_STEWARD,
                json={
                    "query_mode": "flexible",
                    "curated_presets": [
                        {
                            "name": "small_sample",
                            "columns": ["transaction_id", "amount"],
                            "filters": [],
                            "order_by": [{"column": "amount", "direction": "desc"}],
                            "page_size": 2,
                        }
                    ],
                },
            ).status_code
            == 200
        )
        preset_ok = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers=_FINANCE,
            json={"preset_name": "small_sample", "page_size": 10},
        )
        assert preset_ok.status_code == 200
        assert len(preset_ok.json()["rows"]) == 2
        assert preset_ok.json()["columns"] == ["transaction_id", "amount"]

        preset_bad = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers=_FINANCE,
            json={"preset_name": "does_not_exist"},
        )
        assert preset_bad.status_code == 400


def test_audit_trail_for_cache_hits_and_304_not_modified(
    dev_settings: Settings, redis_client: InMemoryRedisClient
) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        # 1. /query miss -> hit -> 304
        q1 = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers=_FINANCE,
            json={"columns": ["transaction_id", "amount"], "page_size": 3},
        )
        assert q1.status_code == 200
        etag_q = q1.headers["ETag"]
        q304 = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers={**_FINANCE, "If-None-Match": etag_q},
            json={"columns": ["transaction_id", "amount"], "page_size": 3},
        )
        assert q304.status_code == 304

        # 2. /records/{id} miss -> hit -> 304
        r1 = client.get(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/records/TXN-00001?columns=transaction_id,amount",
            headers=_FINANCE,
        )
        assert r1.status_code == 200
        r_hit = client.get(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/records/TXN-00001?columns=transaction_id,amount",
            headers=_FINANCE,
        )
        assert r_hit.status_code == 200
        assert r_hit.headers.get("X-Cache") in {"HIT", "STALE"}
        r304 = client.get(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/records/TXN-00001?columns=transaction_id,amount",
            headers={**_FINANCE, "If-None-Match": r_hit.headers["ETag"]},
        )
        assert r304.status_code == 304

        # 3. /aggregate miss -> hit -> 304
        agg_body = {"group_by": ["department"], "metrics": [{"op": "count", "alias": "cnt"}], "limit": 5}
        a1 = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/aggregate",
            headers=_FINANCE,
            json=agg_body,
        )
        assert a1.status_code == 200
        a_hit = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/aggregate",
            headers=_FINANCE,
            json=agg_body,
        )
        assert a_hit.status_code == 200
        assert a_hit.headers.get("X-Cache") in {"HIT", "STALE"}
        a304 = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/aggregate",
            headers={**_FINANCE, "If-None-Match": a_hit.headers["ETag"]},
            json=agg_body,
        )
        assert a304.status_code == 304

        audits = app.state.store.query_audit_events(limit=50)
        actions_statuses = {(ev["action"], (ev.get("details") or {}).get("cache_status")) for ev in audits}
        assert ("table.query", "not_modified") in actions_statuses
        assert ("table.record_lookup", "not_modified") in actions_statuses
        assert ("table.aggregate", "not_modified") in actions_statuses
        assert any(a == "table.record_lookup" and str(s).startswith("hit_") for a, s in actions_statuses)
        assert any(a == "table.aggregate" and str(s).startswith("hit_") for a, s in actions_statuses)


def test_publication_requests_guardrails(dev_settings: Settings, redis_client: InMemoryRedisClient) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        # Workload principals cannot request API publications
        wl = client.post(
            "/api/v1/tables/publication-requests",
            headers=_WORKLOAD,
            json={"catalog": "prod_catalog", "schema": "finance", "table": "new_tbl", "justification": "Need API"},
        )
        assert wl.status_code == 403

        # SQL injection / invalid identifier in requested_columns -> 400
        bad_col = client.post(
            "/api/v1/tables/publication-requests",
            headers=_FINANCE,
            json={
                "catalog": "prod_catalog",
                "schema": "finance",
                "table": "new_tbl",
                "justification": "Need API access for finance analytics",
                "requested_columns": ["id", "bad col; DROP TABLE x"],
            },
        )
        assert bad_col.status_code == 400


def test_dq_gate_fails_closed_when_status_missing(dev_settings: Settings, redis_client: InMemoryRedisClient) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        ds_id = "prod_catalog.finance.gl_transactions"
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
        ok_resp = client.post(
            "/api/v1/admin/cache/refresh",
            headers=_STEWARD,
            json={"dataset_ids": [ds_id], "dq_status_by_dataset": {ds_id: "PASS"}},
        )
        assert ok_resp.status_code == 200
        epoch_before = ok_resp.json()["results"][0]["active_epoch"]

        missing_dq = client.post(
            "/api/v1/admin/cache/refresh",
            headers=_STEWARD,
            json={"dataset_ids": [ds_id]},
        )
        assert missing_dq.status_code == 200
        body = missing_dq.json()
        assert body["status"] == "held_dq_failed"
        assert body["results"][0]["dq_status"] == "UNKNOWN"
        assert body["results"][0]["active_epoch"] == epoch_before
        assert app.state.query_cache.get_active_epoch(ds_id) == epoch_before


def test_databricks_execute_aggregate_uses_statement_api() -> None:
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("Authorization")
        return httpx.Response(
            200,
            json={
                "statement_id": "stmt-agg-1",
                "status": {"state": "SUCCEEDED"},
                "manifest": {"schema": {"columns": [{"name": "department"}, {"name": "row_cnt"}]}},
                "result": {"data_array": [["finance", 12]]},
            },
        )

    async def _run() -> None:
        settings = Settings(
            warehouse_backend="databricks",
            databricks_host="https://dbx.example.test",
            databricks_warehouse_id="wh-123",
        )
        executor = DatabricksStatementExecutor(
            settings,
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        )
        caller = CallerIdentity(
            caller_type="human",
            oid="oid-1",
            sub="sub-1",
            email="u@contoso.com",
            name="User",
            tenant_id="tenant-1",
        )
        res = await executor.execute_aggregate(
            caller=caller,
            scoped_token="scoped-dbx-tok",
            catalog="prod_catalog",
            schema="finance",
            table="gl_transactions",
            group_by=["department"],
            metrics=[AggregateMetricSpec(op="count", alias="row_cnt")],
            filters=[],
            limit=10,
            timeout_seconds=10,
        )
        assert res.query_id == "stmt-agg-1"
        assert res.rows == [{"department": "finance", "row_cnt": 12}]

    asyncio.run(_run())
    assert captured["url"] == "https://dbx.example.test/api/2.0/sql/statements"
    assert captured["auth"] == "Bearer scoped-dbx-tok"


def test_worker_drift_sync_default_http_fetcher_and_fail_safe(
    dev_settings: Settings, redis_client: InMemoryRedisClient, monkeypatch
) -> None:
    dict_url = "http://dictionary.internal"
    monkeypatch.setenv("DATA_DICTIONARY_URL", dict_url)
    cfg = Settings(
        environment="development",
        enable_mock_auth=True,
        warehouse_backend="synthetic",
        data_dictionary_url=dict_url,
    )
    app = create_app(settings=cfg, redis_client=redis_client)
    with TestClient(app):
        store = app.state.store
        worker = ExportWorker(settings=cfg, store=store, warehouse=app.state.warehouse)
        ds_id = "prod_catalog.finance.gl_transactions"
        before_groups = list(store.get_dataset_policy(ds_id)["allowed_entra_groups"])

        mode = ["fail"]

        def dict_handler(request: httpx.Request) -> httpx.Response:
            if mode[0] == "fail":
                return httpx.Response(503, json={"detail": "unavailable"})
            if str(request.url).endswith("/prod_catalog/finance/gl_transactions/permissions"):
                return httpx.Response(200, json={"select_principals": [*before_groups, "entra-new-reader"]})
            return httpx.Response(404, json={"detail": "not found"})

        monkeypatch.setattr(
            worker_mod,
            "create_async_client",
            lambda **kw: httpx.AsyncClient(transport=httpx.MockTransport(dict_handler)),
        )
        # 1. Transient 503 never wipes existing groups
        out_fail = asyncio.run(worker.process_drift_sync_once(force=True))
        assert out_fail is not None
        assert out_fail["permissions_changed"] == 0
        assert store.get_dataset_policy(ds_id)["allowed_entra_groups"] == before_groups

        # 2. HTTP 200 updates changed dataset permissions automatically
        mode[0] = "ok"
        out_ok = asyncio.run(worker.process_drift_sync_once(force=True))
        assert out_ok is not None
        assert out_ok["permissions_changed"] == 1
        assert "entra-new-reader" in store.get_dataset_policy(ds_id)["allowed_entra_groups"]
