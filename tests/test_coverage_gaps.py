"""Targeted coverage tests for Databricks statement polling/errors, worker helpers, and cache router branches."""
from __future__ import annotations

import asyncio
from typing import Any

import httpx
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from platform_core.redis_client import InMemoryRedisClient

import src.routers.management_cache as mc_mod
import src.warehouse_databricks as dbx_mod
import src.worker as worker_mod
from src.auth import CallerIdentity
from src.config import Settings
from src.main import create_app
from src.warehouse import DatabricksStatementExecutor, SortSpec, UnityCatalogAccessDenied
from src.worker import ExportWorker

_STEWARD = {"Authorization": "Bearer mock-api-steward", "X-Target-Environment": "development"}


def _human_caller() -> CallerIdentity:
    return CallerIdentity(
        caller_type="human",
        oid="oid-1",
        sub="sub-1",
        email="u@contoso.com",
        name="User",
        tenant_id="tenant-1",
    )


def test_databricks_statement_polling_cancel_and_error_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _fast_sleep(_delay: float) -> None:
        return None

    monkeypatch.setattr(dbx_mod.asyncio, "sleep", _fast_sleep)

    settings = Settings(
        warehouse_backend="databricks",
        databricks_host="https://dbx.example.test",
        databricks_warehouse_id="wh-1",
    )
    caller = _human_caller()

    # Non-async stub methods + check_select_grant
    base_exec = DatabricksStatementExecutor(settings)
    assert base_exec.describe_table("c", "s", "t") is None
    assert base_exec.describe_table_schema("c", "s", "t") is None
    assert base_exec.dry_run_select("c", "s", "t", ["id"])["skipped"] is True
    assert asyncio.run(base_exec.check_select_grant(caller, "c", "s", "t"))["principal"] == "u@contoso.com"

    # 1. PENDING -> RUNNING -> SUCCEEDED polling + order_by compilation
    poll_calls = [0]

    def poll_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(200, json={"statement_id": "stmt-poll-1", "status": {"state": "PENDING"}})
        poll_calls[0] += 1
        state = "RUNNING" if poll_calls[0] == 1 else "SUCCEEDED"
        return httpx.Response(
            200,
            json={
                "statement_id": "stmt-poll-1",
                "status": {"state": state},
                "manifest": {"schema": {"columns": [{"name": "transaction_id"}, {"name": "amount"}]}},
                "result": {"data_array": [["TXN-1", 42.0]]},
            },
        )

    exec_poll = DatabricksStatementExecutor(settings, http_client=httpx.AsyncClient(transport=httpx.MockTransport(poll_handler)))
    res = asyncio.run(
        exec_poll.execute_query(
            caller=caller,
            scoped_token="tok",
            catalog="prod_catalog",
            schema="finance",
            table="gl_transactions",
            columns=["transaction_id", "amount"],
            filters=[],
            offset=0,
            limit=5,
            timeout_seconds=10,
            order_by=[SortSpec(column="amount", direction="desc")],
        )
    )
    assert poll_calls[0] == 2
    assert res.rows == [{"transaction_id": "TXN-1", "amount": 42.0}]

    # 2. HTTP 401/403 and HTTP 500 from statement API
    for status_code, expected_status in ((401, 403), (500, 502)):
        ex_err = DatabricksStatementExecutor(
            settings,
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(lambda _req, sc=status_code: httpx.Response(sc, text="err"))),
        )
        with pytest.raises(HTTPException) as exc:
            asyncio.run(
                ex_err.execute_query(
                    caller=caller, scoped_token="tok", catalog="c", schema="s", table="t",
                    columns=["id"], filters=[], offset=0, limit=5, timeout_seconds=10,
                )
            )
        assert exc.value.status_code == expected_status

    # 3. Statement terminal FAILED states: PERMISSION_DENIED, UNAUTHORIZED, generic
    for err_payload, exc_cls, expected_code in (
        ({"error_code": "PERMISSION_DENIED", "message": "denied"}, UnityCatalogAccessDenied, 403),
        ({"error_code": "OTHER", "message": "UNAUTHORIZED access"}, HTTPException, 403),
        ({"error_code": "SYNTAX", "message": "bad query"}, HTTPException, 502),
    ):
        ex_fail = DatabricksStatementExecutor(
            settings,
            http_client=httpx.AsyncClient(
                transport=httpx.MockTransport(
                    lambda _req, ep=err_payload: httpx.Response(200, json={"statement_id": "s1", "status": {"state": "FAILED", "error": ep}})
                )
            ),
        )
        with pytest.raises(exc_cls) as exc:
            asyncio.run(
                ex_fail.execute_query(
                    caller=caller, scoped_token="tok", catalog="c", schema="s", table="t",
                    columns=["id"], filters=[], offset=0, limit=5, timeout_seconds=10,
                )
            )
        assert exc.value.status_code == expected_code

    # 4. Timeout triggers /cancel and 504
    cancelled = [False]

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/cancel"):
            cancelled[0] = True
            return httpx.Response(200, json={})
        return httpx.Response(200, json={"statement_id": "stmt-slow", "status": {"state": "PENDING"}})

    ex_timeout = DatabricksStatementExecutor(settings, http_client=httpx.AsyncClient(transport=httpx.MockTransport(timeout_handler)))
    with pytest.raises(HTTPException) as exc_to:
        asyncio.run(
            ex_timeout.execute_query(
                caller=caller, scoped_token="tok", catalog="c", schema="s", table="t",
                columns=["id"], filters=[], offset=0, limit=5, timeout_seconds=0,
            )
        )
    assert exc_to.value.status_code == 504 and cancelled[0] is True


def test_worker_token_acquisition_and_permission_fetch_branches(
    dev_settings: Settings, redis_client: InMemoryRedisClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app):
        # Empty queue returns None
        worker = ExportWorker(settings=dev_settings, store=app.state.store, warehouse=app.state.warehouse)
        assert asyncio.run(worker.process_warmup_once()) is None

        # Enqueued warmup job drains and ticks Redis
        job_id = app.state.query_cache.enqueue_warmup(
            dataset_ids=["prod_catalog.finance.gl_transactions"],
            trigger="test_worker",
            requested_by="tester",
        )
        assert job_id.startswith("warm-")
        warmed = asyncio.run(worker.process_warmup_once())
        assert warmed is not None and warmed["trigger"] == "test_worker"

        # Missing credentials in non-mock mode returns ""
        live_cfg = Settings(
            environment="production",
            enable_mock_auth=False,
            tenant_id="11111111-1111-1111-1111-111111111111",
            api_audience="api://tda",
            entra_pkce_client_id="22222222-2222-2222-2222-222222222222",
            client_id="33333333-3333-3333-3333-333333333333",
            client_secret="sec",
            redis_url="redis://localhost:6379/0",
            cursor_signing_secret="a" * 32,
            data_dictionary_url="http://dict.local",
            data_dictionary_scope="",
        )
        w_live = ExportWorker(settings=live_cfg, store=app.state.store, warehouse=app.state.warehouse)
        assert asyncio.run(w_live._acquire_dictionary_client_token()) == ""

        # Configured client_credentials acquires token & handles HTTPError
        live_cfg.data_dictionary_scope = "api://dict/.default"
        monkeypatch.setattr(
            worker_mod,
            "create_async_client",
            lambda **_kw: httpx.AsyncClient(
                transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"access_token": "cc-tok"}))
            ),
        )
        assert asyncio.run(w_live._acquire_dictionary_client_token()) == "cc-tok"

        def _err_client(**_kw):
            def _h(_req):
                raise httpx.ConnectError("down")
            return httpx.AsyncClient(transport=httpx.MockTransport(_h))

        monkeypatch.setattr(worker_mod, "create_async_client", _err_client)
        assert asyncio.run(w_live._acquire_dictionary_client_token()) == ""

        # _fetch_catalog_permissions_from_dictionary edge cases
        pol = {"dataset_id": "c.s.t", "catalog_name": "c", "schema_name": "s", "table_name": "t"}
        assert asyncio.run(worker._fetch_catalog_permissions_from_dictionary(pol)) is None

        w_bad_ident = ExportWorker(
            settings=Settings(environment="development", enable_mock_auth=True, data_dictionary_url="http://dict.local"),
            store=app.state.store,
            warehouse=app.state.warehouse,
        )
        assert asyncio.run(
            w_bad_ident._fetch_catalog_permissions_from_dictionary(
                {"dataset_id": "bad", "catalog_name": "c;DROP", "schema_name": "s", "table_name": "t"}
            )
        ) is None

        monkeypatch.setattr(
            worker_mod,
            "create_async_client",
            lambda **_kw: httpx.AsyncClient(
                transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"select_groups": ["g1", " g2 "]}))
            ),
        )
        assert asyncio.run(w_bad_ident._fetch_catalog_permissions_from_dictionary(pol, bearer_token="tok")) == ["g1", "g2"]

        monkeypatch.setattr(
            worker_mod,
            "create_async_client",
            lambda **_kw: httpx.AsyncClient(
                transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"select_principals": "not-list"}))
            ),
        )
        assert asyncio.run(w_bad_ident._fetch_catalog_permissions_from_dictionary(pol, bearer_token="tok")) is None


def test_management_cache_dq_resolution_and_async_refresh(
    dev_settings: Settings, redis_client: InMemoryRedisClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = Settings(
        environment="development",
        enable_mock_auth=True,
        warehouse_backend="synthetic",
        data_dictionary_url="http://dict.local",
    )
    app = create_app(settings=cfg, redis_client=redis_client)
    with TestClient(app) as client:
        ds_id = "prod_catalog.finance.gl_transactions"
        pol = app.state.store.get_dataset_policy(ds_id)
        app.state.store.upsert_dataset_policy({**pol, "require_dq_pass": True, "cache_scope": "group_shared"})

        class _FakeAsyncClient:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *_a):
                return False

            async def get(self, *_a, **_kw):
                return httpx.Response(200, json={"dq_status": "PASS"}, request=httpx.Request("GET", "http://dict.local"))

        monkeypatch.setattr(mc_mod.httpx, "AsyncClient", lambda **_kw: _FakeAsyncClient())
        queued = client.post(
            "/api/v1/admin/cache/refresh",
            headers=_STEWARD,
            json={"dataset_ids": [ds_id], "async_mode": True, "trigger": "manual"},
        )
        assert queued.status_code == 202
        assert queued.json()["status"] == "queued"
        assert queued.json()["job_id"].startswith("warm-")

        # Direct _resolve_dq_statuses handles HTTPError gracefully
        class _FailAsyncClient:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *_a):
                return False

            async def get(self, *_a, **_kw):
                raise httpx.ConnectError("down")

        monkeypatch.setattr(mc_mod.httpx, "AsyncClient", lambda **_kw: _FailAsyncClient())
        res = asyncio.run(
            mc_mod._resolve_dq_statuses(
                settings=cfg,
                policies=[{**pol, "require_dq_pass": True}],
                explicit=None,
                caller_token="tok",
            )
        )
        assert res == {}
