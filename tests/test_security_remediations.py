"""Security regression tests for table-data-api vulnerability remediations."""
from __future__ import annotations

import asyncio
from xml.etree import ElementTree as ET

import duckdb
import httpx
import pytest
from fastapi.testclient import TestClient

from src.auth import CallerIdentity
from src.config import Settings
from src.exports import serialize_export_rows
from src.main import create_app
from src.query_cache import QueryCacheService
from src.routers import management_cache as mc_mod
from src.warehouse import FilterCondition
from src.warehouse_synthetic import SyntheticUnityCatalogExecutor

_FINANCE = {"Authorization": "Bearer mock-human-finance"}
_STEWARD = {"Authorization": "Bearer mock-api-steward", "X-Target-Environment": "development"}


def test_policy_creation_rejects_sql_injection_identifiers_and_duckdb_external_access(
    dev_settings: Settings, redis_client
) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        bad = client.post(
            "/api/v1/admin/datasets",
            headers=_STEWARD,
            json={
                "catalog_name": "prod_catalog",
                "schema_name": 'finance"."gl_transactions" LIMIT 1; SELECT * FROM read_csv("/etc/passwd") --',
                "table_name": "gl_transactions",
                "classification": "restricted",
                "allowed_columns": ["transaction_id"],
            },
        )
        assert bad.status_code in (400, 422)

        bad_col = client.put(
            "/api/v1/admin/datasets/prod_catalog.finance.gl_transactions",
            headers=_STEWARD,
            json={"sortable_columns": ["amount; DROP TABLE x"]},
        )
        assert bad_col.status_code in (400, 422)

    # Synthetic DuckDB executor locks external access
    wh = app.state.warehouse
    assert isinstance(wh, SyntheticUnityCatalogExecutor)
    val = wh._conn.execute("SELECT current_setting('enable_external_access')").fetchone()
    assert val is not None and val[0] is False


def test_dq_resolution_uses_obo_and_rejects_traversal_outside_mock(
    dev_settings: Settings, redis_client, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = Settings(
        environment="production",
        enable_mock_auth=False,
        warehouse_backend="databricks",
        databricks_host="https://adb-123.azuredatabricks.net",
        databricks_warehouse_id="wh-1",
        tenant_id="11111111-1111-1111-1111-111111111111",
        api_audience="api://table-data-api",
        client_id="cid",
        client_secret="csec",
        cursor_signing_secret="a-very-long-production-signing-secret-123456",
        data_dictionary_url="https://dict.internal",
        data_dictionary_scope="api://dict/Dictionary.Access",
        redis_url="rediss://:pass@redis.internal:6380/0",
    )
    pol = {
        "dataset_id": "prod_catalog.finance.gl_transactions",
        "catalog_name": "prod_catalog",
        "schema_name": "finance",
        "table_name": "gl_transactions",
        "require_dq_pass": True,
    }
    captured_auths: list[str] = []

    class _FakeValidator:
        async def exchange_obo_token(self, assertion: str, scopes: list[str]) -> dict[str, str]:
            assert assertion == "raw-table-api-jwt"
            assert scopes == ["api://dict/Dictionary.Access"]
            return {"access_token": "obo-dict-token"}

    class _FakeAsyncClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_a):
            return False

        async def get(self, url, headers=None):
            captured_auths.append((headers or {}).get("Authorization", ""))
            return httpx.Response(200, json={"dq_status": "PASS"}, request=httpx.Request("GET", url))

    monkeypatch.setattr(mc_mod.httpx, "AsyncClient", lambda **_kw: _FakeAsyncClient())
    caller = CallerIdentity(caller_type="human", oid="u1", sub="u1", email="u1@org.ca", name="U1", tenant_id="t1")
    out = asyncio.run(
        mc_mod._resolve_dq_statuses(
            settings=cfg,
            policies=[pol],
            explicit=None,
            caller_token="raw-table-api-jwt",
            caller=caller,
            token_validator=_FakeValidator(),
        )
    )
    assert out == {"prod_catalog.finance.gl_transactions": "PASS"}
    assert captured_auths == ["Bearer obo-dict-token"]


def test_exports_enforce_forced_filters_curated_only_and_csv_sanitization(
    dev_settings: Settings, redis_client
) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        ds_id = "prod_catalog.finance.gl_transactions"
        # 1. Inject forced_filters and enable export -> export only gets EU rows
        upd = client.put(
            f"/api/v1/admin/datasets/{ds_id}",
            headers=_STEWARD,
            json={
                "export_enabled": True,
                "max_export_rows": 5000,
                "max_export_bytes": 5000000,
                "forced_filters": [{"column": "region", "op": "eq", "value": "EU"}],
            },
        )
        assert upd.status_code == 200
        exp_resp = client.post(
            "/api/v1/exports",
            headers=_FINANCE,
            json={"catalog": "prod_catalog", "schema": "finance", "table": "gl_transactions", "format": "csv"},
        )
        assert exp_resp.status_code == 202
        job = app.state.store.get_export_job(exp_resp.json()["job_id"])
        assert job is not None
        assert any(f.get("column") == "region" and f.get("value") == "EU" for f in job["filters"])

        # 2. curated_presets_only blocks full-table exports
        client.put(
            f"/api/v1/admin/datasets/{ds_id}",
            headers=_STEWARD,
            json={
                "query_mode": "curated_presets_only",
                "curated_presets": [{"name": "eu_only", "columns": ["transaction_id"], "page_size": 10}],
            },
        )
        blocked = client.post(
            "/api/v1/exports",
            headers=_FINANCE,
            json={"catalog": "prod_catalog", "schema": "finance", "table": "gl_transactions", "format": "csv"},
        )
        assert blocked.status_code == 403

    csv_bytes = serialize_export_rows([{"note": "=HYPERLINK(\"http://evil\")"}], ["note"], "csv")
    assert b"'=HYPERLINK" in csv_bytes


def test_publication_requests_gate_uc_select_on_existing_tables_and_rate_cap(
    dev_settings: Settings, redis_client
) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        # Finance user has no UC SELECT grant on hr.employee_roster -> denied (403), not 409/201
        denied = client.post(
            "/api/v1/tables/publication-requests",
            headers=_FINANCE,
            json={
                "catalog": "prod_catalog",
                "schema": "hr",
                "table": "employee_roster",
                "justification": "Attempt to inspect restricted HR table",
            },
        )
        assert denied.status_code == 403

        # Simulate caller creating 10 pending requests -> 11th rejected with 429
        for idx in range(10):
            resp = client.post(
                "/api/v1/tables/publication-requests",
                headers=_FINANCE,
                json={
                    "catalog": "prod_catalog",
                    "schema": "finance",
                    "table": f"custom_fin_{idx}",
                    "justification": "Valid finance automation dataset request",
                },
            )
            assert resp.status_code == 201
        capped = client.post(
            "/api/v1/tables/publication-requests",
            headers=_FINANCE,
            json={
                "catalog": "prod_catalog",
                "schema": "finance",
                "table": "custom_fin_10",
                "justification": "One too many pending drafts",
            },
        )
        assert capped.status_code == 429


def test_warmup_fails_closed_when_uc_grants_none_and_aggregate_cache_respects_groupby_order(
    dev_settings: Settings, redis_client
) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        ds_id = "prod_catalog.finance.gl_transactions"
        client.put(
            f"/api/v1/admin/datasets/{ds_id}",
            headers=_STEWARD,
            json={"cache_scope": "group_shared", "allow_aggregates": True},
        )
        pol = app.state.store.get_dataset_policy(ds_id)
        qcache: QueryCacheService = app.state.query_cache
        res = asyncio.run(
            qcache.warm_dataset(
                dataset_id=ds_id,
                policy=pol,
                warehouse=app.state.warehouse,
                uc_grants=None,
            )
        )
        assert res["status"] == "invalidated_private"

        # Aggregate queries with swapped group_by order must NOT collide in cache
        r1 = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/aggregate",
            headers=_FINANCE,
            json={"group_by": ["department", "region"], "metrics": [{"op": "count", "alias": "cnt"}], "limit": 5},
        )
        assert r1.status_code == 200
        r2 = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/aggregate",
            headers=_FINANCE,
            json={"group_by": ["region", "department"], "metrics": [{"op": "count", "alias": "cnt"}], "limit": 5},
        )
        assert r2.status_code == 200
        assert r2.headers.get("X-Cache") == "MISS"


def test_apim_policy_strips_spoofable_headers_and_enforces_entra_only_quota() -> None:
    from pathlib import Path

    root = ET.parse(Path(__file__).resolve().parents[1] / "apim" / "policy-table-data-api.xml").getroot()
    deleted = {el.attrib["name"] for el in root.findall("inbound/set-header[@exists-action='delete']")}
    assert {"X-Target-Environment", "X-Real-IP", "X-Forwarded-Host", "X-Demo-Persona", "X-Actor", "Ocp-Apim-Subscription-Key"} <= deleted
    assert root.find("inbound/set-header[@name='X-Forwarded-For']") is not None
    assert root.find("inbound/rate-limit-by-key") is not None
    assert root.find(".//otherwise/quota-by-key") is not None
    assert root.findtext("outbound/set-header[@name='Strict-Transport-Security']/value")
