"""Tests for Phase 1 Curated Consumer API v1.1 capabilities."""

from __future__ import annotations

from fastapi.testclient import TestClient
from platform_core.redis_client import InMemoryRedisClient

from src.config import Settings
from src.main import create_app

_STEWARD = {"Authorization": "Bearer mock-api-steward", "X-Target-Environment": "development"}
_FINANCE = {"Authorization": "Bearer mock-human-finance"}
_RESEARCH = {"Authorization": "Bearer mock-human-research"}


def test_schema_endpoint_and_fail_closed_auth(dev_settings: Settings, redis_client: InMemoryRedisClient) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        # Unauthorized Entra group -> 403
        assert (
            client.get(
                "/api/v1/tables/prod_catalog/finance/gl_transactions/schema",
                headers=_RESEARCH,
            ).status_code
            == 403
        )

        res = client.get("/api/v1/tables/prod_catalog/finance/gl_transactions/schema", headers=_FINANCE)
        assert res.status_code == 200
        body = res.json()
        assert body["primary_key_column"] == "transaction_id"
        assert body["allow_pk_lookup"] is True
        assert body["allow_aggregates"] is True
        assert body["allow_sorting"] is True
        col_map = {c["name"]: c for c in body["columns"]}
        assert col_map["amount"]["data_type"].upper() == "DOUBLE"
        assert col_map["customer_email"]["pii_hint"] == "Email"


def test_sorting_forced_filters_curated_presets_and_deprecation_headers(
    dev_settings: Settings, redis_client: InMemoryRedisClient
) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        # 1. Valid descending sort by approved column
        r_desc = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers=_FINANCE,
            json={
                "columns": ["transaction_id", "amount"],
                "order_by": [{"column": "amount", "direction": "desc"}],
                "page_size": 5,
            },
        )
        assert r_desc.status_code == 200
        amounts = [r["amount"] for r in r_desc.json()["rows"]]
        assert amounts == sorted(amounts, reverse=True)

        # 2. Disallowed sort column & SQL-injection sort string rejected
        assert (
            client.post(
                "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
                headers=_FINANCE,
                json={"columns": ["transaction_id"], "order_by": [{"column": "customer_email", "direction": "asc"}]},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
                headers=_FINANCE,
                json={"columns": ["transaction_id"], "order_by": [{"column": "amount; DROP TABLE x", "direction": "asc"}]},
            ).status_code
            == 400
        )

        # 3. forced_filters + curated_presets_only + deprecation headers
        assert (
            client.put(
                "/api/v1/admin/datasets/prod_catalog.finance.gl_transactions",
                headers=_STEWARD,
                json={
                    "query_mode": "curated_presets_only",
                    "forced_filters": [{"column": "department", "op": "eq", "value": "finance"}],
                    "curated_presets": [
                        {
                            "name": "top_txns",
                            "columns": ["transaction_id", "department", "region", "amount"],
                            "filters": [],
                            "order_by": [{"column": "amount", "direction": "desc"}],
                            "page_size": 5,
                        }
                    ],
                    "deprecation_status": "deprecated",
                    "sunset_at": "Sat, 01 Nov 2027 00:00:00 GMT",
                },
            ).status_code
            == 200
        )

        # Missing or unknown preset -> 400
        assert (
            client.post(
                "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
                headers=_FINANCE,
                json={"columns": ["transaction_id"]},
            ).status_code
            == 400
        )
        r_preset = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers=_FINANCE,
            json={"preset_name": "top_txns", "page_size": 5},
        )
        assert r_preset.status_code == 200
        assert r_preset.headers["Deprecation"] == "true"
        assert r_preset.headers["Sunset"] == "Sat, 01 Nov 2027 00:00:00 GMT"
        rows = r_preset.json()["rows"]
        assert rows and all(r["department"] == "finance" and r["region"] == "NA" for r in rows)
        assert [r["amount"] for r in rows] == sorted((r["amount"] for r in rows), reverse=True)


def test_pk_record_lookup_and_aggregate_guards(dev_settings: Settings, redis_client: InMemoryRedisClient) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        # 1. PK lookup happy path + missing -> 404
        pk_ok = client.get(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/records/TXN-00001?columns=transaction_id,region,amount",
            headers=_FINANCE,
        )
        assert pk_ok.status_code == 200
        assert pk_ok.json()["record"]["transaction_id"] == "TXN-00001"
        assert (
            client.get(
                "/api/v1/tables/prod_catalog/finance/gl_transactions/records/TXN-99999",
                headers=_FINANCE,
            ).status_code
            == 404
        )

        # 2. Aggregate query happy path + disabled dataset -> 403
        agg_ok = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/aggregate",
            headers=_FINANCE,
            json={
                "group_by": ["department"],
                "metrics": [
                    {"op": "count", "alias": "row_cnt"},
                    {"op": "sum", "column": "amount", "alias": "total_amt"},
                ],
                "limit": 10,
            },
        )
        assert agg_ok.status_code == 200
        assert agg_ok.json()["row_count"] >= 1
        assert "total_amt" in agg_ok.json()["rows"][0]

        # customer_accounts has allow_pk_lookup=False and allow_aggregates=False by default -> 403
        assert (
            client.post(
                "/api/v1/tables/prod_catalog/finance/customer_accounts/aggregate",
                headers=_FINANCE,
                json={"group_by": ["region"], "metrics": [{"op": "count"}]},
            ).status_code
            == 403
        )

        # Even if enabled on customer_accounts, grouping/summing a UC masked column (ssn) is blocked (403)
        assert (
            client.put(
                "/api/v1/admin/datasets/prod_catalog.finance.customer_accounts",
                headers=_STEWARD,
                json={"allow_aggregates": True},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/tables/prod_catalog/finance/customer_accounts/aggregate",
                headers=_FINANCE,
                json={"group_by": ["ssn"], "metrics": [{"op": "count"}]},
            ).status_code
            == 403
        )


def test_preflight_validates_curation_and_dq_gate(dev_settings: Settings, redis_client: InMemoryRedisClient) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        assert (
            client.put(
                "/api/v1/admin/datasets/prod_catalog.finance.gl_transactions",
                headers=_STEWARD,
                json={"require_dq_pass": True},
            ).status_code
            == 200
        )
        r_fail = client.post(
            "/api/v1/admin/datasets/prod_catalog.finance.gl_transactions/preflight",
            headers=_STEWARD,
            json={"dry_run": False, "dq_status": "FAIL"},
        )
        assert r_fail.status_code == 200
        checks = {c["name"]: c for c in r_fail.json()["checks"]}
        assert checks["curation_rules"]["status"] == "fail"


def test_self_service_publication_request_creates_pending_draft(
    dev_settings: Settings, redis_client: InMemoryRedisClient
) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        # 1. Duplicate against existing dataset returns 409
        dup = client.post(
            "/api/v1/tables/publication-requests",
            headers=_FINANCE,
            json={
                "catalog": "prod_catalog",
                "schema": "finance",
                "table": "gl_transactions",
                "justification": "Need API access for finance dashboards",
            },
        )
        assert dup.status_code == 409

        # 2. Valid request creates pending draft (never auto-approved) and audits it
        ok = client.post(
            "/api/v1/tables/publication-requests",
            headers=_FINANCE,
            json={
                "catalog": "prod_catalog",
                "schema": "finance",
                "table": "budget_forecasts",
                "justification": "Publish quarterly forecast metrics for self-service consumers",
                "requested_columns": ["forecast_id", "amount"],
            },
        )
        assert ok.status_code == 201
        body = ok.json()
        assert body["dataset_id"] == "prod_catalog.finance.budget_forecasts"
        assert body["approval_status"] == "pending"

        saved = app.state.store.get_dataset_policy("prod_catalog.finance.budget_forecasts")
        assert saved is not None
        assert saved["approval_status"] == "pending"
        assert saved["allowed_columns"] == ["forecast_id", "amount"]
        # Pending draft must NOT appear in GET /api/v1/tables until Steward approves
        listed = client.get("/api/v1/tables", headers=_FINANCE).json()
        assert all(item["dataset_id"] != "prod_catalog.finance.budget_forecasts" for item in listed)
