"""Phase 4 tests: preflight verification, Entra permission drift sync, and APIM publish gate."""

from __future__ import annotations

from dataclasses import replace
from unittest.mock import AsyncMock

import httpx
from fastapi.testclient import TestClient
from platform_core.redis_client import InMemoryRedisClient

from scripts.apim_publish_check import run_checks as run_apim_publish_checks
from src.auth import CallerIdentity
from src.config import Settings
from src.main import create_app

_STEWARD_HDRS = {"Authorization": "Bearer mock-api-steward", "X-Target-Environment": "development"}


def test_preflight_pass_warn_and_fail_scenarios(dev_settings: Settings, redis_client: InMemoryRedisClient) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        # 1. Seeded gl_transactions dataset -> passes preflight with dry-run
        res = client.post(
            "/api/v1/admin/datasets/prod_catalog.finance.gl_transactions/preflight",
            headers=_STEWARD_HDRS,
            json={"dry_run": True},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["overall_status"] == "pass"
        assert body["ready_to_serve"] is True
        checks = {c["name"]: c for c in body["checks"]}
        assert checks["policy_approval"]["status"] == "pass"
        assert checks["table_and_columns"]["status"] == "pass"
        assert checks["entra_permissions"]["status"] == "pass"
        assert checks["dry_run_query"]["status"] == "pass"
        assert "1 sample row" in checks["dry_run_query"]["detail"]

        # 2. Drift check against catalog principals -> warns without blocking ready_to_serve
        res_drift = client.post(
            "/api/v1/admin/datasets/prod_catalog.finance.gl_transactions/preflight",
            headers=_STEWARD_HDRS,
            json={"dry_run": False, "catalog_select_principals": ["finance_analysts", "cfo_reviewers"]},
        )
        assert res_drift.status_code == 200
        drift_body = res_drift.json()
        assert drift_body["overall_status"] == "warn"
        drift_checks = {c["name"]: c for c in drift_body["checks"]}
        assert drift_checks["entra_permissions"]["status"] == "warn"
        assert drift_checks["dry_run_query"]["status"] == "skip"

        # 3. Missing column + empty Entra groups + bad warmup column -> fail
        assert client.post(
            "/api/v1/admin/datasets",
            headers=_STEWARD_HDRS,
            json={
                "catalog_name": "prod_catalog",
                "schema_name": "finance",
                "table_name": "customer_accounts",
                "classification": "restricted",
                "allowed_columns": ["customer_id", "nonexistent_col"],
                "approval_status": "approved",
                "allowed_entra_groups": [],
                "warmup_enabled": True,
                "warmup_queries": [{"name": "bad", "columns": ["secret_col"], "page_size": 10}],
            },
        ).status_code == 201
        res_fail = client.post(
            "/api/v1/admin/datasets/prod_catalog.finance.customer_accounts/preflight",
            headers=_STEWARD_HDRS,
            json={"dry_run": True},
        )
        assert res_fail.status_code == 200
        fail_body = res_fail.json()
        assert fail_body["overall_status"] == "fail"
        assert fail_body["ready_to_serve"] is False
        fail_checks = {c["name"]: c for c in fail_body["checks"]}
        assert fail_checks["table_and_columns"]["status"] == "fail"
        assert fail_checks["entra_permissions"]["status"] == "fail"
        assert fail_checks["cache_and_warmup"]["status"] == "fail"
        assert fail_checks["dry_run_query"]["status"] == "fail"


def test_preflight_warns_on_rls_warmup_and_enforces_rbac(
    dev_settings: Settings, redis_client: InMemoryRedisClient
) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        assert client.post(
            "/api/v1/admin/datasets/prod_catalog.research.clinical_trials/preflight",
            headers={"Authorization": "Bearer mock-ops-viewer"},
            json={"dry_run": False},
        ).status_code == 403

        # clinical_trials has active RLS synthetic grants; enabling warmup + group_shared triggers warn
        assert client.put(
            "/api/v1/admin/datasets/prod_catalog.research.clinical_trials",
            headers=_STEWARD_HDRS,
            json={"warmup_enabled": True, "cache_scope": "group_shared"},
        ).status_code == 200
        res = client.post(
            "/api/v1/admin/datasets/prod_catalog.research.clinical_trials/preflight",
            headers=_STEWARD_HDRS,
            json={"dry_run": True},
        )
        assert res.status_code == 200
        checks = {c["name"]: c for c in res.json()["checks"]}
        assert checks["cache_and_warmup"]["status"] == "warn"
        assert "RLS/masking" in checks["cache_and_warmup"]["detail"]


def test_sync_permissions_updates_sync_prunes_subset_and_invalidates_cache(
    dev_settings: Settings, redis_client: InMemoryRedisClient
) -> None:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as client:
        # 1. Warm / cache query first for gl_transactions
        assert client.put(
            "/api/v1/admin/datasets/prod_catalog.finance.gl_transactions",
            headers=_STEWARD_HDRS,
            json={
                "permission_mode": "catalog_sync",
                "allowed_entra_groups": ["finance_analysts", "admin_principals"],
                "cache_enabled": True,
                "cache_scope": "group_shared",
            },
        ).status_code == 200
        q1 = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"columns": ["transaction_id", "amount"], "page_size": 5},
        )
        assert q1.status_code == 200 and q1.headers["X-Cache"] == "MISS"
        q2 = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"columns": ["transaction_id", "amount"], "page_size": 5},
        )
        assert q2.status_code == 200 and q2.headers["X-Cache"] == "HIT"

        # 2. Create a catalog_subset dataset whose stale group should be pruned
        assert client.post(
            "/api/v1/admin/datasets",
            headers=_STEWARD_HDRS,
            json={
                "catalog_name": "prod_catalog",
                "schema_name": "hr",
                "table_name": "employee_roster",
                "classification": "restricted",
                "allowed_columns": ["employee_id", "department"],
                "approval_status": "approved",
                "permission_mode": "catalog_subset",
                "allowed_entra_groups": ["hr_analysts", "stale_group"],
            },
        ).status_code == 201

        # 3. Dry run first -> reports changes without mutating policy or cache
        dry_res = client.post(
            "/api/v1/admin/datasets/sync-permissions",
            headers=_STEWARD_HDRS,
            json={
                "dry_run": True,
                "permissions_by_dataset": {
                    "prod_catalog.finance.gl_transactions": ["finance_analysts", "finance_controllers"],
                    "prod_catalog.hr.employee_roster": ["hr_analysts", "hr_directors"],
                },
            },
        )
        assert dry_res.status_code == 200
        dry_body = dry_res.json()
        assert dry_body["dry_run"] is True
        assert dry_body["datasets_changed"] == 2
        q_still_hit = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"columns": ["transaction_id", "amount"], "page_size": 5},
        )
        assert q_still_hit.headers["X-Cache"] == "HIT"

        # 4. Real sync -> updates catalog_sync, prunes catalog_subset (does NOT auto-add hr_directors), bumps epoch
        sync_res = client.post(
            "/api/v1/admin/datasets/sync-permissions",
            headers={**_STEWARD_HDRS, "Idempotency-Key": "sync-perm-1"},
            json={
                "permissions_by_dataset": {
                    "prod_catalog.finance.gl_transactions": ["finance_analysts", "finance_controllers"],
                    "prod_catalog.hr.employee_roster": ["hr_analysts", "hr_directors"],
                },
            },
        )
        assert sync_res.status_code == 200
        sync_body = sync_res.json()
        assert sync_body["datasets_changed"] == 2
        by_ds = {r["dataset_id"]: r for r in sync_body["results"]}
        assert by_ds["prod_catalog.finance.gl_transactions"]["current_groups"] == [
            "finance_analysts",
            "finance_controllers",
        ]
        assert by_ds["prod_catalog.finance.gl_transactions"]["invalidated_cache"] is True
        assert by_ds["prod_catalog.hr.employee_roster"]["current_groups"] == ["hr_analysts"]
        assert by_ds["prod_catalog.hr.employee_roster"]["removed"] == ["stale_group"]

        # Cached query must now MISS because epoch bumped on permission change
        q_after = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"columns": ["transaction_id", "amount"], "page_size": 5},
        )
        assert q_after.status_code == 200 and q_after.headers["X-Cache"] == "MISS"


def test_sync_permissions_fetches_from_configured_dictionary_url(
    dev_settings: Settings, redis_client: InMemoryRedisClient, monkeypatch
) -> None:
    requested_urls: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))
        return httpx.Response(200, json={"select_principals": ["finance_analysts"]})

    monkeypatch.setattr(
        "src.routers.management_preflight.create_async_client",
        lambda **_kw: httpx.AsyncClient(transport=httpx.MockTransport(_handler)),
    )
    cfg = replace(dev_settings, data_dictionary_url="http://dict.local:8000")
    app = create_app(settings=cfg, redis_client=redis_client)
    with TestClient(app) as client:
        res = client.post(
            "/api/v1/admin/datasets/sync-permissions",
            headers=_STEWARD_HDRS,
            json={"dataset_ids": ["prod_catalog.finance.gl_transactions"]},
        )
        assert res.status_code == 200
        assert requested_urls == [
            "http://dict.local:8000/api/v1/admin/catalog/tables/prod_catalog/finance/gl_transactions/permissions"
        ]
        assert res.json()["datasets_changed"] == 1


def test_apim_publish_check_script_passes() -> None:
    assert run_apim_publish_checks() == []


def test_live_sync_uses_dictionary_audience_and_checks_all_sources_before_writing(dev_settings, redis_client, monkeypatch):
    settings = replace(
        dev_settings, data_dictionary_url="https://dictionary.example.test", data_dictionary_scope="api://dictionary/Dictionary.Access",
    )
    app = create_app(settings=settings, redis_client=redis_client)
    principal = CallerIdentity(
        caller_type="admin", oid="reviewer", sub="reviewer", email="reviewer@example.test",
        name="Reviewer", tenant_id=settings.tenant_id, admin_roles=("api_steward",),
        scopes=("TableData.Admin",), raw_token="table-api-token",
    )
    monkeypatch.setattr(app.state.authenticator, "authenticate", AsyncMock(return_value=principal))
    exchange = AsyncMock(return_value={"access_token": "dictionary-scoped-token"})
    monkeypatch.setattr(app.state.authenticator.token_validator, "exchange_obo_token", exchange)
    first = "prod_catalog.finance.gl_transactions"
    second = "prod_catalog.hr.employee_roster"
    old_policy = app.state.store.get_dataset_policy(first)
    app.state.store.upsert_dataset_policy({
        **old_policy, "dataset_id": second, "schema_name": "hr", "table_name": "employee_roster",
    })
    invalid = True

    def catalog(request):
        assert request.headers["Authorization"] == "Bearer dictionary-scoped-token"
        if invalid and "/hr/" in request.url.path:
            return httpx.Response(200, json={})
        return httpx.Response(200, json={"select_principals": ["verified_group"]})

    monkeypatch.setattr(
        "src.routers.management_preflight.create_async_client",
        lambda **kwargs: httpx.AsyncClient(transport=httpx.MockTransport(catalog)),
    )
    with TestClient(app) as client:
        path = "/api/v1/admin/datasets/sync-permissions"
        rejected = client.post(path, headers=_STEWARD_HDRS, json={"permissions_by_dataset": {first: ["unverified"]}})
        assert rejected.status_code == 400
        failed = client.post(path, headers=_STEWARD_HDRS, json={"dataset_ids": [first, second]})
        assert failed.status_code == 502
        assert app.state.store.get_dataset_policy(first) == old_policy
        invalid = False
        synced = client.post(path, headers=_STEWARD_HDRS, json={"dataset_ids": [first, second]})
        assert synced.status_code == 200
        assert synced.json()["datasets_changed"] == 2
    assert app.state.store.get_dataset_policy(first)["allowed_entra_groups"] == ["verified_group"]
    assert exchange.await_count == 2
    exchange.assert_awaited_with("table-api-token", [settings.data_dictionary_scope])
