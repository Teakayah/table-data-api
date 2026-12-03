"""Tests for Scoped Admin RBAC, environment guard, idempotency, audit correlation, and K8s/Helm validation."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import jsonschema
import pytest
import yaml
from fastapi.testclient import TestClient
from jsonschema import ValidationError

ROOT = Path(__file__).resolve().parent.parent


def test_admin_rbac_matrix(client: TestClient) -> None:
    # Data callers are forbidden from all admin endpoints
    for tok in ("mock-human-finance", "mock-workload-etl"):
        assert client.get("/api/v1/admin/status", headers={"Authorization": f"Bearer {tok}"}).status_code == 403
        assert client.get("/api/v1/admin/audit", headers={"Authorization": f"Bearer {tok}"}).status_code == 403

    # operations_viewer: allowed on reads, forbidden on all writes
    r_status = client.get("/api/v1/admin/status", headers={"Authorization": "Bearer mock-ops-viewer"})
    assert r_status.status_code == 200
    status_body = r_status.json()
    assert status_body["service"] == "table-data-api"
    assert status_body["environment"] == "development"
    assert status_body["status"] == "healthy"
    assert status_body["diagnostics_url"] == "/health/ready"

    assert (
        client.post(
            "/api/v1/admin/datasets",
            headers={"Authorization": "Bearer mock-ops-viewer", "X-Target-Environment": "development"},
            json={
                "catalog_name": "prod_catalog",
                "schema_name": "finance",
                "table_name": "new_table",
                "allowed_columns": ["id"],
            },
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/admin/exports/exp-missing/cancel",
            headers={"Authorization": "Bearer mock-ops-viewer", "X-Target-Environment": "development"},
        ).status_code
        == 403
    )

    # service_operator: allowed on export cancel, forbidden on dataset/workload/quota writes
    r_create = client.post(
        "/api/v1/exports",
        headers={"Authorization": "Bearer mock-human-finance"},
        json={"catalog": "prod_catalog", "schema": "finance", "table": "gl_transactions", "format": "jsonl"},
    )
    job_id = r_create.json()["job_id"]

    r_op_cancel = client.post(
        f"/api/v1/admin/exports/{job_id}/cancel",
        headers={"Authorization": "Bearer mock-service-operator", "X-Target-Environment": "development"},
    )
    assert r_op_cancel.status_code == 200
    assert r_op_cancel.json()["status"] == "cancelled"

    assert (
        client.put(
            "/api/v1/admin/quotas",
            headers={"Authorization": "Bearer mock-service-operator", "X-Target-Environment": "development"},
            json={"max_concurrent_queries": 10},
        ).status_code
        == 403
    )

    # access_approver / api_steward: allowed on datasets/workloads/quotas, forbidden on export cancel
    assert (
        client.post(
            f"/api/v1/admin/exports/{job_id}/cancel",
            headers={"Authorization": "Bearer mock-access-approver", "X-Target-Environment": "development"},
        ).status_code
        == 403
    )
    r_ds = client.post(
        "/api/v1/admin/datasets",
        headers={"Authorization": "Bearer mock-access-approver", "X-Target-Environment": "development"},
        json={
            "catalog_name": "prod_catalog",
            "schema_name": "sales",
            "table_name": "orders",
            "classification": "internal",
            "allowed_columns": ["order_id", "total"],
            "approval_status": "approved",
        },
    )
    assert r_ds.status_code == 201

    # admin: superset of all roles
    r_wl = client.post(
        "/api/v1/admin/workloads",
        headers={"Authorization": "Bearer mock-admin", "X-Target-Environment": "development"},
        json={
            "name": "reporting-daemon",
            "entra_app_id": "app-reporting-002",
            "uc_principal": "reporting_sp",
            "allowed_datasets": ["prod_catalog.sales.orders"],
        },
    )
    assert r_wl.status_code == 201
    wl_id = r_wl.json()["workload_id"]
    assert (
        client.delete(
            f"/api/v1/admin/workloads/{wl_id}",
            headers={"Authorization": "Bearer mock-admin", "X-Target-Environment": "development"},
        ).status_code
        == 200
    )


def test_environment_guard_idempotency_and_audit_correlation(client: TestClient) -> None:
    # Missing X-Target-Environment on mutating admin action -> 409 Conflict (platform_core.admin)
    r_missing = client.put(
        "/api/v1/admin/quotas",
        headers={"Authorization": "Bearer mock-api-steward"},
        json={"max_concurrent_queries": 6},
    )
    assert r_missing.status_code == 409

    # Wrong X-Target-Environment -> 409 Conflict
    r_wrong = client.put(
        "/api/v1/admin/quotas",
        headers={"Authorization": "Bearer mock-api-steward", "X-Target-Environment": "production"},
        json={"max_concurrent_queries": 6},
    )
    assert r_wrong.status_code == 409

    # Correlation ID propagation + Idempotency-Key replay
    cid = "corr-admin-test-12345"
    r_ok = client.put(
        "/api/v1/admin/quotas",
        headers={
            "Authorization": "Bearer mock-api-steward",
            "X-Target-Environment": "development",
            "X-Correlation-ID": cid,
            "Idempotency-Key": "quota-key-1",
        },
        json={"max_concurrent_queries": 7},
    )
    assert r_ok.status_code == 200
    assert r_ok.headers["X-Correlation-ID"] == cid
    assert r_ok.json()["max_concurrent_queries"] == 7

    r_replay = client.put(
        "/api/v1/admin/quotas",
        headers={
            "Authorization": "Bearer mock-api-steward",
            "X-Target-Environment": "development",
            "X-Correlation-ID": cid,
            "Idempotency-Key": "quota-key-1",
        },
        json={"max_concurrent_queries": 7},
    )
    assert r_replay.status_code == 200
    assert r_replay.headers.get("X-Idempotency-Replayed") == "true"

    # Query audit log by correlation_id (ensure zero secrets/tokens/row values)
    r_audit = client.get(
        f"/api/v1/admin/audit?correlation_id={cid}",
        headers={"Authorization": "Bearer mock-ops-viewer"},
    )
    assert r_audit.status_code == 200
    events = r_audit.json()
    assert len(events) == 1  # idempotent replay did NOT double-execute
    assert events[0]["correlation_id"] == cid
    assert events[0]["action"] == "admin.quotas.update"
    assert events[0]["actor_role"] == "api_steward"
    assert "mock-api-steward" not in json.dumps(events)


def test_k8s_and_helm_manifests_validation() -> None:
    # Duplicate k8s/ directory must be deleted
    assert not (ROOT / "k8s").exists()

    # Validate Helm wrapper Chart.yaml depends on platform-app
    chart_meta = yaml.safe_load((ROOT / "charts" / "table-data-api" / "Chart.yaml").read_text(encoding="utf-8"))
    deps = {d["name"]: d for d in chart_meta.get("dependencies", [])}
    assert "platform-app" in deps

    # Validate Helm values against strict values.schema.json
    schema = json.loads((ROOT / "charts" / "table-data-api" / "values.schema.json").read_text(encoding="utf-8"))
    values = yaml.safe_load((ROOT / "charts" / "table-data-api" / "values.yaml").read_text(encoding="utf-8"))
    jsonschema.validate(values, schema)

    app_vals = values["platform-app"]
    assert app_vals["hpa"]["enabled"] is True
    assert values["exportWorker"]["hpa"]["enabled"] is True
    assert app_vals["networkPolicy"]["enabled"] is True
    assert app_vals["redis"]["tls"]["enabled"] is True
    assert app_vals["redis"]["auth"]["enabled"] is True
    assert app_vals["redis"]["persistence"]["appendonly"] is True
    assert app_vals["syncWorker"]["replicas"] == 1

    assert app_vals["auth"]["tenantId"] == ""
    assert app_vals["auth"]["clientId"] == ""
    assert app_vals["config"]["REQUIRE_MFA_AMR"] == "true"

    # Negative schema checks: mock auth in prod, root user, envFrom, syncWorker != 1, Redis AOF off, placeholder IDs, MFA off in prod
    bad_placeholder = copy.deepcopy(values)
    bad_placeholder["platform-app"]["auth"]["tenantId"] = "00000000-0000-0000-0000-000000000000"
    with pytest.raises(ValidationError):
        jsonschema.validate(bad_placeholder, schema)

    bad_mfa = copy.deepcopy(values)
    bad_mfa["platform-app"]["config"]["REQUIRE_MFA_AMR"] = "false"
    with pytest.raises(ValidationError):
        jsonschema.validate(bad_mfa, schema)

    bad_mock = copy.deepcopy(values)
    bad_mock["platform-app"]["environment"] = "production"
    bad_mock["platform-app"]["auth"]["enableMockAuth"] = True
    with pytest.raises(ValidationError):
        jsonschema.validate(bad_mock, schema)

    bad_root = copy.deepcopy(values)
    bad_root["platform-app"]["securityContext"]["runAsNonRoot"] = False
    with pytest.raises(ValidationError):
        jsonschema.validate(bad_root, schema)

    bad_env_from = copy.deepcopy(values)
    bad_env_from["platform-app"]["envFrom"] = [{"secretRef": {"name": "all"}}]
    with pytest.raises(ValidationError):
        jsonschema.validate(bad_env_from, schema)

    bad_sync = copy.deepcopy(values)
    bad_sync["platform-app"]["syncWorker"]["replicas"] = 2
    with pytest.raises(ValidationError):
        jsonschema.validate(bad_sync, schema)

    bad_redis = copy.deepcopy(values)
    bad_redis["platform-app"]["redis"]["persistence"]["appendonly"] = False
    with pytest.raises(ValidationError):
        jsonschema.validate(bad_redis, schema)

    # A single-node development rehearsal can share an RWO export volume.
    development = copy.deepcopy(values)
    development["platform-app"]["environment"] = "development"
    development["exportsPersistence"]["accessMode"] = "ReadWriteOnce"
    jsonschema.validate(development, schema)
    for environment in ("staging", "production"):
        development["platform-app"]["environment"] = environment
        with pytest.raises(ValidationError, match="ReadWriteMany"):
            jsonschema.validate(development, schema)

    # Validate thin wrapper template references platform-app for API, export worker, and sync-worker
    platform_tpl = (ROOT / "charts" / "table-data-api" / "templates" / "platform.yaml").read_text(encoding="utf-8")
    assert 'platform-app.deployment' in platform_tpl
    assert 'platform-app.hpa' in platform_tpl
    assert '"component" "api"' in platform_tpl
    assert '"component" "worker"' in platform_tpl
    assert '"component" "sync-worker"' in platform_tpl
    assert "--sync-forever" in platform_tpl
    assert "--sync-once" not in platform_tpl
    assert "exports-volume" in platform_tpl
    assert app_vals["config"]["EXPORT_DIR"] == "/var/data/exports"
    assert values["exportsPersistence"]["accessMode"] == "ReadWriteMany"
    assert values["exportsPersistence"]["mountPath"] == "/var/data/exports"

    # Validate CI & CD workflows reference data-platform-common reusable workflows and preserve OpenAPI compat
    ci_yaml = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    assert "reusable-python-ci.yml" in ci_yaml["jobs"]["python-ci"]["uses"]
    assert ci_yaml["jobs"]["python-ci"]["with"]["check-openapi"] is True

    cd_yaml = yaml.safe_load((ROOT / ".github" / "workflows" / "cd.yml").read_text(encoding="utf-8"))
    assert "reusable-helm-cd.yml" in cd_yaml["jobs"]["release"]["uses"]
    assert cd_yaml["jobs"]["release"]["with"]["values-prefix"] == "platform-app."


def test_health_endpoints_and_security_headers(client: TestClient) -> None:
    r_live = client.get("/health/live")
    assert r_live.status_code == 200
    assert r_live.json()["status"] == "ok"
    assert r_live.headers["X-Content-Type-Options"] == "nosniff"
    assert r_live.headers["X-Frame-Options"] == "DENY"
    assert r_live.headers["Cache-Control"] == "no-store"
    assert "Content-Security-Policy" in r_live.headers

    r_ready = client.get("/health/ready")
    assert r_ready.status_code == 200
    assert r_ready.json()["status"] == "ready"
    assert r_ready.json()["store_ok"] is True

    r_tables = client.get("/api/v1/tables", headers={"Authorization": "Bearer mock-human-finance"})
    assert r_tables.status_code == 200
    assert r_tables.headers["Cache-Control"] == "no-store"


def test_admin_put_datasets_workloads_and_cancel_idempotency(client: TestClient) -> None:
    headers = {"Authorization": "Bearer mock-api-steward", "X-Target-Environment": "development"}

    # 1. PUT /api/v1/admin/datasets (body upsert + idempotency replay + conflict)
    ds_body = {
        "catalog_name": "prod_catalog",
        "schema_name": "analytics",
        "table_name": "kpis",
        "classification": "internal",
        "allowed_columns": ["kpi_id", "val"],
        "approval_status": "pending",
    }
    r_put_ds = client.put(
        "/api/v1/admin/datasets",
        headers={**headers, "Idempotency-Key": "put-ds-1"},
        json=ds_body,
    )
    assert r_put_ds.status_code == 200
    assert r_put_ds.json()["dataset_id"] == "prod_catalog.analytics.kpis"

    r_put_ds_replay = client.put(
        "/api/v1/admin/datasets",
        headers={**headers, "Idempotency-Key": "put-ds-1"},
        json=ds_body,
    )
    assert r_put_ds_replay.status_code == 200
    assert r_put_ds_replay.headers.get("X-Idempotency-Replayed") == "true"

    assert (
        client.put(
            "/api/v1/admin/datasets",
            headers={**headers, "Idempotency-Key": "put-ds-1"},
            json={**ds_body, "classification": "restricted"},
        ).status_code
        == 409
    )

    # 2. PUT /api/v1/admin/datasets/{dataset_id} (update + 404 on missing)
    r_upd_ds = client.put(
        "/api/v1/admin/datasets/prod_catalog.analytics.kpis",
        headers=headers,
        json={"approval_status": "approved"},
    )
    assert r_upd_ds.status_code == 200
    assert r_upd_ds.json()["approval_status"] == "approved"

    assert (
        client.put(
            "/api/v1/admin/datasets/prod_catalog.analytics.missing",
            headers=headers,
            json={"approval_status": "approved"},
        ).status_code
        == 404
    )

    # 3. PUT /api/v1/admin/workloads (upsert by body + 404 when missing required create fields)
    r_put_wl = client.put(
        "/api/v1/admin/workloads",
        headers={**headers, "Idempotency-Key": "put-wl-1"},
        json={
            "entra_app_id": "app-analytics-1",
            "uc_principal": "analytics_sp",
            "allowed_datasets": ["prod_catalog.analytics.kpis"],
        },
    )
    assert r_put_wl.status_code == 200
    wl_id = r_put_wl.json()["workload_id"]

    r_put_wl_replay = client.put(
        "/api/v1/admin/workloads",
        headers={**headers, "Idempotency-Key": "put-wl-1"},
        json={
            "entra_app_id": "app-analytics-1",
            "uc_principal": "analytics_sp",
            "allowed_datasets": ["prod_catalog.analytics.kpis"],
        },
    )
    assert r_put_wl_replay.headers.get("X-Idempotency-Replayed") == "true"

    assert (
        client.put(
            "/api/v1/admin/workloads",
            headers=headers,
            json={"workload_id": "wl-missing"},
        ).status_code
        == 404
    )

    # 4. PUT /api/v1/admin/workloads/{workload_id} (path update + 404 on missing)
    r_upd_wl = client.put(
        f"/api/v1/admin/workloads/{wl_id}",
        headers=headers,
        json={"status": "revoked"},
    )
    assert r_upd_wl.status_code == 200
    assert r_upd_wl.json()["status"] == "revoked"

    assert (
        client.put(
            "/api/v1/admin/workloads/wl-missing",
            headers=headers,
            json={"status": "revoked"},
        ).status_code
        == 404
    )

    # 5. POST /api/v1/admin/exports/{job_id}/cancel idempotent replay
    r_exp = client.post(
        "/api/v1/exports",
        headers={"Authorization": "Bearer mock-human-finance"},
        json={"catalog": "prod_catalog", "schema": "finance", "table": "gl_transactions", "format": "jsonl"},
    )
    assert r_exp.status_code == 202
    job_id = r_exp.json()["job_id"]

    op_headers = {"Authorization": "Bearer mock-service-operator", "X-Target-Environment": "development"}
    r_c1 = client.post(
        f"/api/v1/admin/exports/{job_id}/cancel",
        headers={**op_headers, "Idempotency-Key": "cancel-idem-1"},
    )
    assert r_c1.status_code == 200
    assert r_c1.json()["status"] == "cancelled"

    r_c2 = client.post(
        f"/api/v1/admin/exports/{job_id}/cancel",
        headers={**op_headers, "Idempotency-Key": "cancel-idem-1"},
    )
    assert r_c2.status_code == 200
    assert r_c2.headers.get("X-Idempotency-Replayed") == "true"

    # 6. PUT /api/v1/admin/grants atomic idempotency in development+synthetic
    grant_body = {
        "principal": "finance_analysts",
        "dataset_id": "prod_catalog.analytics.kpis",
        "status": "active",
    }
    r_g1 = client.put(
        "/api/v1/admin/grants",
        headers={**headers, "Idempotency-Key": "grant-idem-1"},
        json=grant_body,
    )
    assert r_g1.status_code == 200
    r_g2 = client.put(
        "/api/v1/admin/grants",
        headers={**headers, "Idempotency-Key": "grant-idem-1"},
        json=grant_body,
    )
    assert r_g2.status_code == 200
    assert r_g2.headers.get("X-Idempotency-Replayed") == "true"
    assert (
        client.put(
            "/api/v1/admin/grants",
            headers={**headers, "Idempotency-Key": "grant-idem-1"},
            json={**grant_body, "status": "revoked"},
        ).status_code
        == 409
    )


def test_admin_grants_fail_closed_outside_dev_synthetic(tmp_db_and_exports: tuple[str, str]) -> None:
    from platform_core.redis_client import InMemoryRedisClient
    from src.config import Settings
    from src.main import create_app

    snapshot_path, export_dir = tmp_db_and_exports
    payload = {
        "principal": "finance_analysts",
        "dataset_id": "prod_catalog.finance.gl_transactions",
        "status": "revoked",
    }

    # 1. Staging environment -> 403 Forbidden (using dev-like mock override disallowed, so test databricks in dev + staging with mocked validator)
    dbx_dev = Settings(
        environment="development",
        enable_mock_auth=True,
        warehouse_backend="databricks",
        databricks_host="https://adb-12345.azuredatabricks.net",
        databricks_warehouse_id="wh-001",
        snapshot_path=snapshot_path,
        export_dir=export_dir,
    )
    with TestClient(create_app(settings=dbx_dev, redis_client=InMemoryRedisClient())) as c_dbx:
        r_dbx = c_dbx.put(
            "/api/v1/admin/grants",
            headers={"Authorization": "Bearer mock-api-steward", "X-Target-Environment": "development"},
            json=payload,
        )
        assert r_dbx.status_code == 403

    # 2. Non-development environment (staging) -> 403 Forbidden
    import time
    import httpx
    from platform_core.auth import EntraJWTValidator
    from tests.test_auth_and_security import _generate_rsa_jwk, _sign_jwt

    tenant_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    audience = "api://table-data-api"
    priv, jwk = _generate_rsa_jwk("grant-kid")
    validator = EntraJWTValidator(
        tenant_id=tenant_id,
        allowed_audiences=(audience,),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(lambda _: httpx.Response(200, json={"keys": [jwk]}))),
    )
    staging_cfg = Settings(
        environment="staging",
        enable_mock_auth=False,
        tenant_id=tenant_id,
        api_audience=audience,
        warehouse_backend="synthetic",
        snapshot_path=snapshot_path,
        export_dir=export_dir,
        cursor_signing_secret="staging-secret-0123456789abcdef",
    )
    tok = _sign_jwt(
        priv,
        "grant-kid",
        {
            "iss": f"https://login.microsoftonline.com/{tenant_id}/v2.0",
            "aud": audience,
            "tid": tenant_id,
            "oid": "oid-steward",
            "sub": "sub-steward",
            "scp": "TableData.Admin",
            "roles": ["api_steward"],
            "exp": int(time.time()) + 300,
        },
    )
    with TestClient(create_app(settings=staging_cfg, redis_client=InMemoryRedisClient(), token_validator=validator)) as c_stg:
        r_stg = c_stg.put(
            "/api/v1/admin/grants",
            headers={"Authorization": f"Bearer {tok}", "X-Target-Environment": "staging"},
            json=payload,
        )
        assert r_stg.status_code == 403

