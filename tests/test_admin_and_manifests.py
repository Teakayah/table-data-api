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

    # Negative schema checks: mock auth in prod, root user, envFrom, syncWorker != 1, Redis AOF off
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

    # Validate thin wrapper template references platform-app for API, export worker, and sync-worker
    platform_tpl = (ROOT / "charts" / "table-data-api" / "templates" / "platform.yaml").read_text(encoding="utf-8")
    assert 'platform-app.deployment' in platform_tpl
    assert 'platform-app.hpa' in platform_tpl
    assert '"component" "api"' in platform_tpl
    assert '"component" "worker"' in platform_tpl
    assert '"component" "sync-worker"' in platform_tpl

    # Validate CI & CD workflows reference data-platform-common reusable workflows and preserve OpenAPI compat
    ci_yaml = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    assert "reusable-python-ci.yml" in ci_yaml["jobs"]["python-ci"]["uses"]
    openapi_steps = ci_yaml["jobs"]["openapi-and-helm"]["steps"]
    runs = "\n".join(s.get("run", "") for s in openapi_steps)
    assert "check_openapi_compat.py" in runs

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

