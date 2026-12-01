"""Tests for OpenAPI v1 contract compatibility, Swagger PKCE, and developer onboarding."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from fastapi.testclient import TestClient

from scripts.check_openapi_compat import check_compatibility
from scripts.export_openapi import build_openapi_schema

ROOT = Path(__file__).resolve().parent.parent


def test_openapi_snapshot_matches_live_schema(client: TestClient) -> None:
    baseline = json.loads((ROOT / "openapi" / "v1.json").read_text(encoding="utf-8"))
    live = client.get("/openapi.json").json()
    assert check_compatibility(baseline, live) == []
    assert check_compatibility(baseline, build_openapi_schema()) == []


def test_openapi_compat_detects_breaking_changes() -> None:
    baseline = json.loads((ROOT / "openapi" / "v1.json").read_text(encoding="utf-8"))

    # 1. Removed path
    removed_path = copy.deepcopy(baseline)
    removed_path["paths"].pop("/api/v1/exports")
    errs = check_compatibility(baseline, removed_path)
    assert any("Removed path: /api/v1/exports" in e for e in errs)

    # 2. Newly required request field
    added_req = copy.deepcopy(baseline)
    added_req["components"]["schemas"]["ExportCreateRequest"]["required"].append("new_mandatory_field")
    errs_req = check_compatibility(baseline, added_req)
    assert any("Added required request fields" in e for e in errs_req)

    # 3. Removed response field + type change
    changed_resp = copy.deepcopy(baseline)
    props = changed_resp["components"]["schemas"]["ServiceStatusResponse"]["properties"]
    props.pop("diagnostics_url")
    props["version"]["type"] = "integer"
    errs_resp = check_compatibility(baseline, changed_resp)
    assert any("Removed response field 'diagnostics_url'" in e for e in errs_resp)
    assert any("Incompatible response field type change for 'version'" in e for e in errs_resp)


def test_swagger_ui_and_developer_onboarding(client: TestClient) -> None:
    docs_resp = client.get("/docs")
    assert docs_resp.status_code == 200
    assert "usePkceWithAuthorizationCodeGrant" in docs_resp.text

    onboarding = client.get("/api/v1/developer/onboarding")
    assert onboarding.status_code == 200
    body = onboarding.json()
    assert body["service"] == "table-data-api"
    assert body["databricks_obo_target"] == "2ff814a6-3304-4ab8-85cb-cd0e6f879c1d"
    assert body["entra_auth"]["delegated_scope"].endswith("/TableData.Read")
    assert body["entra_auth"]["workload_app_role"] == "TableData.Workload.Read"
    assert "curl" in body["delegated_human_example"]
    assert "python" in body["managed_workload_example"]
