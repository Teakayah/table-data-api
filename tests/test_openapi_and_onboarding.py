"""Tests for OpenAPI v1 contract compatibility, Swagger PKCE, and developer onboarding."""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path

from fastapi.testclient import TestClient
from platform_core.middleware import DEFAULT_CSP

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

    client.app.state.settings.api_audience = "33333333-3333-3333-3333-333333333333"
    client.app.state.settings.api_scope_uri = "api://governed-table-data"
    onboarding = client.get("/api/v1/developer/onboarding")
    assert onboarding.status_code == 200
    body = onboarding.json()
    assert body["service"] == "table-data-api"
    assert body["databricks_obo_target"] == "2ff814a6-3304-4ab8-85cb-cd0e6f879c1d"
    assert body["entra_auth"]["api_audience"] == "33333333-3333-3333-3333-333333333333"
    assert body["entra_auth"]["delegated_scope"] == "api://governed-table-data/TableData.Read"
    assert body["entra_auth"]["workload_token_scope"] == "api://governed-table-data/.default"
    assert body["entra_auth"]["workload_app_role"] == "TableData.Workload.Read"
    assert "curl" in body["delegated_human_example"]
    example = body["managed_workload_example"]["python"]
    assert "api://governed-table-data/.default" in example and "/api/v1/tables" in example
    assert "/api/v1/exports" not in onboarding.text
    compile(example, "<managed workload onboarding example>", "exec")


def test_swagger_ui_loads_its_assets_from_the_api_origin(client: TestClient) -> None:
    expected_assets = {
        "/docs": {"swagger-ui-bundle.js", "swagger-ui.css", "swagger-init.js", "favicon-32x32.png"},
        "/docs/oauth2-redirect": {"oauth2-redirect.js"},
    }
    for path, expected in expected_assets.items():
        page = client.get(path)
        assert page.status_code == 200
        csp = page.headers["content-security-policy"]
        assert "script-src 'self'" in csp
        assert all("'unsafe-inline'" not in directive for directive in csp.split(";") if "script-src" in directive)
        assert re.findall(r"<script\b[^>]*>(.*?)</script>", page.text, flags=re.DOTALL) == [""] * (
            2 if path == "/docs" else 1
        )
        urls = re.findall(r'(?:href|src)="([^"]+)"', page.text)
        assert {url.rsplit("/", 1)[-1] for url in urls} == expected
        for url in urls:
            assert url.startswith("/docs-assets/")
            asset = client.get(url)
            assert asset.status_code == 200
            assert asset.content
            assert asset.headers["x-content-type-options"] == "nosniff"

    initializer = client.get("/docs-assets/swagger-init.js").text
    assert "validatorUrl: null" in initializer
    assert client.get("/health/live").headers["content-security-policy"] == DEFAULT_CSP


def test_swagger_marks_only_public_operations_as_anonymous(client: TestClient) -> None:
    contract = client.get("/openapi.json").json()
    for path in ("/health/live", "/health/ready", "/api/v1/developer/onboarding"):
        assert contract["paths"][path]["get"]["security"] == []
        assert client.get(path).status_code == 200

    tables = contract["paths"]["/api/v1/tables"]["get"]
    assert {"BearerAuth": []} in tables.get("security", contract["security"])
    assert client.get("/api/v1/tables").status_code == 401
