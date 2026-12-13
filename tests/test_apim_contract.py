from __future__ import annotations

import json
from xml.etree import ElementTree as ET

import yaml

from scripts.check_openapi_compat import check_compatibility
from scripts.export_apim_openapi import CONSUMER_CONTRACT, build_consumer_contract
from scripts.export_openapi import build_openapi_schema


def test_apim_contract_tracks_only_consumer_operations():
    live = build_openapi_schema()
    published = json.loads(CONSUMER_CONTRACT.read_text(encoding="utf-8"))
    assert published == build_consumer_contract(live)
    assert published["openapi"] == "3.0.3"
    paths = published["paths"]
    routes = {
        "/api/v1/tables": {"get": "list-tables"},
        "/api/v1/tables/{catalog}/{schema}/{table}/schema": {"get": "get-table-schema"},
        "/api/v1/tables/{catalog}/{schema}/{table}/query": {"post": "query-table"},
        "/api/v1/tables/{catalog}/{schema}/{table}/records/{record_id}": {"get": "get-table-record"},
        "/api/v1/tables/{catalog}/{schema}/{table}/aggregate": {"post": "aggregate-table"},
    }
    assert {path: {method: op["operationId"] for method, op in item.items()} for path, item in paths.items()} == routes
    live_consumer = {**live, "paths": {path: live["paths"][path] for path in paths}}
    assert check_compatibility(live_consumer, published) == []

    for path in paths.values():
        for operation in path.values():
            op_id = operation["operationId"]
            assert "X-Correlation-ID" in operation["responses"]["200"]["headers"]
            if op_id in {"get-table-schema", "query-table", "get-table-record", "aggregate-table"}:
                assert any(p.get("name") == "If-None-Match" and p.get("in") == "header" for p in operation.get("parameters", []))
                assert "304" in operation["responses"]
                for hdr in ("ETag", "X-Data-Freshness", "Deprecation", "Sunset"):
                    assert hdr in operation["responses"]["200"]["headers"]
            if op_id in {"query-table", "get-table-record", "aggregate-table"}:
                for cache_hdr in ("X-Cache", "X-Cache-Age", "X-Cache-TTL"):
                    assert cache_hdr in operation["responses"]["200"]["headers"]
                    assert cache_hdr in operation["responses"]["304"]["headers"]
            assert "WWW-Authenticate" in operation["responses"]["401"]["headers"]
            assert "Retry-After" in operation["responses"]["429"]["headers"]
            bodies = [operation.get("requestBody", {}), *operation["responses"].values()]
            for body in bodies:
                for media in body.get("content", {}).values():
                    name = media["schema"]["$ref"].removeprefix("#/components/schemas/")
                    assert name in published["components"]["schemas"]
    cursor = published["components"]["schemas"]["TableQueryRequest"]["properties"]["cursor"]
    assert cursor["type"] == "string" and cursor["nullable"] is True


def test_manual_import_settings_point_to_consumer_contract_and_scoped_policy():
    apim = CONSUMER_CONTRACT.parent
    settings = yaml.safe_load((apim / "openapi-import.yaml").read_text(encoding="utf-8"))
    assert (apim / settings["spec"]["sourceSpecPath"]).resolve() == CONSUMER_CONTRACT
    assert settings["metadata"]["path"] == "table-data"
    assert settings["spec"]["oauth2Server"]["defaultScope"] == "<API_SCOPE_URI>/TableData.Read"
    policy = ET.parse(apim / settings["spec"]["policyXmlPath"]).getroot()
    validation = policy.find("inbound/validate-jwt")
    assert validation.attrib["require-scheme"] == "Bearer"
    assert validation.attrib["output-token-variable-name"] == "table-data-jwt"
    assert validation.findtext("audiences/audience") == "{{table-data-api-audience}}"
    scope_gate = policy.find("inbound/choose/when")
    assert scope_gate.find("return-response/set-status").attrib["code"] == "403"
    assert all(claim in scope_gate.attrib["condition"] for claim in ("TableData.Read", "TableData.Workload.Read", "idtyp"))
    assert policy.find("inbound/set-header[@name='Ocp-Apim-Subscription-Key']").attrib["exists-action"] == "delete"
    assert policy.find("inbound/set-query-parameter[@name='subscription-key']").attrib["exists-action"] == "delete"
    assert policy.find("inbound/set-header[@name='Authorization']") is None
    assert policy.find(".//authentication-managed-identity") is None
    for section in ("inbound", "outbound", "on-error"):
        assert policy.findtext(f"{section}/set-header[@name='X-Correlation-ID']/value") == "@(context.RequestId.ToString())"
    assert policy.findtext("inbound/cors/allowed-origins/origin") == "{{table-data-developer-portal-origin}}"
    assert {header.text for header in policy.findall("inbound/cors/allowed-headers/header")} >= {
        "Authorization",
        "Content-Type",
        "If-None-Match",
        "Ocp-Apim-Subscription-Key",
    }
    assert {header.text for header in policy.findall("inbound/cors/expose-headers/header")} == {
        "X-Correlation-ID",
        "WWW-Authenticate",
        "Retry-After",
        "X-Cache",
        "X-Cache-Age",
        "X-Cache-TTL",
        "ETag",
        "X-Data-Freshness",
        "Deprecation",
        "Sunset",
    }
