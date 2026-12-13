"""Pre-publish verification gate for APIM consumer contract, policy XML, and OpenAPI v1 compatibility."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.check_openapi_compat import check_compatibility  # noqa: E402
from scripts.export_apim_openapi import CONSUMER_CONTRACT, build_consumer_contract  # noqa: E402
from scripts.export_openapi import build_openapi_schema  # noqa: E402

REQUIRED_EXPOSE_HEADERS = {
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
REQUIRED_OPERATIONS = {
    "list-tables",
    "get-table-schema",
    "query-table",
    "get-table-record",
    "aggregate-table",
}


def run_checks() -> list[str]:
    """Return a list of validation errors; empty list means APIM publish readiness passed."""
    errors: list[str] = []
    live = build_openapi_schema()

    baseline_path = ROOT / "openapi" / "v1.json"
    if not baseline_path.is_file():
        errors.append("Missing openapi/v1.json baseline; run python scripts/export_openapi.py.")
    else:
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        compat_issues = check_compatibility(baseline, live)
        errors.extend(f"OpenAPI compatibility: {issue}" for issue in compat_issues)

    expected_apim = build_consumer_contract(live)
    if not CONSUMER_CONTRACT.is_file():
        errors.append("Missing apim/table-data-v1.openapi.json; run python scripts/export_apim_openapi.py.")
    else:
        published = json.loads(CONSUMER_CONTRACT.read_text(encoding="utf-8"))
        if published != expected_apim:
            errors.append("apim/table-data-v1.openapi.json is stale; run python scripts/export_apim_openapi.py.")

    apim_dir = CONSUMER_CONTRACT.parent
    settings = yaml.safe_load((apim_dir / "openapi-import.yaml").read_text(encoding="utf-8"))
    if (apim_dir / settings["spec"]["sourceSpecPath"]).resolve() != CONSUMER_CONTRACT:
        errors.append("apim/openapi-import.yaml sourceSpecPath does not match apim/table-data-v1.openapi.json.")

    policy = ET.parse(apim_dir / settings["spec"]["policyXmlPath"]).getroot()
    if policy.find("inbound/validate-jwt") is None:
        errors.append("APIM policy XML missing inbound/validate-jwt.")
    if policy.find("inbound/set-header[@name='Ocp-Apim-Subscription-Key'][@exists-action='delete']") is None:
        errors.append("APIM policy XML must strip Ocp-Apim-Subscription-Key before backend forwarding.")
    exposed = {h.text for h in policy.findall("inbound/cors/expose-headers/header") if h.text}
    missing_headers = sorted(REQUIRED_EXPOSE_HEADERS - exposed)
    if missing_headers:
        errors.append(f"APIM CORS expose-headers missing: {', '.join(missing_headers)}")

    allowed_hdrs = {h.text for h in policy.findall("inbound/cors/allowed-headers/header") if h.text}
    if "If-None-Match" not in allowed_hdrs:
        errors.append("APIM CORS allowed-headers must include If-None-Match.")

    exported_ops = {
        op["operationId"]
        for path_item in expected_apim.get("paths", {}).values()
        for op in path_item.values()
        if isinstance(op, dict) and op.get("operationId")
    }
    missing_ops = sorted(REQUIRED_OPERATIONS - exported_ops)
    if missing_ops:
        errors.append(f"APIM consumer contract missing operations: {', '.join(missing_ops)}")

    return errors


def main() -> int:
    errors = run_checks()
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print("APIM publish readiness check PASSED (OpenAPI compat, consumer contract, and policy XML verified).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
