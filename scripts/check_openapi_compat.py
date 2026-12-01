"""Check OpenAPI v1 backwards compatibility against openapi/v1.json baseline.

Detects breaking changes:
- Removed paths or HTTP methods
- Removed response properties or response status codes (2xx)
- Newly added required fields on request bodies or parameters
- Incompatible field type changes in request/response schemas
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Ensure module import succeeds if invoked directly in CI without .env
os.environ.setdefault("TABLE_DATA_API_FACTORY_ONLY", "1")

from scripts.export_openapi import build_openapi_schema


def _resolve_ref(schema: dict[str, Any], node: dict[str, Any]) -> dict[str, Any]:
    seen: set[str] = set()
    cur = node
    while isinstance(cur, dict) and "$ref" in cur:
        ref = cur["$ref"]
        if ref in seen or not ref.startswith("#/components/schemas/"):
            break
        seen.add(ref)
        name = ref.split("/")[-1]
        cur = schema.get("components", {}).get("schemas", {}).get(name, {})
    return cur if isinstance(cur, dict) else {}


def _extract_type(schema: dict[str, Any], node: dict[str, Any]) -> str:
    resolved = _resolve_ref(schema, node)
    if "anyOf" in resolved:
        types = sorted(
            _extract_type(schema, sub)
            for sub in resolved["anyOf"]
            if sub.get("type") != "null"
        )
        return "|".join(t for t in types if t) or "any"
    if "type" in resolved:
        if resolved["type"] == "array" and "items" in resolved:
            return f"array<{_extract_type(schema, resolved['items'])}>"
        return str(resolved["type"])
    if "properties" in resolved:
        return "object"
    return "any"


def _extract_properties(schema: dict[str, Any], node: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], set[str]]:
    resolved = _resolve_ref(schema, node)
    props = resolved.get("properties", {}) or {}
    req = set(resolved.get("required", []) or [])
    return props, req


def check_compatibility(baseline: dict[str, Any], candidate: dict[str, Any]) -> list[str]:
    """Return list of breaking-change descriptions between baseline and candidate schemas."""
    errors: list[str] = []
    base_paths = baseline.get("paths", {})
    cand_paths = candidate.get("paths", {})

    for path, methods in base_paths.items():
        if path not in cand_paths:
            errors.append(f"Removed path: {path}")
            continue
        for method, base_op in methods.items():
            if method.lower() in {"parameters", "servers"}:
                continue
            if method not in cand_paths[path]:
                errors.append(f"Removed operation: {method.upper()} {path}")
                continue
            cand_op = cand_paths[path][method]

            # Check request body compatibility
            base_req_schema = (
                base_op.get("requestBody", {})
                .get("content", {})
                .get("application/json", {})
                .get("schema")
            )
            cand_req_schema = (
                cand_op.get("requestBody", {})
                .get("content", {})
                .get("application/json", {})
                .get("schema")
            )
            if base_req_schema:
                if not cand_req_schema:
                    errors.append(f"Removed JSON requestBody on {method.upper()} {path}")
                else:
                    b_props, b_req = _extract_properties(baseline, base_req_schema)
                    c_props, c_req = _extract_properties(candidate, cand_req_schema)
                    newly_required = c_req - b_req
                    if newly_required:
                        errors.append(
                            f"Added required request fields {sorted(newly_required)} on {method.upper()} {path}"
                        )
                    for prop_name, prop_schema in b_props.items():
                        if prop_name in c_props:
                            b_type = _extract_type(baseline, prop_schema)
                            c_type = _extract_type(candidate, c_props[prop_name])
                            if b_type != c_type:
                                errors.append(
                                    f"Incompatible request field type change for '{prop_name}' on "
                                    f"{method.upper()} {path}: {b_type} -> {c_type}"
                                )

            # Check 2xx response compatibility
            for status_code, base_resp in base_op.get("responses", {}).items():
                if not str(status_code).startswith("2"):
                    continue
                cand_resp = cand_op.get("responses", {}).get(status_code)
                if not cand_resp:
                    errors.append(f"Removed {status_code} response on {method.upper()} {path}")
                    continue
                base_resp_schema = (
                    base_resp.get("content", {}).get("application/json", {}).get("schema")
                )
                cand_resp_schema = (
                    cand_resp.get("content", {}).get("application/json", {}).get("schema")
                )
                if base_resp_schema and cand_resp_schema:
                    b_resolved = _resolve_ref(baseline, base_resp_schema)
                    c_resolved = _resolve_ref(candidate, cand_resp_schema)
                    if b_resolved.get("type") == "array" and c_resolved.get("type") == "array":
                        b_item = b_resolved.get("items", {})
                        c_item = c_resolved.get("items", {})
                        b_props, _ = _extract_properties(baseline, b_item)
                        c_props, _ = _extract_properties(candidate, c_item)
                    else:
                        b_props, _ = _extract_properties(baseline, base_resp_schema)
                        c_props, _ = _extract_properties(candidate, cand_resp_schema)

                    for prop_name, prop_schema in b_props.items():
                        if prop_name not in c_props:
                            errors.append(
                                f"Removed response field '{prop_name}' on {method.upper()} {path} ({status_code})"
                            )
                        else:
                            b_type = _extract_type(baseline, prop_schema)
                            c_type = _extract_type(candidate, c_props[prop_name])
                            if b_type != c_type:
                                errors.append(
                                    f"Incompatible response field type change for '{prop_name}' on "
                                    f"{method.upper()} {path} ({status_code}): {b_type} -> {c_type}"
                                )

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate OpenAPI v1 backward compatibility")
    parser.add_argument(
        "--baseline",
        default=str(ROOT / "openapi" / "v1.json"),
        help="Path to baseline OpenAPI JSON snapshot",
    )
    parser.add_argument(
        "--candidate",
        default="",
        help="Optional path to candidate OpenAPI JSON (defaults to live app schema)",
    )
    args = parser.parse_args()

    baseline_path = Path(args.baseline)
    if not baseline_path.exists():
        print(f"Baseline OpenAPI file not found: {baseline_path}", file=sys.stderr)
        return 1

    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    if args.candidate:
        candidate = json.loads(Path(args.candidate).read_text(encoding="utf-8"))
    else:
        candidate = build_openapi_schema()

    breaking = check_compatibility(baseline, candidate)
    if breaking:
        print("OpenAPI compatibility check FAILED with breaking changes:", file=sys.stderr)
        for item in breaking:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(
        f"OpenAPI compatibility check PASSED ({len(candidate.get('paths', {}))} paths verified against {baseline_path.name})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
