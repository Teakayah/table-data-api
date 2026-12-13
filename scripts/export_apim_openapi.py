"""Generate the APIM consumer contract from the live FastAPI schema."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.export_openapi import build_openapi_schema  # noqa: E402

CONSUMER_CONTRACT = ROOT / "apim" / "table-data-v1.openapi.json"
_OPERATIONS = {
    "/api/v1/tables": ("get", "list-tables"),
    "/api/v1/tables/{catalog}/{schema}/{table}/schema": ("get", "get-table-schema"),
    "/api/v1/tables/{catalog}/{schema}/{table}/query": ("post", "query-table"),
    "/api/v1/tables/{catalog}/{schema}/{table}/records/{record_id}": ("get", "get-table-record"),
    "/api/v1/tables/{catalog}/{schema}/{table}/aggregate": ("post", "aggregate-table"),
}
_CONDITIONAL_OPS = frozenset({"get-table-schema", "query-table", "get-table-record", "aggregate-table"})
_CACHED_DATA_OPS = frozenset({"query-table", "get-table-record", "aggregate-table"})
_CACHE_HEADERS = {
    "X-Cache": {"description": "Cache outcome (HIT, MISS, STALE, BYPASS).", "schema": {"type": "string"}},
    "X-Cache-Age": {"description": "Age in seconds of the cached query result.", "schema": {"type": "string"}},
    "X-Cache-TTL": {"description": "Remaining cache TTL in seconds.", "schema": {"type": "string"}},
}
_FRESHNESS_HEADERS = {
    "ETag": {"description": "Weak ETag bound to dataset epoch and canonical request shape.", "schema": {"type": "string"}},
    "X-Data-Freshness": {"description": "UTC timestamp of latest verified daily warmup or snapshot.", "schema": {"type": "string"}},
    "Deprecation": {"description": "Set to true when the dataset is deprecated.", "schema": {"type": "string"}},
    "Sunset": {"description": "HTTP-date / ISO sunset timestamp when scheduled.", "schema": {"type": "string"}},
}
_SCHEMA_REF = "#/components/schemas/"
_SCHEMA_KEYS = frozenset({
    "additionalProperties", "allOf", "anyOf", "default", "deprecated", "description", "discriminator",
    "enum", "example", "exclusiveMaximum", "exclusiveMinimum", "format", "items", "maximum", "maxItems",
    "maxLength", "maxProperties", "minimum", "minItems", "minLength", "minProperties", "multipleOf",
    "not", "nullable", "oneOf", "pattern", "properties", "readOnly", "required", "title", "type",
    "uniqueItems", "writeOnly",
})
_CORRELATION_HEADER = {"description": "Request ID for support and audit lookup.", "schema": {"type": "string"}}
_ERRORS = {
    "401": "Missing or invalid access token, or a Conditional Access claims challenge.",
    "403": "The caller lacks the required scope, workload role, or dataset permission.",
    "429": "Gateway or API request limit exceeded. Honor Retry-After when present.",
    "503": "The service or a required dependency is unavailable.",
}


def _apply_operation_headers(operation_id: str, method: str, responses: dict[str, Any]) -> None:
    for code, description in _ERRORS.items():
        responses.setdefault(code, {"description": description})
    if method == "post":
        responses.setdefault("400", {"description": "The request filter, sort, preset, or pagination cursor is invalid."})
        responses.setdefault("413", {"description": "The result exceeds the query byte cap. Reduce the page size or columns."})
    if operation_id == "get-table-record":
        responses.setdefault("400", {"description": "Invalid primary-key identifier for this dataset."})
        responses.setdefault("404", {"description": "Record not found for the authorized caller."})
    for response in responses.values():
        response["headers"] = {**response.get("headers", {}), "X-Correlation-ID": _CORRELATION_HEADER}
    if operation_id in _CONDITIONAL_OPS and "200" in responses:
        extra_200 = {**_FRESHNESS_HEADERS, **(_CACHE_HEADERS if operation_id in _CACHED_DATA_OPS else {})}
        responses["200"]["headers"] = {**responses["200"]["headers"], **extra_200}
        responses["304"] = {
            "description": "Not Modified — cached entity still matches the caller's ETag.",
            "headers": {
                "X-Correlation-ID": _CORRELATION_HEADER,
                "ETag": _FRESHNESS_HEADERS["ETag"],
                "X-Data-Freshness": _FRESHNESS_HEADERS["X-Data-Freshness"],
                "Deprecation": _FRESHNESS_HEADERS["Deprecation"],
                "Sunset": _FRESHNESS_HEADERS["Sunset"],
                **(_CACHE_HEADERS if operation_id in _CACHED_DATA_OPS else {}),
            },
        }
    responses["401"]["headers"]["WWW-Authenticate"] = {"schema": {"type": "string"}}
    responses["429"]["headers"]["Retry-After"] = {"schema": {"type": "string"}}


def _convert_operation(
    method: str,
    operation_id: str,
    original: dict[str, Any],
    convert_schema: Any,
    content_for_apim: Any,
) -> dict[str, Any]:
    operation: dict[str, Any] = {"operationId": operation_id, "summary": original["summary"], "tags": ["Tables"]}
    if "parameters" in original:
        operation["parameters"] = [
            {**param, "schema": convert_schema(param["schema"])} for param in original["parameters"]
        ]
    if operation_id in _CONDITIONAL_OPS:
        params = list(operation.get("parameters") or [])
        if not any(p.get("name") == "If-None-Match" and p.get("in") == "header" for p in params):
            params.append({
                "name": "If-None-Match",
                "in": "header",
                "required": False,
                "description": "Optional weak ETag for conditional validation (returns 304 Not Modified when unchanged).",
                "schema": {"type": "string"},
            })
        operation["parameters"] = params
    if "requestBody" in original:
        body = original["requestBody"]
        content = content_for_apim(body["content"], f"{operation_id}-request")
        if operation_id == "query-table":
            content["application/json"]["example"] = {
                "columns": ["transaction_id", "amount"],
                "filters": [{"column": "region", "op": "eq", "value": "NA"}],
                "page_size": 50,
            }
        elif operation_id == "aggregate-table":
            content["application/json"]["example"] = {
                "group_by": ["department"],
                "metrics": [{"op": "count", "alias": "row_cnt"}],
                "limit": 50,
            }
        operation["requestBody"] = {"required": body.get("required", False), "content": content}
    responses = {}
    for code, response in original["responses"].items():
        responses[code] = dict(response)
        if "content" in response:
            responses[code]["content"] = content_for_apim(response["content"], f"{operation_id}-{code}")
    _apply_operation_headers(operation_id, method, responses)
    operation["responses"] = responses
    return operation


def _convert_schema(
    schema: dict[str, Any],
    source_schemas: dict[str, Any],
    schemas: dict[str, Any],
    resolving: set[str],
) -> dict[str, Any]:
    if "$ref" in schema:
        ref = schema["$ref"]
        name = ref.removeprefix(_SCHEMA_REF)
        if set(schema) != {"$ref"} or not ref.startswith(_SCHEMA_REF) or name not in source_schemas:
            raise ValueError(f"Unexpected schema reference: {ref}")
        if name in resolving:
            raise ValueError(f"APIM does not support recursive schema references: {name}")
        if name not in schemas:
            resolving.add(name)
            schemas[name] = _convert_schema(source_schemas[name], source_schemas, schemas, resolving)
            resolving.remove(name)
        return {"$ref": ref}

    schema = dict(schema)
    alternatives = schema.get("anyOf", [])
    if {"type": "null"} in alternatives:
        concrete = [option for option in alternatives if option != {"type": "null"}]
        if len(concrete) != 1 or not isinstance(concrete[0].get("type"), str):
            raise ValueError(f"Unsupported nullable schema: {schema}")
        del schema["anyOf"]
        schema = {**concrete[0], **schema, "nullable": True}

    unsupported = set(schema) - _SCHEMA_KEYS
    if unsupported or ("type" in schema and schema["type"] not in (
        "array", "boolean", "integer", "number", "object", "string",
    )):
        raise ValueError(f"Unsupported OpenAPI 3.0 schema: {schema}")
    for key in ("exclusiveMaximum", "exclusiveMinimum"):
        if key in schema and type(schema[key]) is not bool:
            bound = key.removeprefix("exclusive").lower()
            if bound in schema:
                raise ValueError(f"Combined bounds require explicit conversion: {schema}")
            schema[bound], schema[key] = schema[key], True
    for key in ("anyOf", "allOf", "oneOf"):
        if key in schema:
            schema[key] = [_convert_schema(part, source_schemas, schemas, resolving) for part in schema[key]]
    for key in ("items", "additionalProperties", "not"):
        if isinstance(schema.get(key), dict):
            schema[key] = _convert_schema(schema[key], source_schemas, schemas, resolving)
    if "properties" in schema:
        schema["properties"] = {name: _convert_schema(part, source_schemas, schemas, resolving) for name, part in schema["properties"].items()}
    return schema


def _content_for_apim(
    content: dict[str, Any],
    name: str,
    source_schemas: dict[str, Any],
    schemas: dict[str, Any],
    resolving: set[str],
) -> dict[str, Any]:
    converted = {}
    for media_type, media in content.items():
        schema = _convert_schema(media["schema"], source_schemas, schemas, resolving)
        if "$ref" not in schema:
            if media_type != "application/json" or name in schemas or name in source_schemas:
                raise ValueError(f"Unexpected inline body schema: {name} ({media_type})")
            schemas[name] = schema
            schema = {"$ref": f"{_SCHEMA_REF}{name}"}
        converted[media_type] = {**media, "schema": schema}
    return converted


def build_consumer_contract(source: dict[str, Any]) -> dict[str, Any]:
    source_schemas = source["components"]["schemas"]
    schemas: dict[str, Any] = {}
    resolving: set[str] = set()
    convert_schema = lambda s: _convert_schema(s, source_schemas, schemas, resolving)  # noqa: E731
    content_for_apim = lambda c, n: _content_for_apim(c, n, source_schemas, schemas, resolving)  # noqa: E731

    paths = {}
    for path, (method, operation_id) in _OPERATIONS.items():
        paths[path] = {method: _convert_operation(method, operation_id, source["paths"][path][method], convert_schema, content_for_apim)}

    return {
        "openapi": "3.0.3",
        "info": {
            "title": "Table Data API",
            "version": "v1",
            "description": (
                "Discover and query approved Unity Catalog datasets. Responses reflect the calling identity's "
                "dataset permissions, row filters, and column masks."
            ),
        },
        "paths": paths,
        "components": {
            "schemas": schemas,
            "securitySchemes": {
                "BearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
            },
        },
        "security": [{"BearerAuth": []}],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check that the committed APIM artifact is up to date")
    args = parser.parse_args()
    output = json.dumps(build_consumer_contract(build_openapi_schema()), indent=2, sort_keys=True) + "\n"
    if args.check:
        if not CONSUMER_CONTRACT.is_file() or CONSUMER_CONTRACT.read_text(encoding="utf-8") != output:
            print("Regenerate the APIM consumer contract using python scripts/export_apim_openapi.py.", file=sys.stderr)
            return 1
    else:
        CONSUMER_CONTRACT.write_text(output, encoding="utf-8")
    print(f"APIM consumer contract verified at {CONSUMER_CONTRACT.relative_to(ROOT)}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
