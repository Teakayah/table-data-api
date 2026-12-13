"""HMAC-SHA256 signed opaque pagination cursors bound to caller, table, query, and snapshot."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Any

from fastapi import HTTPException, status


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def compute_query_fingerprint(
    table_full_name: str,
    columns: list[str],
    filters: list[dict[str, Any]],
    page_size: int,
    *,
    order_by: list[dict[str, Any]] | None = None,
) -> str:
    """Compute a deterministic SHA-256 fingerprint for a query shape."""
    payload: dict[str, Any] = {
        "table": table_full_name,
        "columns": columns,
        "filters": filters,
        "page_size": page_size,
    }
    if order_by:
        payload["order_by"] = order_by
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_canonical_cache_fingerprint(
    table_full_name: str,
    columns: list[str],
    filters: list[dict[str, Any]],
    page_size: int,
    *,
    order_by: list[dict[str, Any]] | None = None,
    operation: str = "query",
) -> str:
    """Compute an order-insensitive canonical cache fingerprint for columns and filters."""
    normalized_columns = sorted(dict.fromkeys(str(col) for col in columns))
    normalized_filters = sorted(
        (dict(flt) for flt in filters),
        key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":")),
    )
    payload: dict[str, Any] = {
        "operation": operation,
        "table": table_full_name,
        "columns": normalized_columns,
        "filters": normalized_filters,
        "page_size": page_size,
    }
    if order_by:
        payload["order_by"] = order_by
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_cache_etag(
    dataset_id: str,
    epoch: int,
    scope_key: str,
    cache_fp: str,
    offset: int = 0,
) -> str:
    """Build an opaque weak ETag bound to dataset epoch, hashed scope, and offset."""
    scope_hash = hashlib.sha256(scope_key.encode("utf-8")).hexdigest()[:12]
    return f'W/"{dataset_id}:e{epoch}:{scope_hash}:{cache_fp[:16]}:o{offset}"'


@dataclass(frozen=True)
class CursorPayload:
    """Verified cursor state."""

    caller_oid: str
    table_full_name: str
    query_fingerprint: str
    snapshot_id: str
    offset: int
    expires_at: int


def encode_cursor(payload: CursorPayload, signing_secret: str) -> str:
    """Serialize and HMAC-SHA256 sign an opaque pagination cursor."""
    body = json.dumps(
        {
            "caller_oid": payload.caller_oid,
            "table_full_name": payload.table_full_name,
            "query_fingerprint": payload.query_fingerprint,
            "snapshot_id": payload.snapshot_id,
            "offset": payload.offset,
            "expires_at": payload.expires_at,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    body_b64 = _b64url_encode(body)
    sig = hmac.new(signing_secret.encode("utf-8"), body_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{body_b64}.{_b64url_encode(sig)}"


def decode_and_verify_cursor(
    cursor: str,
    signing_secret: str,
    *,
    expected_caller_oid: str,
    expected_table_full_name: str,
    expected_query_fingerprint: str,
    now_epoch: int | None = None,
) -> CursorPayload:
    """Verify cursor signature, expiration, caller ownership, and query binding."""
    if not cursor or "." not in cursor:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid pagination cursor format",
        )
    parts = cursor.split(".")
    if len(parts) != 2:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid pagination cursor format",
        )
    body_b64, sig_b64 = parts

    expected_sig = hmac.new(
        signing_secret.encode("utf-8"),
        body_b64.encode("ascii"),
        hashlib.sha256,
    ).digest()
    try:
        actual_sig = _b64url_decode(sig_b64)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed pagination cursor signature",
        ) from exc

    if not hmac.compare_digest(expected_sig, actual_sig):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Pagination cursor signature verification failed",
        )

    try:
        raw = json.loads(_b64url_decode(body_b64).decode("utf-8"))
        payload = CursorPayload(
            caller_oid=str(raw["caller_oid"]),
            table_full_name=str(raw["table_full_name"]),
            query_fingerprint=str(raw["query_fingerprint"]),
            snapshot_id=str(raw["snapshot_id"]),
            offset=int(raw["offset"]),
            expires_at=int(raw["expires_at"]),
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed pagination cursor payload",
        ) from exc

    if payload.caller_oid != expected_caller_oid:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Pagination cursor does not belong to the authenticated caller",
        )

    current_time = now_epoch if now_epoch is not None else int(time.time())
    if current_time > payload.expires_at:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Pagination cursor has expired; re-run query from start",
        )

    if payload.table_full_name != expected_table_full_name:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Pagination cursor does not match target table",
        )

    if payload.query_fingerprint != expected_query_fingerprint:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Pagination cursor does not match query projection, filters, or page size",
        )

    if payload.offset < 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid pagination cursor offset",
        )

    return payload
