"""Blue/Green cache warmup specification builder and summary helpers."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def compute_shape_signature(
    columns: list[str],
    filters: list[dict[str, Any]],
    page_size: int,
    order_by: list[dict[str, Any]] | None = None,
) -> str:
    """Compute a deterministic signature for a query shape (zero row data)."""
    norm_filters = sorted(
        (dict(flt) for flt in filters),
        key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":")),
    )
    payload: dict[str, Any] = {
        "columns": sorted(dict.fromkeys(str(c) for c in columns)),
        "filters": norm_filters,
        "page_size": page_size,
    }
    if order_by:
        payload["order_by"] = order_by
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:16]


def _append_unique_warmup_spec(
    specs: list[dict[str, Any]],
    seen_sigs: set[str],
    *,
    allowed_cols: list[str],
    forced_filters: list[dict[str, Any]],
    max_page_size: int,
    cols: list[str] | None,
    filters: list[dict[str, Any]],
    page_size: int,
    max_pages: int,
    name: str,
    order_by: list[dict[str, Any]] | None = None,
) -> None:
    resolved_cols = [c for c in (cols or allowed_cols) if c in allowed_cols] or allowed_cols
    merged_filters = [*list(filters), *forced_filters]
    resolved_order = list(order_by or [])
    bounded_ps = max(1, min(int(page_size), int(max_page_size or 100)))
    sig = compute_shape_signature(resolved_cols, merged_filters, bounded_ps, resolved_order or None)
    if sig in seen_sigs or not resolved_cols:
        return
    seen_sigs.add(sig)
    specs.append(
        {
            "name": name,
            "columns": resolved_cols,
            "filters": merged_filters,
            "order_by": resolved_order,
            "page_size": bounded_ps,
            "max_pages": max(1, int(max_pages)),
        }
    )


def build_warmup_specs(policy: dict[str, Any], hot_queries: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Build deduplicated warmup specs from pinned queries, curated presets, default scan, and hot shapes."""
    specs: list[dict[str, Any]] = []
    seen_sigs: set[str] = set()
    allowed_cols = list(policy.get("allowed_columns") or [])
    max_ps = int(policy.get("max_page_size") or 100)
    default_ps = min(100, max_ps)
    forced_filters = [dict(f) for f in (policy.get("forced_filters") or [])]

    def _add(
        cols: list[str] | None,
        filters: list[dict[str, Any]],
        ps: int,
        pages: int,
        name: str,
        order_by: list[dict[str, Any]] | None = None,
    ) -> None:
        _append_unique_warmup_spec(
            specs,
            seen_sigs,
            allowed_cols=allowed_cols,
            forced_filters=forced_filters,
            max_page_size=max_ps,
            cols=cols,
            filters=filters,
            page_size=ps,
            max_pages=pages,
            name=name,
            order_by=order_by,
        )

    configured = list(policy.get("warmup_queries") or [])
    for item in configured:
        _add(
            item.get("columns"),
            list(item.get("filters") or []),
            int(item.get("page_size") or default_ps),
            int(item.get("max_pages") or policy.get("warmup_max_pages") or 1),
            str(item.get("name") or "pinned"),
            list(item.get("order_by") or []),
        )

    if policy.get("warmup_enabled") and not configured:
        for preset in policy.get("curated_presets") or []:
            _add(
                preset.get("columns"),
                list(preset.get("filters") or []),
                int(preset.get("page_size") or default_ps),
                int(policy.get("warmup_max_pages") or 1),
                f"preset:{preset.get('name') or 'curated'}",
                list(preset.get("order_by") or []),
            )
        if policy.get("query_mode") != "curated_presets_only":
            _add(None, [], default_ps, int(policy.get("warmup_max_pages") or 1), "default_scan")

    for idx, hot in enumerate(hot_queries or [], start=1):
        if not hot.get("filters"):
            _add(
                list(hot.get("columns") or allowed_cols),
                [],
                int(hot.get("page_size") or default_ps),
                1,
                f"hot_{idx}",
            )
    return specs


def resolve_overall_refresh_status(results: list[dict[str, Any]]) -> str:
    """Aggregate individual dataset warmup statuses into an overall run status."""
    statuses = {str(r.get("status") or "") for r in results}
    has_failed = "failed" in statuses
    has_held = "held_dq_failed" in statuses
    has_partial = "partial_failure" in statuses
    has_ok = bool(statuses & {"completed", "invalidated_private", "invalidated_uncached"})
    if has_failed and not has_ok:
        return "failed"
    if has_held and not has_ok and not has_failed:
        return "held_dq_failed"
    if has_failed or has_partial or has_held:
        return "partial_failure"
    for terminal in ("skipped_live_backend", "superseded", "skipped_no_pages"):
        if results and statuses == {terminal}:
            return terminal
    return "completed"
