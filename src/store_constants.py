"""Shared state store constants and JSON deserialization helpers."""

from __future__ import annotations

import json
from typing import Any

DURABLE_TABLES: tuple[str, ...] = (
    "dataset_policies",
    "workload_registrations",
    "quota_configs",
    "export_jobs",
    "audit_events",
    "uc_grants",
)

STATE_PREFIX = "table-data-api"
OUTBOX_STREAM = f"{STATE_PREFIX}:stream:pending_sync"
EXPORT_QUEUE_KEY = f"{STATE_PREFIX}:queue:export_jobs"
EXECUTIONS_HASH_KEY = f"{STATE_PREFIX}:exec:active"
EXECUTION_LEASE_PREFIX = f"{STATE_PREFIX}:exec:lease"
EXECUTION_LOCK_KEY = f"{STATE_PREFIX}:exec:lock"


def _json_load_list(raw: Any) -> list[Any]:
    if isinstance(raw, list):
        return list(raw)
    if isinstance(raw, str) and raw:
        parsed = json.loads(raw)
        return list(parsed) if isinstance(parsed, list) else []
    return []


def _json_load_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str) and raw:
        parsed = json.loads(raw)
        return dict(parsed) if isinstance(parsed, dict) else {}
    return {}
