"""Dataset policy, workload, UC grant, quota, execution lease, and rate-limit operations."""

from __future__ import annotations

import json
import math
import time
import uuid
from datetime import timedelta
from typing import Any

from src.store_constants import (
    EXECUTION_LEASE_PREFIX,
    EXECUTION_LOCK_KEY,
    EXECUTIONS_HASH_KEY,
    STATE_PREFIX,
    _json_load_dict,
    _json_load_list,
)


class GovernanceStoreMixin:
    """Mixin providing governance catalog, grant, quota, and rate-limit state."""

    # ------------------------------------------------------------------
    # Dataset Policies (Durable)
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_dataset(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "dataset_id": str(row["dataset_id"]),
            "catalog_name": str(row["catalog_name"]),
            "schema_name": str(row["schema_name"]),
            "table_name": str(row["table_name"]),
            "classification": str(row["classification"]),
            "allowed_columns": _json_load_list(row.get("allowed_columns")),
            "max_page_size": int(row["max_page_size"]),
            "export_enabled": bool(row["export_enabled"]),
            "max_export_rows": int(row["max_export_rows"]),
            "max_export_bytes": int(row["max_export_bytes"]),
            "approval_status": str(row["approval_status"]),
            "description": str(row.get("description") or ""),
            "steward_email": str(row.get("steward_email") or ""),
            "permission_mode": str(row.get("permission_mode") or "catalog_sync"),
            "allowed_entra_groups": _json_load_list(row.get("allowed_entra_groups")),
            "permissions_synced_at": row.get("permissions_synced_at") or None,
            "cache_enabled": True if row.get("cache_enabled") is None else bool(row["cache_enabled"]),
            "cache_ttl_seconds": 86400 if row.get("cache_ttl_seconds") is None else int(row["cache_ttl_seconds"]),
            "cache_scope": str(row.get("cache_scope") or "caller_private"),
            "stale_while_revalidate_seconds": int(row.get("stale_while_revalidate_seconds") or 0),
            "cache_max_entry_bytes": 1048576 if row.get("cache_max_entry_bytes") is None else int(row["cache_max_entry_bytes"]),
            "warmup_enabled": bool(row.get("warmup_enabled") or False),
            "warmup_max_pages": int(row.get("warmup_max_pages") or 1),
            "warmup_queries": _json_load_list(row.get("warmup_queries")),
            "auto_warm_top_n": int(row.get("auto_warm_top_n") or 0),
            "query_mode": str(row.get("query_mode") or "flexible"),
            "curated_presets": _json_load_list(row.get("curated_presets")),
            "forced_filters": _json_load_list(row.get("forced_filters")),
            "primary_key_column": row.get("primary_key_column") or None,
            "sortable_columns": _json_load_list(row.get("sortable_columns")),
            "allow_sorting": True if row.get("allow_sorting") is None else bool(row["allow_sorting"]),
            "allow_pk_lookup": bool(row.get("allow_pk_lookup") or False),
            "allow_aggregates": bool(row.get("allow_aggregates") or False),
            "require_dq_pass": bool(row.get("require_dq_pass") or False),
            "deprecation_status": str(row.get("deprecation_status") or "active"),
            "sunset_at": row.get("sunset_at") or None,
            "updated_by": str(row.get("updated_by") or "system"),
            "updated_at": str(row.get("updated_at") or ""),
        }

    def list_dataset_policies(self, approval_status: str | None = None) -> list[dict[str, Any]]:
        rows = self._read_durable_table("dataset_policies", "dataset_id")
        datasets = [self._row_to_dataset(r) for r in rows]
        if approval_status:
            datasets = [d for d in datasets if d["approval_status"] == approval_status]
        datasets.sort(key=lambda d: d["dataset_id"])
        return datasets

    def get_dataset_policy(self, dataset_id: str) -> dict[str, Any] | None:
        row = self._read_durable_row("dataset_policies", "dataset_id", dataset_id)
        return self._row_to_dataset(row) if row else None

    def upsert_dataset_policy(self, policy: dict[str, Any]) -> dict[str, Any]:
        now = self._utc_iso()
        dataset_id = policy.get("dataset_id") or (
            f"{policy['catalog_name']}.{policy['schema_name']}.{policy['table_name']}"
        )
        updated_by = str(policy.get("updated_by", "system"))
        row = {
            "dataset_id": dataset_id,
            "catalog_name": policy["catalog_name"],
            "schema_name": policy["schema_name"],
            "table_name": policy["table_name"],
            "classification": policy["classification"],
            "allowed_columns": json.dumps(list(policy["allowed_columns"])),
            "max_page_size": int(policy["max_page_size"]),
            "export_enabled": bool(policy["export_enabled"]),
            "max_export_rows": int(policy["max_export_rows"]),
            "max_export_bytes": int(policy["max_export_bytes"]),
            "approval_status": policy["approval_status"],
            "description": policy.get("description", ""),
            "steward_email": policy.get("steward_email", ""),
            "permission_mode": str(policy.get("permission_mode") or "catalog_sync"),
            "allowed_entra_groups": json.dumps(list(policy.get("allowed_entra_groups") or [])),
            "permissions_synced_at": policy.get("permissions_synced_at"),
            "cache_enabled": True if policy.get("cache_enabled") is None else bool(policy["cache_enabled"]),
            "cache_ttl_seconds": 86400 if policy.get("cache_ttl_seconds") is None else int(policy["cache_ttl_seconds"]),
            "cache_scope": str(policy.get("cache_scope") or "caller_private"),
            "stale_while_revalidate_seconds": int(policy.get("stale_while_revalidate_seconds") or 0),
            "cache_max_entry_bytes": 1048576 if policy.get("cache_max_entry_bytes") is None else int(policy["cache_max_entry_bytes"]),
            "warmup_enabled": bool(policy.get("warmup_enabled") or False),
            "warmup_max_pages": int(policy.get("warmup_max_pages") or 1),
            "warmup_queries": json.dumps(list(policy.get("warmup_queries") or [])),
            "auto_warm_top_n": int(policy.get("auto_warm_top_n") or 0),
            "query_mode": str(policy.get("query_mode") or "flexible"),
            "curated_presets": json.dumps(list(policy.get("curated_presets") or [])),
            "forced_filters": json.dumps(list(policy.get("forced_filters") or [])),
            "primary_key_column": policy.get("primary_key_column"),
            "sortable_columns": json.dumps(list(policy.get("sortable_columns") or [])),
            "allow_sorting": True if policy.get("allow_sorting") is None else bool(policy["allow_sorting"]),
            "allow_pk_lookup": bool(policy.get("allow_pk_lookup") or False),
            "allow_aggregates": bool(policy.get("allow_aggregates") or False),
            "require_dq_pass": bool(policy.get("require_dq_pass") or False),
            "deprecation_status": str(policy.get("deprecation_status") or "active"),
            "sunset_at": policy.get("sunset_at"),
            "updated_by": updated_by,
            "updated_at": now,
        }
        self.outbox.write_upsert(
            "dataset_policies",
            "dataset_id",
            row,
            updated_at=now,
            actor=updated_by,
        )
        return self._row_to_dataset(row)

    # ------------------------------------------------------------------
    # Managed Workloads (Durable)
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_workload(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "workload_id": str(row["workload_id"]),
            "name": str(row["name"]),
            "entra_app_id": str(row["entra_app_id"]),
            "uc_principal": str(row["uc_principal"]),
            "allowed_datasets": _json_load_list(row.get("allowed_datasets")),
            "status": str(row["status"]),
            "description": str(row.get("description") or ""),
            "created_by": str(row.get("created_by") or "system"),
            "updated_at": str(row.get("updated_at") or ""),
        }

    def list_workloads(self) -> list[dict[str, Any]]:
        rows = self._read_durable_table("workload_registrations", "workload_id")
        workloads = [self._row_to_workload(r) for r in rows]
        workloads.sort(key=lambda w: w["workload_id"])
        return workloads

    def get_workload(self, workload_id: str) -> dict[str, Any] | None:
        row = self._read_durable_row("workload_registrations", "workload_id", workload_id)
        return self._row_to_workload(row) if row else None

    def get_workload_by_app_id(self, app_id: str) -> dict[str, Any] | None:
        for w in self.list_workloads():
            if w["entra_app_id"] == app_id:
                return w
        return None

    def upsert_workload(self, workload: dict[str, Any]) -> dict[str, Any]:
        now = self._utc_iso()
        workload_id = workload.get("workload_id") or f"wl-{uuid.uuid4().hex[:10]}"
        created_by = str(workload.get("created_by", "system"))
        row = {
            "workload_id": workload_id,
            "name": workload["name"],
            "entra_app_id": workload["entra_app_id"],
            "uc_principal": workload["uc_principal"],
            "allowed_datasets": json.dumps(list(workload["allowed_datasets"])),
            "status": workload.get("status", "active"),
            "description": workload.get("description", ""),
            "created_by": created_by,
            "updated_at": now,
        }
        self.outbox.write_upsert(
            "workload_registrations",
            "workload_id",
            row,
            updated_at=now,
            actor=created_by,
        )
        return self._row_to_workload(row)

    def delete_workload(self, workload_id: str) -> bool:
        existing = self.get_workload(workload_id)
        if not existing:
            return False
        self.outbox.write_delete(
            "workload_registrations",
            "workload_id",
            workload_id,
            updated_at=self._utc_iso(),
        )
        return True

    # ------------------------------------------------------------------
    # UC Grants (Durable)
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_grant(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "principal": str(row["principal"]),
            "dataset_id": str(row["dataset_id"]),
            "privilege": str(row.get("privilege") or "SELECT"),
            "row_filter": _json_load_dict(row.get("row_filter_json")),
            "masked_columns": _json_load_list(row.get("masked_columns_json")),
            "status": str(row.get("status") or "active"),
            "updated_at": str(row.get("updated_at") or ""),
        }

    def get_uc_grant(self, principal: str, dataset_id: str) -> dict[str, Any] | None:
        grant_id = f"{principal}::{dataset_id}"
        row = self._read_durable_row("uc_grants", "grant_id", grant_id)
        return self._row_to_grant(row) if row else None

    def list_uc_grants_for_dataset(self, dataset_id: str) -> list[dict[str, Any]]:
        rows = self._read_durable_table("uc_grants", "grant_id")
        return [
            self._row_to_grant(r)
            for r in rows
            if str(r.get("dataset_id") or "") == dataset_id
        ]

    def set_uc_grant(
        self,
        principal: str,
        dataset_id: str,
        privilege: str = "SELECT",
        row_filter: dict[str, list[Any]] | None = None,
        masked_columns: list[str] | None = None,
        status: str = "active",
    ) -> dict[str, Any]:
        now = self._utc_iso()
        grant_id = f"{principal}::{dataset_id}"
        row = {
            "grant_id": grant_id,
            "principal": principal,
            "dataset_id": dataset_id,
            "privilege": privilege,
            "row_filter_json": json.dumps(row_filter or {}),
            "masked_columns_json": json.dumps(masked_columns or []),
            "status": status,
            "updated_at": now,
        }
        self.outbox.write_upsert("uc_grants", "grant_id", row, updated_at=now)
        return self._row_to_grant(row)

    def revoke_uc_grant(self, principal: str, dataset_id: str) -> bool:
        existing = self.get_uc_grant(principal, dataset_id)
        if not existing:
            return False
        self.set_uc_grant(
            principal=principal,
            dataset_id=dataset_id,
            privilege=existing["privilege"],
            row_filter=existing["row_filter"],
            masked_columns=existing["masked_columns"],
            status="revoked",
        )
        return True

    # ------------------------------------------------------------------
    # Quotas (Durable) & Active Executions / Rate Limits (Ephemeral Redis-Only)
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_quota(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "scope": str(row["scope"]),
            "max_concurrent_queries": int(row["max_concurrent_queries"]),
            "max_concurrent_exports": int(row["max_concurrent_exports"]),
            "max_rows_per_query": int(row["max_rows_per_query"]),
            "max_bytes_per_query": int(row["max_bytes_per_query"]),
            "query_timeout_seconds": int(row["query_timeout_seconds"]),
            "warehouse_max_concurrency": int(row["warehouse_max_concurrency"]),
            "updated_by": str(row.get("updated_by") or "system"),
            "updated_at": str(row.get("updated_at") or ""),
        }

    def get_quotas(self, scope: str = "default") -> dict[str, Any]:
        row = self._read_durable_row("quota_configs", "scope", scope)
        if not row and scope != "default":
            row = self._read_durable_row("quota_configs", "scope", "default")
        if not row:
            return {
                "scope": "default",
                "max_concurrent_queries": 4,
                "max_concurrent_exports": 2,
                "max_rows_per_query": 1000,
                "max_bytes_per_query": 2097152,
                "query_timeout_seconds": 30,
                "warehouse_max_concurrency": 16,
                "updated_by": "system",
                "updated_at": self._utc_iso(),
            }
        return self._row_to_quota(row)

    def update_quotas(self, updates: dict[str, Any], updated_by: str, scope: str = "default") -> dict[str, Any]:
        current = self.get_quotas(scope)
        now = self._utc_iso()
        merged = {**current, **updates, "scope": scope, "updated_by": updated_by, "updated_at": now}
        row = {
            "scope": scope,
            "max_concurrent_queries": int(merged["max_concurrent_queries"]),
            "max_concurrent_exports": int(merged["max_concurrent_exports"]),
            "max_rows_per_query": int(merged["max_rows_per_query"]),
            "max_bytes_per_query": int(merged["max_bytes_per_query"]),
            "query_timeout_seconds": int(merged["query_timeout_seconds"]),
            "warehouse_max_concurrency": int(merged["warehouse_max_concurrency"]),
            "updated_by": updated_by,
            "updated_at": now,
        }
        self.outbox.write_upsert(
            "quota_configs",
            "scope",
            row,
            updated_at=now,
            actor=updated_by,
        )
        return self._row_to_quota(row)

    def _acquire_redis_lock(self, key: str, ttl_seconds: int = 10) -> str | None:
        token = uuid.uuid4().hex
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if self.redis.set(key, token, ex=ttl_seconds, nx=True):
                return token
            time.sleep(0.005)
        return None

    def _release_redis_lock(self, key: str, token: str) -> None:
        self.redis.execute_if_value(key, token, lambda pipe: pipe.delete(key))

    def _prune_and_load_active_executions(self) -> dict[str, dict[str, Any]]:
        now = self._utc_iso()
        raw = self.redis.hgetall(EXECUTIONS_HASH_KEY)
        active: dict[str, dict[str, Any]] = {}
        stale_ids: list[str] = []
        for exec_id, raw_meta in raw.items():
            meta = json.loads(raw_meta)
            lease_exists = self.redis.get(f"{EXECUTION_LEASE_PREFIX}:{exec_id}") is not None
            if not lease_exists or str(meta.get("expires_at") or "") <= now:
                stale_ids.append(exec_id)
            else:
                active[exec_id] = meta
        if stale_ids:
            self.redis.hdel(EXECUTIONS_HASH_KEY, *stale_ids)
        return active

    def acquire_execution_slot(
        self,
        caller_oid: str,
        execution_type: str,
        lease_seconds: int = 60,
    ) -> tuple[bool, str | None, str | None]:
        """Atomically reserve per-caller and global warehouse execution slots in Redis."""
        now_dt = self._utc_now()
        now = self._utc_iso(now_dt)
        expires = self._utc_iso(now_dt + timedelta(seconds=lease_seconds))
        exec_id = f"exec-{uuid.uuid4().hex[:16]}"
        ttl = max(1, int(lease_seconds))

        with self._lock:
            lock_token = self._acquire_redis_lock(EXECUTION_LOCK_KEY)
            if not lock_token:
                return False, None, "warehouse_busy"
            try:
                active = self._prune_and_load_active_executions()
                quotas = self.get_quotas(caller_oid)

                caller_active = sum(
                    1
                    for meta in active.values()
                    if meta.get("caller_oid") == caller_oid and meta.get("execution_type") == execution_type
                )
                limit = (
                    int(quotas["max_concurrent_exports"])
                    if execution_type == "export"
                    else int(quotas["max_concurrent_queries"])
                )
                if caller_active >= limit:
                    return False, None, "caller_quota"

                if len(active) >= int(quotas["warehouse_max_concurrency"]):
                    return False, None, "warehouse_busy"

                meta = {
                    "execution_id": exec_id,
                    "caller_oid": caller_oid,
                    "execution_type": execution_type,
                    "started_at": now,
                    "expires_at": expires,
                }
                meta_json = json.dumps(meta)

                def queue(pipe):
                    pipe.set(f"{EXECUTION_LEASE_PREFIX}:{exec_id}", meta_json, ex=ttl)
                    pipe.hset(EXECUTIONS_HASH_KEY, exec_id, meta_json)

                if self.redis.execute_if_value(EXECUTION_LOCK_KEY, lock_token, queue) is None:
                    return False, None, "warehouse_busy"
                return True, exec_id, None
            finally:
                self._release_redis_lock(EXECUTION_LOCK_KEY, lock_token)

    def release_execution_slot(self, execution_id: str | None) -> None:
        if not execution_id:
            return
        with self._lock:
            with self.redis.pipeline(transaction=True) as pipe:
                pipe.delete(f"{EXECUTION_LEASE_PREFIX}:{execution_id}")
                pipe.hdel(EXECUTIONS_HASH_KEY, execution_id)
                pipe.execute()

    def count_active_executions(
        self,
        caller_oid: str | None = None,
        execution_type: str | None = None,
    ) -> int:
        with self._lock:
            active = self._prune_and_load_active_executions()
            return sum(
                1
                for meta in active.values()
                if (not caller_oid or meta.get("caller_oid") == caller_oid)
                and (not execution_type or meta.get("execution_type") == execution_type)
            )

    def check_rate_limit(
        self,
        caller_oid: str,
        *,
        scope: str = "api",
        limit: int = 1000,
        window_seconds: int = 60,
    ) -> tuple[bool, int]:
        """Return whether the request is allowed and how many seconds to wait if denied."""
        if limit <= 0:
            return True, 0
        window_seconds = max(1, window_seconds)
        now_ts = self._time_now()
        bucket = int(now_ts) // window_seconds
        key = f"{STATE_PREFIX}:ratelimit:{scope}:{caller_oid}:{bucket}"
        with self.redis.pipeline() as pipe:
            pipe.incr(key)
            pipe.expire(key, window_seconds + 5)
            count, _ = pipe.execute()
        if count <= limit:
            return True, 0
        return False, max(1, math.ceil((bucket + 1) * window_seconds - self._time_now()))
