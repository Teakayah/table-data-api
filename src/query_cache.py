"""Permission-safe Redis query result cache and Blue/Green daily pre-warming."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, TypeVar

from platform_core.redis_client import RedisClient, RedisError

from src.auth import CallerIdentity
from src.cache_warmup import build_warmup_specs, compute_shape_signature, resolve_overall_refresh_status
from src.cursors import build_cache_etag, compute_canonical_cache_fingerprint
from src.warehouse import DatabricksStatementExecutor, FilterCondition, QueryExecutionResult, SortSpec, WarehouseExecutor

logger = logging.getLogger("table_data_api.query_cache")

T = TypeVar("T")

_PREFIX = "table-data-api:qcache"
WARMUP_QUEUE_KEY = "table-data-api:queue:cache_warmup"
_MAX_HOT_SHAPES = 30
_WARMUP_STATUS_TTL_SECONDS = 172800  # 48h


@dataclass
class CacheLookupResult:
    """Outcome of looking up a query page in Redis."""

    status: str  # "HIT" | "STALE" | "MISS" | "BYPASS"
    result: QueryExecutionResult | None = None
    age_seconds: int = 0
    ttl_seconds: int = 0
    warmed: bool = False
    epoch: int = 0
    scope_used: str = ""
    backend_error: bool = False
    etag: str = ""


class QueryCacheService:
    """Permission-safe query result cache with stampede coalescing and daily epoch pre-warming."""

    def __init__(self, redis: RedisClient, *, results_enabled: bool = True) -> None:
        self.redis = redis
        self.results_enabled = results_enabled
        self._inflight: dict[str, asyncio.Future[Any]] = {}
        self._inflight_lock = asyncio.Lock()

    @staticmethod
    def _epoch_key(dataset_id: str) -> str:
        return f"{_PREFIX}:epoch:{dataset_id}"

    @staticmethod
    def _staging_key(dataset_id: str) -> str:
        return f"{_PREFIX}:sequence:{dataset_id}"

    @staticmethod
    def _footprint_key(dataset_id: str) -> str:
        return f"{_PREFIX}:footprint:{dataset_id}"

    @staticmethod
    def _hot_key(dataset_id: str) -> str:
        return f"{_PREFIX}:hot-shapes:{dataset_id}"

    @staticmethod
    def _ds_warmup_key(dataset_id: str) -> str:
        return f"{_PREFIX}:warmup:ds:{dataset_id}"

    @staticmethod
    def _entry_key(
        dataset_id: str,
        epoch: int,
        scope_key: str,
        fingerprint: str,
        offset: int,
    ) -> str:
        return f"{_PREFIX}:entry:v3:{dataset_id}:e{epoch}:{scope_key}:{fingerprint}:o{offset}"

    @staticmethod
    def _scope_key(caller: CallerIdentity, scope: str) -> str:
        identity = [caller.tenant_id] if scope == "group_shared" else [caller.tenant_id, caller.oid]
        return hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()

    def get_active_epoch(self, dataset_id: str) -> int:
        raw = self.redis.get(self._epoch_key(dataset_id))
        if not raw:
            return 0
        try:
            return max(0, int(raw))
        except (TypeError, ValueError):
            return 0

    def invalidate_dataset(self, dataset_id: str) -> int:
        """Atomically advance the active epoch in O(1) and reset footprint counters."""
        try:
            for _ in range(5):
                current, next_epoch = self._reserve_epoch(dataset_id)
                if self._publish_epoch(dataset_id, current, next_epoch):
                    return next_epoch
        except RedisError as exc:
            logger.warning("Cache invalidation failed for %s (%s)", dataset_id, type(exc).__name__)
        return 0

    def _reserve_epoch(self, dataset_id: str) -> tuple[int, int]:
        self.redis.set(self._epoch_key(dataset_id), "0", nx=True)
        current = self.get_active_epoch(dataset_id)
        sequence = self._staging_key(dataset_id)
        self.redis.set(sequence, str(current), nx=True)
        return current, int(self.redis.incr(sequence))

    def _publish_epoch(
        self, dataset_id: str, current: int, next_epoch: int, *, pages: int = 0,
        entry_bytes: int = 0, ttl: int = 60,
    ) -> bool:
        if next_epoch <= current:
            return False
        epoch_key = self._epoch_key(dataset_id)
        footprint = self._footprint_key(dataset_id)

        def publish(pipe):
            pipe.set(epoch_key, str(next_epoch))
            pipe.delete(footprint)
            if pages:
                pipe.hset(footprint, "entries", str(pages))
                pipe.hset(footprint, "bytes", str(entry_bytes))
                pipe.expire(footprint, ttl)

        return self.redis.execute_if_value(epoch_key, str(current), publish) is not None

    def get_dataset_footprint(self, dataset_id: str) -> dict[str, int]:
        try:
            raw = self.redis.hgetall(self._footprint_key(dataset_id))
        except RedisError:
            return {"entries": 0, "bytes": 0}
        return {
            "entries": int(raw.get("entries") or 0),
            "bytes": int(raw.get("bytes") or 0),
        }

    def get_last_warmup_summary(self) -> dict[str, Any] | None:
        try:
            raw = self.redis.get(f"{_PREFIX}:warmup:last")
            return json.loads(raw) if raw else None
        except (RedisError, ValueError):
            return None

    def get_dataset_warmup_summary(self, dataset_id: str) -> dict[str, Any] | None:
        try:
            raw = self.redis.get(self._ds_warmup_key(dataset_id))
            return json.loads(raw) if raw else None
        except (RedisError, ValueError):
            return None

    @staticmethod
    def _shape_signature(
        columns: list[str],
        filters: list[dict[str, Any]],
        page_size: int,
        order_by: list[dict[str, Any]] | None = None,
    ) -> str:
        return compute_shape_signature(columns, filters, page_size, order_by)

    @staticmethod
    def reproject_rows(rows: list[dict[str, Any]], columns: list[str]) -> list[dict[str, Any]]:
        """Re-order row dictionary keys to match the caller's requested column order."""
        return [{col: row[col] for col in columns if col in row} for row in rows]

    def build_etag_for_result(
        self,
        *,
        caller: CallerIdentity,
        policy: dict[str, Any],
        fingerprint: str,
        offset: int = 0,
        effective_scope: str | None = None,
        epoch: int | None = None,
    ) -> str:
        dataset_id = policy["dataset_id"]
        resolved_epoch = self.get_active_epoch(dataset_id) if epoch is None else epoch
        scope_val = effective_scope or policy.get("cache_scope") or "caller_private"
        scope_key = self._scope_key(caller, scope_val)
        return build_cache_etag(dataset_id, resolved_epoch, scope_key, fingerprint, offset)

    def record_hot_query(
        self,
        dataset_id: str,
        *,
        columns: list[str],
        filters: list[dict[str, Any]],
        page_size: int,
    ) -> None:
        """Record a normalized query shape (zero row values/PII) bounded to top 30 per dataset."""
        shape_filters = [{"column": f["column"], "op": f["op"]} for f in filters]
        shape_id = self._shape_signature(columns, shape_filters, page_size)
        hot_key = self._hot_key(dataset_id)
        try:
            with self.redis.pipeline(transaction=False) as pipe:
                pipe.delete(f"{_PREFIX}:hot:{dataset_id}")
                pipe.hget(hot_key, shape_id)
                _, existing_raw = pipe.execute()
            count = (json.loads(existing_raw).get("count", 0) + 1) if existing_raw else 1
            entry = {
                "shape_id": shape_id,
                "columns": columns,
                "filters": shape_filters,
                "page_size": page_size,
                "count": count,
                "last_seen": datetime.now(timezone.utc).isoformat(),
            }
            with self.redis.pipeline(transaction=False) as pipe:
                pipe.hset(hot_key, shape_id, json.dumps(entry, separators=(",", ":")))
                pipe.expire(hot_key, _WARMUP_STATUS_TTL_SECONDS)
                pipe.hgetall(hot_key)
                _, _, all_shapes = pipe.execute()
            if len(all_shapes) > _MAX_HOT_SHAPES:
                parsed = []
                for k, v in all_shapes.items():
                    try:
                        parsed.append((k, int(json.loads(v).get("count", 0))))
                    except (ValueError, TypeError):
                        parsed.append((k, 0))
                parsed.sort(key=lambda item: item[1])
                to_drop = [k for k, _ in parsed[: len(parsed) - _MAX_HOT_SHAPES]]
                if to_drop:
                    self.redis.hdel(hot_key, *to_drop)
        except (RedisError, ValueError):
            return

    def get_hot_queries(self, dataset_id: str, *, limit: int = 10) -> list[dict[str, Any]]:
        try:
            self.redis.delete(f"{_PREFIX}:hot:{dataset_id}")
            raw = self.redis.hgetall(self._hot_key(dataset_id))
        except RedisError:
            return []
        items: list[dict[str, Any]] = []
        for val in raw.values():
            try:
                items.append(json.loads(val))
            except ValueError:
                continue
        items.sort(key=lambda item: (-int(item.get("count") or 0), str(item.get("shape_id") or "")))
        return items[: max(0, limit)]

    def lookup(
        self,
        *,
        caller: CallerIdentity,
        policy: dict[str, Any],
        fingerprint: str,
        offset: int,
        snapshot_id: str | None = None,
    ) -> CacheLookupResult:
        dataset_id = policy["dataset_id"]
        ttl = int(policy.get("cache_ttl_seconds") or 0)
        swr = int(policy.get("stale_while_revalidate_seconds") or 0)
        if not self.results_enabled or not policy.get("cache_enabled", True) or ttl <= 0:
            return CacheLookupResult(status="BYPASS", ttl_seconds=0)

        try:
            epoch = self.get_active_epoch(dataset_id)
            private_scope = self._scope_key(caller, "caller_private")
            private_key = self._entry_key(dataset_id, epoch, private_scope, fingerprint, offset)
            used_scope = private_scope
            if policy.get("cache_scope") == "group_shared":
                shared_scope = self._scope_key(caller, "group_shared")
                with self.redis.pipeline(transaction=False) as pipe:
                    pipe.get(private_key)
                    pipe.get(self._entry_key(dataset_id, epoch, shared_scope, fingerprint, offset))
                    raw_entry, shared_entry = pipe.execute()
                if raw_entry is None:
                    raw_entry, used_scope = shared_entry, shared_scope
            else:
                raw_entry = self.redis.get(private_key)
        except RedisError as exc:
            logger.warning("Query cache lookup failed for %s (%s)", dataset_id, type(exc).__name__)
            return CacheLookupResult(status="BYPASS", ttl_seconds=ttl, backend_error=True)

        if raw_entry is None:
            return CacheLookupResult(status="MISS", ttl_seconds=ttl, epoch=epoch)

        try:
            payload = json.loads(raw_entry)
        except ValueError:
            return CacheLookupResult(status="MISS", ttl_seconds=ttl, epoch=epoch)

        if snapshot_id is not None and payload.get("snapshot_id") != snapshot_id:
            return CacheLookupResult(status="MISS", ttl_seconds=ttl, epoch=epoch)

        cached_at = float(payload.get("cached_at") or 0.0)
        entry_ttl = int(payload.get("ttl") or ttl)
        age = max(0, int(time.time() - cached_at))
        if age <= entry_ttl:
            hit_status = "HIT"
        elif swr > 0 and age <= entry_ttl + swr:
            hit_status = "STALE"
        else:
            return CacheLookupResult(status="MISS", ttl_seconds=ttl, epoch=epoch)

        result = QueryExecutionResult(
            query_id=str(payload["query_id"]),
            snapshot_id=str(payload["snapshot_id"]),
            columns=list(payload["columns"]),
            rows=list(payload["rows"]),
            has_more=bool(payload["has_more"]),
            masked_columns=list(payload.get("masked_columns") or []),
            applied_row_filters=dict(payload.get("applied_row_filters") or {}),
            byte_count=int(payload.get("byte_count") or 0),
        )
        return CacheLookupResult(
            status=hit_status,
            result=result,
            age_seconds=age,
            ttl_seconds=entry_ttl,
            warmed=bool(payload.get("warmed", False)),
            epoch=epoch,
            scope_used=used_scope,
            etag=build_cache_etag(dataset_id, epoch, used_scope, fingerprint, offset),
        )

    def _serialize_entry(
        self,
        result: QueryExecutionResult,
        *,
        ttl: int,
        warmed: bool,
    ) -> str:
        return json.dumps(
            {
                "cached_at": time.time(),
                "ttl": ttl,
                "warmed": warmed,
                "query_id": result.query_id,
                "snapshot_id": result.snapshot_id,
                "columns": result.columns,
                "rows": result.rows,
                "has_more": result.has_more,
                "masked_columns": result.masked_columns,
                "applied_row_filters": result.applied_row_filters,
                "byte_count": result.byte_count,
            },
            separators=(",", ":"),
        )

    def _bump_footprint(self, dataset_id: str, entry_bytes: int, ttl: int) -> None:
        fp_key = self._footprint_key(dataset_id)
        try:
            with self.redis.pipeline(transaction=False) as pipe:
                pipe.hget(fp_key, "entries")
                pipe.hget(fp_key, "bytes")
                cur_entries, cur_bytes = pipe.execute()
            next_entries = int(cur_entries or 0) + 1
            next_bytes = int(cur_bytes or 0) + entry_bytes
            with self.redis.pipeline(transaction=False) as pipe:
                pipe.hset(fp_key, "entries", str(next_entries))
                pipe.hset(fp_key, "bytes", str(next_bytes))
                pipe.expire(fp_key, max(60, ttl))
                pipe.execute()
        except RedisError:
            return

    def store_result(
        self,
        *,
        caller: CallerIdentity,
        policy: dict[str, Any],
        fingerprint: str,
        offset: int,
        result: QueryExecutionResult,
        epoch: int | None = None,
        warmed: bool = False,
    ) -> str:
        """Persist a query result honoring byte caps and automatic RLS/masking downgrade.

        Returns the effective outcome: ``"caller_private"``, ``"group_shared"``, ``"BYPASS"``,
        or ``"ERROR"``.
        """
        ttl = int(policy.get("cache_ttl_seconds") or 0)
        swr = int(policy.get("stale_while_revalidate_seconds") or 0)
        max_bytes = int(policy.get("cache_max_entry_bytes") or 1048576)
        if not self.results_enabled or not policy.get("cache_enabled", True) or ttl <= 0:
            return "BYPASS"

        serialized = self._serialize_entry(result, ttl=ttl, warmed=warmed)
        entry_bytes = max(int(result.byte_count or 0), len(serialized.encode("utf-8")))
        if entry_bytes > max_bytes:
            return "BYPASS"

        dataset_id = policy["dataset_id"]
        has_rls_or_mask = bool(result.applied_row_filters) or bool(result.masked_columns)
        if policy.get("cache_scope") == "group_shared" and not has_rls_or_mask:
            effective_scope = "group_shared"
        else:
            effective_scope = "caller_private"
        scope_key = self._scope_key(caller, effective_scope)

        target_epoch = self.get_active_epoch(dataset_id) if epoch is None else epoch
        redis_ttl = max(1, ttl + swr)
        key = self._entry_key(dataset_id, target_epoch, scope_key, fingerprint, offset)
        try:
            self.redis.set(key, serialized, ex=redis_ttl)
            self._bump_footprint(dataset_id, entry_bytes, redis_ttl)
        except RedisError as exc:
            logger.warning("Query cache store failed for %s (%s)", dataset_id, type(exc).__name__)
            return "ERROR"
        return effective_scope

    async def execute_coalesced(
        self,
        flight_key: str,
        loader: Callable[[], Awaitable[T]],
    ) -> tuple[T, bool]:
        """Single-flight coalesce concurrent misses on ``flight_key`` to avoid stampedes."""
        is_leader = False
        async with self._inflight_lock:
            fut = self._inflight.get(flight_key)
            if fut is None:
                fut = asyncio.get_running_loop().create_future()
                self._inflight[flight_key] = fut
                is_leader = True

        if not is_leader:
            res = await asyncio.shield(fut)
            return res, True

        try:
            res = await loader()
            if not fut.done():
                fut.set_result(res)
            return res, False
        except BaseException as exc:
            if not fut.done():
                fut.set_exception(exc)
                fut.exception()
            raise
        finally:
            async with self._inflight_lock:
                if self._inflight.get(flight_key) is fut:
                    self._inflight.pop(flight_key, None)

    def _build_warmup_specs(self, policy: dict[str, Any]) -> list[dict[str, Any]]:
        top_n = int(policy.get("auto_warm_top_n") or 0)
        hot_queries = self.get_hot_queries(policy["dataset_id"], limit=top_n) if top_n > 0 else []
        return build_warmup_specs(policy, hot_queries=hot_queries)

    async def _warm_single_spec(
        self,
        *,
        spec: dict[str, Any],
        dataset_id: str,
        policy: dict[str, Any],
        caller: CallerIdentity,
        warehouse: Any,
        max_rows_per_query: int,
        query_timeout_seconds: int,
        next_epoch: int,
        ttl: int,
        swr: int,
    ) -> tuple[int, int, int, int, str | None]:
        pages_warmed = 0
        skipped_rls = 0
        warmed_bytes = 0
        query_had_pages = False
        try:
            filters = [FilterCondition.model_validate(f) for f in spec["filters"]]
            order_specs = [SortSpec.model_validate(s) for s in (spec.get("order_by") or [])]
            effective_ps = min(int(spec["page_size"]), int(policy["max_page_size"]), int(max_rows_per_query))
            fp = compute_canonical_cache_fingerprint(
                table_full_name=dataset_id,
                columns=spec["columns"],
                filters=[f.model_dump(mode="json") for f in filters],
                page_size=effective_ps,
                order_by=[s.model_dump(mode="json") for s in order_specs],
                operation="query",
            )
            offset = 0
            snapshot_id: str | None = None
            extra_kwargs: dict[str, Any] = {"order_by": order_specs} if order_specs else {}
            for _ in range(int(spec["max_pages"])):
                res = await warehouse.execute_query(
                    caller=caller,
                    scoped_token="synthetic-scoped-token:admin_principals",
                    catalog=policy["catalog_name"],
                    schema=policy["schema_name"],
                    table=policy["table_name"],
                    columns=spec["columns"],
                    filters=filters,
                    offset=offset,
                    limit=effective_ps,
                    timeout_seconds=query_timeout_seconds,
                    snapshot_id=snapshot_id,
                    **extra_kwargs,
                )
                snapshot_id = res.snapshot_id
                if res.applied_row_filters or res.masked_columns:
                    skipped_rls += 1
                    break
                serialized = self._serialize_entry(res, ttl=ttl, warmed=True)
                entry_bytes = max(int(res.byte_count or 0), len(serialized.encode("utf-8")))
                if entry_bytes > int(policy.get("cache_max_entry_bytes") or 1048576):
                    return pages_warmed, 0, skipped_rls, warmed_bytes, f"{spec['name']}:page_too_large"
                scope_key = self._scope_key(caller, "group_shared")
                key = self._entry_key(dataset_id, next_epoch, scope_key, fp, offset)
                self.redis.set(key, serialized, ex=max(1, ttl + swr))
                pages_warmed += 1
                warmed_bytes += entry_bytes
                query_had_pages = True
                if not res.has_more or not res.rows:
                    break
                offset += len(res.rows)
        except Exception as exc:
            return pages_warmed, 0, skipped_rls, warmed_bytes, f"{spec['name']}:{type(exc).__name__}"
        return pages_warmed, 1 if query_had_pages else 0, skipped_rls, warmed_bytes, None

    def _preflight_warm_gate(
        self,
        *,
        dataset_id: str,
        policy: dict[str, Any],
        warehouse: Any,
        ttl: int,
        trigger: str,
        uc_grants: list[dict[str, Any]] | None,
        dq_status: str | None,
        start_ts: float,
        completed_at: str,
    ) -> dict[str, Any] | None:
        if policy.get("approval_status") != "approved":
            return {"dataset_id": dataset_id, "status": "skipped_unapproved", "pages_warmed": 0}
        if not self.results_enabled or isinstance(warehouse, DatabricksStatementExecutor):
            return {"dataset_id": dataset_id, "status": "skipped_live_backend", "pages_warmed": 0}
        normalized_dq = str(dq_status).strip().upper() if dq_status is not None else ""
        if policy.get("require_dq_pass") and normalized_dq != "PASS":
            prior_epoch = self.get_active_epoch(dataset_id)
            dq_label = dq_status or "UNKNOWN"
            summary = {
                "dataset_id": dataset_id,
                "status": "held_dq_failed",
                "dq_status": dq_label,
                "pages_warmed": 0,
                "queries_warmed": 0,
                "skipped_rls": 0,
                "errors": [f"DQ status '{dq_label}' does not meet PASS requirement; retaining prior epoch"],
                "duration_ms": int((time.monotonic() - start_ts) * 1000),
                "active_epoch": prior_epoch,
                "completed_at": completed_at,
                "trigger": trigger,
            }
            self.redis.set(self._ds_warmup_key(dataset_id), json.dumps(summary), ex=_WARMUP_STATUS_TTL_SECONDS)
            return summary
        if not policy.get("cache_enabled", True) or ttl <= 0:
            epoch = self.invalidate_dataset(dataset_id)
            return {
                "dataset_id": dataset_id,
                "status": "invalidated_uncached" if epoch else "failed",
                "pages_warmed": 0,
                "active_epoch": epoch,
            }
        has_grant_rls = (uc_grants is None) or any(
            g.get("status") == "active" and (bool(g.get("row_filter")) or bool(g.get("masked_columns")))
            for g in uc_grants
        )
        if policy.get("cache_scope") != "group_shared" or has_grant_rls:
            epoch = self.invalidate_dataset(dataset_id)
            summary = {
                "dataset_id": dataset_id,
                "status": "invalidated_private" if epoch else "failed",
                "pages_warmed": 0,
                "queries_warmed": 0,
                "skipped_rls": 1 if has_grant_rls else 0,
                "errors": [],
                "duration_ms": int((time.monotonic() - start_ts) * 1000),
                "active_epoch": epoch,
                "completed_at": completed_at,
                "trigger": trigger,
            }
            self.redis.set(self._ds_warmup_key(dataset_id), json.dumps(summary), ex=_WARMUP_STATUS_TTL_SECONDS)
            return summary
        return None

    async def warm_dataset(
        self,
        *,
        dataset_id: str,
        policy: dict[str, Any],
        warehouse: WarehouseExecutor,
        max_rows_per_query: int = 1000,
        query_timeout_seconds: int = 30,
        tenant_id: str = "00000000-0000-0000-0000-000000000000",
        trigger: str = "manual",
        uc_grants: list[dict[str, Any]] | None = None,
        dq_status: str | None = None,
    ) -> dict[str, Any]:
        """Execute Blue/Green pre-warming into ``staging_epoch`` and atomically flip active epoch."""
        start_ts = time.monotonic()
        completed_at = datetime.now(timezone.utc).isoformat()
        ttl = int(policy.get("cache_ttl_seconds") or 0)
        swr = int(policy.get("stale_while_revalidate_seconds") or 0)
        if preflight := self._preflight_warm_gate(
            dataset_id=dataset_id, policy=policy, warehouse=warehouse, ttl=ttl,
            trigger=trigger, uc_grants=uc_grants, dq_status=dq_status,
            start_ts=start_ts, completed_at=completed_at,
        ):
            return preflight

        current_epoch, next_epoch = self._reserve_epoch(dataset_id)
        specs = self._build_warmup_specs(policy)

        caller = CallerIdentity(
            caller_type="admin",
            oid="oid-cache-warmer",
            sub="oid-cache-warmer",
            email="cache-warmer@system.local",
            name="System Cache Warmer",
            tenant_id=tenant_id or "00000000-0000-0000-0000-000000000000",
            uc_principal="admin_principals",
            scopes=("TableData.Read",),
            groups=tuple(policy.get("allowed_entra_groups") or ()),
            amr=("mfa",),
            admin_roles=("admin",),
            is_mock=True,
        )

        pages_warmed = 0
        queries_warmed = 0
        skipped_rls = 0
        warmed_bytes = 0
        errors: list[str] = []
        for spec in specs:
            p_w, q_w, r_w, b_w, err = await self._warm_single_spec(
                spec=spec,
                dataset_id=dataset_id,
                policy=policy,
                caller=caller,
                warehouse=warehouse,
                max_rows_per_query=max_rows_per_query,
                query_timeout_seconds=query_timeout_seconds,
                next_epoch=next_epoch,
                ttl=ttl,
                swr=swr,
            )
            pages_warmed += p_w
            queries_warmed += q_w
            skipped_rls += r_w
            warmed_bytes += b_w
            if err:
                errors.append(err)

        if errors:
            status_str = "failed"
        elif not pages_warmed or skipped_rls:
            status_str = "skipped_no_pages"
        elif self._publish_epoch(
            dataset_id, current_epoch, next_epoch, pages=pages_warmed,
            entry_bytes=warmed_bytes, ttl=max(60, ttl + swr),
        ):
            status_str = "completed"
        else:
            status_str = "superseded"

        summary = {
            "dataset_id": dataset_id,
            "status": status_str,
            "pages_warmed": pages_warmed if status_str == "completed" else 0,
            "queries_warmed": queries_warmed if status_str == "completed" else 0,
            "skipped_rls": skipped_rls,
            "errors": errors,
            "duration_ms": int((time.monotonic() - start_ts) * 1000),
            "active_epoch": self.get_active_epoch(dataset_id),
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "trigger": trigger,
        }
        self.redis.set(self._ds_warmup_key(dataset_id), json.dumps(summary), ex=_WARMUP_STATUS_TTL_SECONDS)
        return summary

    async def refresh_all(
        self,
        *,
        policies: list[dict[str, Any]],
        warehouse: WarehouseExecutor,
        dataset_ids: list[str] | None = None,
        max_rows_per_query: int = 1000,
        query_timeout_seconds: int = 30,
        tenant_id: str = "00000000-0000-0000-0000-000000000000",
        trigger: str = "daily_etl",
        grants_by_dataset: dict[str, list[dict[str, Any]]] | None = None,
        dq_status_by_dataset: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Run Blue/Green cache refresh across selected or all approved datasets."""
        start_ts = time.monotonic()
        target_set = set(dataset_ids) if dataset_ids else None
        selected = [
            p for p in policies
            if p.get("approval_status") == "approved"
            and (target_set is None or p["dataset_id"] in target_set)
        ]
        results: list[dict[str, Any]] = []
        for pol in selected:
            ds_id = pol["dataset_id"]
            res = await self.warm_dataset(
                dataset_id=ds_id,
                policy=pol,
                warehouse=warehouse,
                max_rows_per_query=max_rows_per_query,
                query_timeout_seconds=query_timeout_seconds,
                tenant_id=tenant_id,
                trigger=trigger,
                uc_grants=(grants_by_dataset or {}).get(ds_id),
                dq_status=(dq_status_by_dataset or {}).get(ds_id),
            )
            results.append(res)

        total_pages = sum(int(r.get("pages_warmed") or 0) for r in results)
        overall_status = self._resolve_overall_refresh_status(results)

        summary = {
            "status": overall_status,
            "trigger": trigger,
            "datasets_processed": len(results),
            "pages_warmed": total_pages,
            "duration_ms": int((time.monotonic() - start_ts) * 1000),
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "results": results,
        }
        self.redis.set(f"{_PREFIX}:warmup:last", json.dumps(summary), ex=_WARMUP_STATUS_TTL_SECONDS)
        return summary

    @staticmethod
    def _resolve_overall_refresh_status(results: list[dict[str, Any]]) -> str:
        return resolve_overall_refresh_status(results)

    def enqueue_warmup(
        self,
        *,
        dataset_ids: list[str] | None,
        trigger: str,
        requested_by: str,
        dq_status_by_dataset: dict[str, str] | None = None,
    ) -> str:
        job_id = f"warm-{uuid.uuid4().hex[:12]}"
        payload = {
            "job_id": job_id,
            "dataset_ids": dataset_ids,
            "trigger": trigger,
            "requested_by": requested_by,
            "dq_status_by_dataset": dq_status_by_dataset or {},
            "enqueued_at": datetime.now(timezone.utc).isoformat(),
        }
        self.redis.rpush(WARMUP_QUEUE_KEY, json.dumps(payload))
        return job_id

    def pop_warmup_job(self) -> dict[str, Any] | None:
        raw = self.redis.lpop(WARMUP_QUEUE_KEY)
        if not raw or isinstance(raw, list):
            return None
        try:
            return json.loads(raw)
        except ValueError:
            return None
