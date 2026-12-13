"""Replica-wide API telemetry and worker alerts backed by the service's Redis."""

from __future__ import annotations

import asyncio
import json
import logging
import math
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from platform_core.notifications import NotificationFeed
from platform_core.redis_client import RedisClient, RedisError
from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

if TYPE_CHECKING:
    from src.query_cache import QueryCacheService
    from src.store import StateStore

logger = logging.getLogger("uvicorn.error.table_data_api.monitoring")
_PREFIX = "table-data-api:monitor"
_ERROR_STREAM = f"{_PREFIX}:errors"
_ERROR_RETENTION_SECONDS = 900
_ERROR_LIMIT = 100
_WINDOW_MINUTES = 5
_TREND_RETENTION_MINUTES = 60
_BUCKET_LIMITS_MS = (10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000, 60000)
_CACHE_OUTCOMES = frozenset({"hit_warmed", "hit_ondemand", "miss", "stale", "bypass", "backend_error"})
_REQUEST_ROUTES = frozenset({
    ("GET", "/api/v1/tables"),
    ("POST", "/api/v1/tables/{catalog}/{schema}/{table}/query"),
    ("POST", "/api/v1/exports"),
    ("GET", "/api/v1/exports/{job_id}"),
    ("GET", "/api/v1/exports/{job_id}/download"),
    ("POST", "/api/v1/exports/{job_id}/cancel"),
})


def incident_feed(redis: RedisClient, environment: str) -> NotificationFeed:
    return NotificationFeed(redis, namespace="table-data-api", topic="incidents", environment=environment)


def record_request(
    redis: RedisClient, method: str, route: str, code: int, elapsed_ms: float, correlation_id: str = "",
) -> None:
    # Index only fixed route templates and bounded status/latency buckets. All replicas
    # increment the same counters, so none of the counts or percentiles are averaged.
    now = int(time.time())
    bucket = now // 60
    index = f"{_PREFIX}:requests:{bucket}"
    latency_bin = next((limit for limit in _BUCKET_LIMITS_MS if elapsed_ms <= limit), 0)
    field = f"{method} {route} {code} {latency_bin}"
    key = f"{index}:{field}"
    with redis.pipeline() as pipe:
        pipe.hset(index, field, "1")
        pipe.incr(key)
        pipe.expire(key, 60 * (_TREND_RETENTION_MINUTES + 1))
        pipe.expire(index, 60 * (_TREND_RETENTION_MINUTES + 1))
        if code >= 400 and correlation_id:
            pipe.xadd(
                _ERROR_STREAM,
                {
                    "method": method, "route": route, "status": code, "correlation_id": correlation_id,
                    "timestamp": now,
                },
                maxlen=_ERROR_LIMIT,
            )
            pipe.expire(_ERROR_STREAM, _ERROR_RETENTION_SECONDS)
        pipe.execute()


def _request_samples(redis: RedisClient, buckets: range) -> list[tuple[int, str, str, int, int, int]]:
    indexes = [f"{_PREFIX}:requests:{bucket}" for bucket in buckets]
    with redis.pipeline(transaction=False) as pipe:
        for index in indexes:
            pipe.hgetall(index)
        fields = [
            (minute, index, field)
            for minute, index, batch in zip(buckets, indexes, pipe.execute())
            for field in batch
        ]
    if not fields:
        return []
    with redis.pipeline(transaction=False) as pipe:
        for _, index, field in fields:
            pipe.get(f"{index}:{field}")
        samples = pipe.execute()

    result = []
    for (minute, _, field), count in zip(fields, samples):
        if count is None:
            continue
        method, route, code, latency = field.split()
        result.append((minute, method, route, int(code), int(latency), int(count)))
    return result


def _p95(histogram: Counter[int], total: int) -> int | None:
    rank = math.ceil(total * 0.95)
    for upper in _BUCKET_LIMITS_MS:
        rank -= histogram[upper]
        if rank <= 0:
            return upper
    return None


def record_cache_event(
    redis: RedisClient,
    *,
    dataset_id: str,
    outcome: str,
    elapsed_ms: float,
    coalesced: bool = False,
) -> None:
    """Record bounded per-dataset query cache outcome and latency bin in Redis."""
    if outcome not in _CACHE_OUTCOMES:
        return
    clean_ds = dataset_id.replace(" ", "_") or "unknown"
    bucket = int(time.time()) // 60
    index = f"{_PREFIX}:cache:{bucket}"
    latency_bin = next((limit for limit in _BUCKET_LIMITS_MS if elapsed_ms <= limit), 0)
    field = f"{clean_ds} {outcome} {latency_bin} {1 if coalesced else 0}"
    key = f"{index}:{field}"
    ttl = 60 * (_TREND_RETENTION_MINUTES + 1)
    with redis.pipeline() as pipe:
        pipe.hset(index, field, "1")
        pipe.incr(key)
        pipe.expire(key, ttl)
        pipe.expire(index, ttl)
        pipe.execute()


def _cache_samples(
    redis: RedisClient, buckets: range,
) -> list[tuple[int, str, str, int, int, int]]:
    indexes = [f"{_PREFIX}:cache:{bucket}" for bucket in buckets]
    with redis.pipeline(transaction=False) as pipe:
        for index in indexes:
            pipe.hgetall(index)
        fields = [
            (minute, index, field)
            for minute, index, batch in zip(buckets, indexes, pipe.execute())
            for field in batch
        ]
    if not fields:
        return []
    with redis.pipeline(transaction=False) as pipe:
        for _, index, field in fields:
            pipe.get(f"{index}:{field}")
        samples = pipe.execute()

    result: list[tuple[int, str, str, int, int, int]] = []
    for (minute, _, field), count in zip(fields, samples):
        if count is None:
            continue
        parts = field.split()
        if len(parts) != 4:
            continue
        ds_id, outcome, latency, coalesced_flag = parts
        result.append((minute, ds_id, outcome, int(latency), int(coalesced_flag), int(count)))
    return result


def _summarize_cache_bucket(samples: list[tuple[int, str, str, int, int, int]]) -> dict[str, Any]:
    counts: Counter[str] = Counter()
    coalesced_total = 0
    hit_lat: Counter[int] = Counter()
    miss_lat: Counter[int] = Counter()
    for _, _, outcome, latency, coalesced_flag, count in samples:
        counts[outcome] += count
        if coalesced_flag:
            coalesced_total += count
        if outcome in {"hit_warmed", "hit_ondemand", "stale"}:
            hit_lat[latency] += count
        elif outcome == "miss":
            miss_lat[latency] += count

    hits_warmed = counts["hit_warmed"]
    hits_ondemand = counts["hit_ondemand"]
    stale_hits = counts["stale"]
    misses = counts["miss"]
    bypasses = counts["bypass"]
    backend_errors = counts["backend_error"]
    hits_total = hits_warmed + hits_ondemand
    served_from_cache = hits_total + stale_hits
    eligible = served_from_cache + misses
    total_requests = eligible + bypasses + backend_errors
    hit_rate_pct = round(served_from_cache * 100 / eligible, 2) if eligible else 0.0
    warmup_coverage_pct = round(hits_warmed * 100 / served_from_cache, 2) if served_from_cache else 0.0
    hit_p95 = _p95(hit_lat, served_from_cache) if served_from_cache else None
    miss_p95 = _p95(miss_lat, misses) if misses else None
    latency_saved = (
        max(0, miss_p95 - hit_p95)
        if hit_p95 is not None and miss_p95 is not None
        else None
    )
    avoided_queries = served_from_cache + coalesced_total
    per_query_ms_saved = latency_saved if latency_saved is not None else (250 if avoided_queries > 0 else 0)
    total_ms_saved = per_query_ms_saved * avoided_queries
    estimated_warehouse_seconds_saved = round(total_ms_saved / 1000.0, 2)
    estimated_dbu_saved = round((total_ms_saved / 3_600_000.0) * 4.0, 4)
    return {
        "requests": total_requests,
        "hits_total": hits_total,
        "hits_warmed": hits_warmed,
        "hits_ondemand": hits_ondemand,
        "misses": misses,
        "stale_hits": stale_hits,
        "bypasses": bypasses,
        "backend_errors": backend_errors,
        "coalesced": coalesced_total,
        "warehouse_queries_avoided": avoided_queries,
        "hit_rate_pct": hit_rate_pct,
        "warmup_coverage_pct": warmup_coverage_pct,
        "hit_p95_ms": hit_p95,
        "miss_p95_ms": miss_p95,
        "latency_saved_ms": latency_saved,
        "estimated_warehouse_seconds_saved": estimated_warehouse_seconds_saved,
        "estimated_dbu_saved": estimated_dbu_saved,
    }


def _read_schema_drift(redis: RedisClient) -> dict[str, Any]:
    raw = redis.get(f"{_PREFIX}:schema_drift")
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except ValueError:
        return {}


def _cache_trend(
    samples: list[tuple[int, str, str, int, int, int]],
    *,
    minute: int,
    minutes: int,
) -> dict[str, Any]:
    by_bucket: dict[int, list[tuple[int, str, str, int, int, int]]] = defaultdict(list)
    for sample in samples:
        if minute - minutes <= sample[0] < minute:
            by_bucket[sample[0]].append(sample)
    points: list[dict[str, Any]] = []
    if samples:
        start_bucket = max(minute - minutes, min(s[0] for s in samples))
        for bucket in range(start_bucket, minute):
            stats = _summarize_cache_bucket(by_bucket.get(bucket, []))
            points.append({
                "minute": datetime.fromtimestamp(bucket * 60, timezone.utc).isoformat(),
                "requests": stats["requests"],
                "hit_rate_pct": stats["hit_rate_pct"] if stats["requests"] else None,
                "hit_p95_ms": stats["hit_p95_ms"],
                "miss_p95_ms": stats["miss_p95_ms"],
                "warehouse_queries_avoided": stats["warehouse_queries_avoided"],
            })
    return {"window_minutes": minutes, "series": points}


def cache_metrics(
    redis: RedisClient,
    *,
    datasets: list[dict[str, Any]],
    query_cache: QueryCacheService,
    trend_minutes: int | None = None,
) -> dict[str, Any]:
    """Build global, per-dataset, warmup, and trend telemetry for the query cache."""
    end = int(time.time()) // 60 + 1
    samples = _cache_samples(redis, range(end - _TREND_RETENTION_MINUTES, end))
    global_summary = _summarize_cache_bucket(samples)

    by_dataset: dict[str, list[tuple[int, str, str, int, int, int]]] = defaultdict(list)
    for sample in samples:
        by_dataset[sample[1]].append(sample)

    total_entries = 0
    total_bytes = 0
    schema_drift = _read_schema_drift(redis)
    per_dataset: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for pol in datasets:
        ds_id = pol["dataset_id"]
        seen_ids.add(ds_id)
        footprint = query_cache.get_dataset_footprint(ds_id)
        total_entries += footprint["entries"]
        total_bytes += footprint["bytes"]
        ds_warm = query_cache.get_dataset_warmup_summary(ds_id) or {}
        ds_stats = _summarize_cache_bucket(by_dataset.get(ds_id, []))
        per_dataset.append({
            "dataset_id": ds_id,
            "permission_mode": pol.get("permission_mode", "catalog_sync"),
            "cache_enabled": bool(pol.get("cache_enabled", True)),
            "cache_scope": pol.get("cache_scope", "caller_private"),
            "cache_ttl_seconds": int(pol.get("cache_ttl_seconds") or 0),
            "warmup_enabled": bool(pol.get("warmup_enabled", False)),
            "auto_warm_top_n": int(pol.get("auto_warm_top_n") or 0),
            "require_dq_pass": bool(pol.get("require_dq_pass", False)),
            "active_epoch": query_cache.get_active_epoch(ds_id),
            "cached_entries": footprint["entries"],
            "cached_bytes": footprint["bytes"],
            "warmup_status": ds_warm.get("status", "idle"),
            "dq_status": ds_warm.get("dq_status"),
            "warmup_pages": ds_warm.get("pages_warmed", 0),
            "warmup_completed_at": ds_warm.get("completed_at"),
            "schema_drift": ds_id in schema_drift,
            **ds_stats,
        })

    for ds_id, ds_samples in sorted(by_dataset.items()):
        if ds_id in seen_ids:
            continue
        ds_stats = _summarize_cache_bucket(ds_samples)
        per_dataset.append({
            "dataset_id": ds_id,
            "permission_mode": "unknown",
            "cache_enabled": True,
            "cache_scope": "unknown",
            "cache_ttl_seconds": 0,
            "warmup_enabled": False,
            "auto_warm_top_n": 0,
            "require_dq_pass": False,
            "active_epoch": query_cache.get_active_epoch(ds_id),
            "cached_entries": 0,
            "cached_bytes": 0,
            "warmup_status": "idle",
            "dq_status": None,
            "warmup_pages": 0,
            "warmup_completed_at": None,
            "schema_drift": ds_id in schema_drift,
            **ds_stats,
        })

    global_summary["total_cached_entries"] = total_entries
    global_summary["total_cached_bytes"] = total_bytes
    out: dict[str, Any] = {
        "cache_summary": global_summary,
        "dataset_cache_metrics": per_dataset,
        "warmup_summary": query_cache.get_last_warmup_summary(),
        "schema_drift_datasets": schema_drift,
        "dq_held_datasets": [d["dataset_id"] for d in per_dataset if d["warmup_status"] == "held_dq_failed"],
    }
    if trend_minutes is not None:
        out["cache_trend"] = _cache_trend(samples, minute=end - 1, minutes=trend_minutes)
    return out


def _traffic(redis: RedisClient, buckets: range) -> list[dict[str, Any]]:
    statuses: dict[tuple[str, str], Counter[int]] = defaultdict(Counter)
    latencies: dict[tuple[str, str], Counter[int]] = defaultdict(Counter)
    for _, method, route, code, latency, count in _request_samples(redis, buckets):
        statuses[method, route][code] += count
        latencies[method, route][latency] += count

    rows = []
    for (method, route), counts in sorted(statuses.items()):
        total = sum(counts.values())
        p95 = _p95(latencies[method, route], total)
        rows.append({
            "method": method,
            "route": route,
            "requests": total,
            "server_errors": sum(n for code, n in counts.items() if 500 <= code < 600),
            "throttled": counts[429],
            "status_counts": dict(sorted(counts.items())),
            "p95_ms": p95,
            "p95_overflow": p95 is None,
        })
    return rows


def _request_trend(redis: RedisClient, *, minute: int, minutes: int) -> dict[str, Any]:
    samples = _request_samples(redis, range(minute - minutes, minute))
    routes = sorted({f"{method} {route}" for _, method, route, *_ in samples})
    counts: Counter[tuple[int, str]] = Counter()
    errors: Counter[tuple[int, str]] = Counter()
    latencies: dict[tuple[int, str], Counter[int]] = defaultdict(Counter)
    for bucket, method, route, code, latency, count in samples:
        for name in ("", f"{method} {route}"):
            key = (bucket, name)
            counts[key] += count
            if 500 <= code < 600:
                errors[key] += count
            latencies[key][latency] += count

    series = {}
    if samples:
        first_observed = samples[0][0]
        for name in ("", *routes):
            points = []
            for bucket in range(first_observed, minute):
                key = (bucket, name)
                total = counts[key]
                p95 = _p95(latencies[key], total) if total else None
                points.append({
                    "minute": datetime.fromtimestamp(bucket * 60, timezone.utc).isoformat(),
                    "requests": total,
                    "server_errors": errors[key],
                    "error_rate": round(errors[key] * 100 / total, 2) if total else None,
                    "p95_ms": p95,
                    "p95_overflow": total > 0 and p95 is None,
                })
            series[name] = points
    return {"window_minutes": minutes, "series": series}


def worker_tick(redis: RedisClient, worker: str, *, timestamp: str | None = None) -> None:
    try:
        redis.set(f"{_PREFIX}:{worker}", timestamp or datetime.now(timezone.utc).isoformat())
    except RedisError as exc:
        logger.warning("Could not record %s progress (%s)", worker, type(exc).__name__)


def read_worker_progress(redis: RedisClient) -> tuple[str | None, str | None, str | None]:
    with redis.pipeline(transaction=False) as pipe:
        for name in ("snapshot_at", "sync_worker_at", "export_worker_at"):
            pipe.get(f"{_PREFIX}:{name}")
        snapshot, sync, export = pipe.execute()
    return snapshot, sync, export


def request_metrics(redis: RedisClient, *, trend_minutes: int | None = None) -> dict[str, Any]:
    now = int(time.time())
    end = now // 60 + 1
    alerts = redis.get(f"{_PREFIX}:alerts")
    errors = redis.xrange(_ERROR_STREAM)
    metrics = {
        "request_window_minutes": _WINDOW_MINUTES,
        "request_traffic": _traffic(redis, range(end - _WINDOW_MINUTES, end)),
        "recent_request_errors": [
            {
                "method": fields["method"],
                "route": fields["route"],
                "correlation_id": fields["correlation_id"],
                "status": int(fields["status"]),
                "checked_at": datetime.fromtimestamp(int(fields["timestamp"]), timezone.utc).isoformat(),
            }
            for _, fields in reversed(errors[-_ERROR_LIMIT:])
            if int(fields["timestamp"]) > now - _ERROR_RETENTION_SECONDS
        ],
        "alert_evaluation": json.loads(alerts) if alerts else None,
    }
    if trend_minutes is not None:
        metrics["request_trend"] = _request_trend(redis, minute=end - 1, minutes=trend_minutes)
    return metrics


def _erroring(rows: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    return {
        f'{row["method"]} {row["route"]}': {"errors": row["server_errors"], "requests": row["requests"]}
        for row in rows
        if row["server_errors"] >= 5 and row["server_errors"] * 10 >= row["requests"]
    }


def _elapsed_check(signal: str, seconds: float, threshold: int) -> dict[str, Any]:
    return {
        "signal": signal,
        "seconds": int(seconds) if math.isfinite(seconds) else None,
        "threshold_seconds": threshold,
    }


def _observe_cache_and_drift_alerts(
    store: StateStore, redis: RedisClient, *, minute: int, now: datetime,
) -> dict[str, Any]:
    """Compute cache hit-rate, backend error, warmup failure/overdue, and schema drift alerts."""
    observed: dict[str, Any] = {}
    recent_cache = _cache_samples(redis, range(minute - _WINDOW_MINUTES, minute + 1))
    cache_window = _summarize_cache_bucket(recent_cache)
    cache_eligible = cache_window["hits_total"] + cache_window["stale_hits"] + cache_window["misses"]
    if cache_eligible >= 20 and cache_window["hit_rate_pct"] < 25.0:
        observed["cache_hit_rate_low"] = {
            "hit_rate_pct": cache_window["hit_rate_pct"],
            "minimum_hit_rate_pct": 25.0,
            "eligible_requests": cache_eligible,
        }
    if cache_window["backend_errors"] >= 5:
        observed["cache_backend_bypass"] = {
            "backend_errors": cache_window["backend_errors"],
            "minimum_errors": 5,
        }
    raw_warm = redis.get(f"{_PREFIX.replace(':monitor', ':qcache')}:warmup:last")
    if raw_warm:
        try:
            warm_summary = json.loads(raw_warm)
            if warm_summary.get("status") in {"failed", "partial_failure"}:
                observed["warmup_failed"] = {
                    "status": warm_summary["status"],
                    "completed_at": warm_summary.get("completed_at"),
                }
        except ValueError:
            pass

    overdue_datasets: list[str] = []
    held_dq_datasets: list[str] = []
    for pol in store.list_dataset_policies(approval_status="approved"):
        if not (pol.get("warmup_enabled") and pol.get("cache_scope") == "group_shared"):
            continue
        ds_id = pol["dataset_id"]
        raw_ds_warm = redis.get(f"{_PREFIX.replace(':monitor', ':qcache')}:warmup:ds:{ds_id}")
        if not raw_ds_warm:
            continue
        try:
            ds_warm = json.loads(raw_ds_warm)
        except ValueError:
            continue
        if ds_warm.get("status") == "held_dq_failed":
            held_dq_datasets.append(ds_id)
        completed_at = ds_warm.get("completed_at")
        if completed_at:
            try:
                completed_dt = datetime.fromisoformat(str(completed_at))
                if (now - completed_dt).total_seconds() >= 93600:
                    overdue_datasets.append(ds_id)
            except ValueError:
                pass
    if overdue_datasets or held_dq_datasets:
        observed["warmup_overdue"] = {
            "overdue_datasets": overdue_datasets,
            "held_dq_datasets": held_dq_datasets,
            "threshold_hours": 26,
        }

    schema_drift = _read_schema_drift(redis)
    if schema_drift:
        observed["schema_drift_detected"] = {
            "datasets": sorted(schema_drift.keys()),
            "details": schema_drift,
        }
    return observed


def evaluate_alerts(store: StateStore, *, exports_enabled: bool, now: datetime) -> None:
    """Evaluate once per minute across replicas and log transitions for log-based alerting."""
    redis = store.redis
    minute = int(now.timestamp()) // 60
    if not redis.set(f"{_PREFIX}:evaluate:{minute}", "1", nx=True, ex=120):
        return
    first_check = f"{_PREFIX}:started_at"
    redis.set(first_check, now.isoformat(), nx=True)
    started_at = datetime.fromisoformat(redis.get(first_check) or now.isoformat())
    signals = store.get_export_metrics(now=now)
    snapshot, sync, export = read_worker_progress(redis)

    def age(value: str | None) -> float:
        return (now - datetime.fromisoformat(value)).total_seconds() if value else math.inf

    uptime = (now - started_at).total_seconds()
    observed = {}
    if uptime >= 600:
        sync_checks = [
            _elapsed_check(signal, seconds, limit)
            for signal, seconds, limit in (
                ("sync_worker", age(sync), 300), ("snapshot", age(snapshot or store.db_manager.watermark_iso), 600),
            )
            if seconds >= limit
        ]
        if sync_checks:
            observed["sync_stale"] = {"checks": sync_checks}
    export_age = age(export)
    if exports_enabled and uptime >= 300 and export_age >= 300:
        observed["export_worker_stale"] = {"checks": [_elapsed_check("export_worker", export_age, 300)]}
    queue_age = signals["oldest_queued_export_age_seconds"] or 0
    claim_age = age(signals["last_export_started_at"])
    if queue_age >= 300 and claim_age >= 300:
        observed["export_queue_stalled"] = {
            "checks": [_elapsed_check("queued_export", queue_age, 300), _elapsed_check("export_start", claim_age, 300)],
        }
    earlier = _erroring(_traffic(redis, range(minute - 2, minute - 1)))
    latest = _erroring(_traffic(redis, range(minute - 1, minute)))
    routes = sorted(earlier.keys() & latest.keys())
    if routes:
        observed["server_errors_sustained"] = {
            "minimum_errors": 5, "minimum_error_rate": 10,
            "routes": {route: [earlier[route], latest[route]] for route in routes},
        }
    observed.update(_observe_cache_and_drift_alerts(store, redis, minute=minute, now=now))

    key = f"{_PREFIX}:alerts"
    saved = redis.get(key)
    previous = json.loads(saved) if saved else {}
    prior = set(previous.get("active", []))
    previous_details = previous.get("details", {})
    checked_at = now.isoformat()
    details = {
        code: {"since": previous_details.get(code, {}).get("since", checked_at), **data}
        for code, data in observed.items()
    }
    active = set(details)
    fired = sorted(active - prior)
    resolved = sorted(prior - active)
    feed = incident_feed(redis, store.environment)
    with redis.pipeline() as pipe:
        pipe.set(key, json.dumps({"checked_at": checked_at, "active": sorted(active), "details": details}), ex=180)
        for code in fired:
            feed.append(pipe, code=code, state="firing", incident_at=now, occurred_at=now)
        for code in resolved:
            since = previous_details.get(code, {}).get("since", checked_at)
            feed.append(pipe, code=code, state="resolved", incident_at=datetime.fromisoformat(since), occurred_at=now)
        pipe.execute()
    for code in fired:
        logger.warning("table_data_api_alert code=%s state=firing details=%s", code, json.dumps(details[code]))
    for code in resolved:
        logger.info("table_data_api_alert code=%s state=resolved details=%s", code, json.dumps(previous_details.get(code, {})))


async def monitor_alerts(store: StateStore, *, exports_enabled: bool) -> None:
    while True:
        try:
            await asyncio.to_thread(evaluate_alerts, store, exports_enabled=exports_enabled, now=datetime.now(timezone.utc))
        except Exception as exc:
            logger.warning("Alert evaluation skipped (%s)", type(exc).__name__)
        await asyncio.sleep(15)


class RequestTelemetryMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: Any, redis: RedisClient) -> None:
        super().__init__(app)
        self.redis = redis

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        start = time.monotonic()
        try:
            response = await call_next(request)
        except Exception as exc:
            logger.error("Unexpected API failure type=%s correlation_id=%s", type(exc).__name__, request.state.correlation_id)
            response = JSONResponse(
                {"detail": "Internal Server Error", "correlation_id": request.state.correlation_id}, status_code=500,
            )
        route = getattr(request.scope.get("route"), "path", "")
        if (request.method, route) in _REQUEST_ROUTES:
            code = response.status_code
            if code >= 400:
                logger.log(
                    logging.WARNING if code >= 500 else logging.INFO,
                    "api_request_error method=%s route=%s status=%d correlation_id=%s",
                    request.method, route, code, request.state.correlation_id,
                )
            try:
                await run_in_threadpool(
                    record_request, self.redis, request.method, route, code,
                    (time.monotonic() - start) * 1000, request.state.correlation_id if code >= 400 else "",
                )
            except RedisError as exc:
                logger.warning("Request telemetry skipped (%s)", type(exc).__name__)
        return response
