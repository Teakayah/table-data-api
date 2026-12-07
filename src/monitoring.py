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
    from src.store import StateStore

logger = logging.getLogger("uvicorn.error.table_data_api.monitoring")
_PREFIX = "table-data-api:monitor"
_ERROR_STREAM = f"{_PREFIX}:errors"
_ERROR_RETENTION_SECONDS = 900
_ERROR_LIMIT = 100
_WINDOW_MINUTES = 5
_TREND_RETENTION_MINUTES = 60
_BUCKET_LIMITS_MS = (10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000, 60000)
_REQUEST_ROUTES = frozenset({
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
