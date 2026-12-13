from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from src.main import create_app
from src.monitoring import evaluate_alerts, record_request, request_metrics, worker_tick
from src.store import utc_iso
from tests.conftest import build_worker_for_settings

ADMIN = {"Authorization": "Bearer mock-ops-viewer"}
HUMAN = {"Authorization": "Bearer mock-human-finance"}
STATUS = "/api/v1/admin/status"


def test_traffic_and_snapshot_status_are_shared_across_replicas(client, dev_settings, redis_client):
    assert client.get(STATUS, headers=ADMIN).json()["last_successful_sync_at"] is None
    with TestClient(create_app(settings=dev_settings, redis_client=redis_client)) as replica:
        query = replica.post("/api/v1/tables/prod_catalog/finance/gl_transactions/query", json={}, headers=HUMAN)
        assert query.status_code == 200
        error = client.post("/api/v1/exports", json={}, headers={**HUMAN, "X-Correlation-ID": "support-42"})
        assert error.status_code == 422
        assert error.json()["correlation_id"] == error.headers["X-Correlation-ID"] == "support-42"
        payload = client.get(STATUS, headers=ADMIN).json()
        traffic = {row["route"]: row for row in payload["metrics"]["request_traffic"]}
        assert traffic["/api/v1/tables/{catalog}/{schema}/{table}/query"]["status_counts"] == {"200": 1}
        assert traffic["/api/v1/exports"]["status_counts"] == {"422": 1}
        assert traffic["/api/v1/exports"]["p95_ms"] >= 0
        assert "gl_transactions" not in str(traffic)
        assert payload["metrics"]["recent_request_errors"][0]["correlation_id"] == "support-42"

        worker = build_worker_for_settings(dev_settings, redis_client=redis_client)
        _, snapshot = worker.sync_once()
        assert snapshot is not None
        synced_at = client.get(STATUS, headers=ADMIN).json()["last_successful_sync_at"]
        assert datetime.fromisoformat(synced_at).tzinfo == timezone.utc
        assert replica.get(STATUS, headers=ADMIN).json()["last_successful_sync_at"] == synced_at


def test_table_discovery_tracks_gateway_request_id_for_backend_errors(client):
    request_id = "44756a56-8b33-49c3-8af0-829392ec30c6"
    assert client.get("/api/v1/tables", headers=HUMAN).status_code == 200
    denied = client.get("/api/v1/tables", headers={"X-Correlation-ID": request_id})
    assert denied.status_code == 401
    assert denied.headers["X-Correlation-ID"] == request_id
    metrics = client.get(STATUS, headers=ADMIN).json()["metrics"]
    traffic, = metrics["request_traffic"]
    assert traffic["status_counts"] == {"200": 1, "401": 1}
    latest, = metrics["recent_request_errors"]
    assert (latest["method"], latest["route"], latest["status"], latest["correlation_id"]) == (
        "GET", "/api/v1/tables", 401, request_id,
    )


def test_trend_returns_complete_minutes_and_replica_wide_percentiles(client, redis_client, monkeypatch):
    end = int(datetime.now(timezone.utc).timestamp()) // 60 * 60
    route = "/api/v1/exports"
    monkeypatch.setattr("src.monitoring.time.time", lambda: end - 31 * 60)
    record_request(redis_client, "POST", route, 200, 20)
    monkeypatch.setattr("src.monitoring.time.time", lambda: end - 2 * 60)
    for _ in range(19):
        record_request(redis_client, "POST", route, 200, 20)
    record_request(redis_client, "GET", "/api/v1/exports/{job_id}", 503, 250)
    monkeypatch.setattr("src.monitoring.time.time", lambda: end)
    record_request(redis_client, "POST", route, 500, 70000)

    assert "request_trend" not in client.get(STATUS, headers=ADMIN).json()["metrics"]
    recent = client.get(STATUS, params={"trend_minutes": 15}, headers=ADMIN)
    assert recent.status_code == 200
    series = recent.json()["metrics"]["request_trend"]["series"]
    combined, idle = series[""]
    assert (combined["requests"], combined["server_errors"], combined["error_rate"], combined["p95_ms"]) == (20, 1, 5, 25)
    assert idle["requests"] == 0 and idle["error_rate"] is None and idle["p95_ms"] is None
    assert series[f"POST {route}"][0]["requests"] == 19
    hour = client.get(STATUS, params={"trend_minutes": 60}, headers=ADMIN).json()["metrics"]["request_trend"]
    assert len(hour["series"][""]) == 31 and hour["series"][""][0]["requests"] == 1
    assert client.get(STATUS, params={"trend_minutes": 1440}, headers=ADMIN).status_code == 422
    assert client.get(STATUS, params={"trend_minutes": 60}, headers=HUMAN).status_code == 403


@pytest.mark.parametrize(("offset", "expected"), [(0, "60"), (58, "2"), (59, "1")])
def test_retry_after_matches_fixed_window(client, monkeypatch, offset, expected):
    monkeypatch.setattr("src.store.time.time", lambda: 1_800_000_000 + offset)
    governance = client.app.state.governance
    governance.settings.rate_limit_per_minute = 1
    url = "/api/v1/tables/prod_catalog/finance/gl_transactions/query"
    assert client.post(url, json={}, headers=HUMAN).status_code == 200
    response = client.post(url, json={}, headers=HUMAN)
    assert response.status_code == 429
    assert response.headers["Retry-After"] == expected
    assert response.json()["correlation_id"] == response.headers["X-Correlation-ID"]


def test_internal_error_keeps_correlation_security_and_cors_headers(dev_settings, redis_client, monkeypatch):
    dev_settings.allowed_origins = ["http://localhost:3000"]
    app = create_app(settings=dev_settings, redis_client=redis_client)

    async def warehouse_error(**_):
        raise RuntimeError("sensitive warehouse details")

    monkeypatch.setattr(app.state.warehouse, "execute_query", warehouse_error)
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            json={},
            headers={**HUMAN, "Origin": "http://localhost:3000", "X-Correlation-ID": "support-500"},
        )
        assert response.status_code == 500
        assert response.json() == {"detail": "Internal Server Error", "correlation_id": "support-500"}
        assert response.headers["X-Correlation-ID"] == "support-500"
        assert response.headers["cache-control"] == "no-store"
        assert "X-Correlation-ID" in response.headers["access-control-expose-headers"]


def test_worker_and_traffic_alerts_fire_once_across_replicas_and_resolve(client, monkeypatch, caplog):
    store = client.app.state.store
    start = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    evaluate_alerts(store, exports_enabled=True, now=start)
    old = start - timedelta(minutes=11)
    monkeypatch.setattr("src.store.utc_now", lambda: old)
    response = client.post(
        "/api/v1/exports", headers=HUMAN,
        json={"catalog": "prod_catalog", "schema": "finance", "table": "gl_transactions", "format": "jsonl"},
    )
    assert response.status_code == 202
    now = start + timedelta(minutes=11)
    redis = store.redis
    for minutes_ago in (2, 1):
        monkeypatch.setattr("src.monitoring.time.time", lambda: (now - timedelta(minutes=minutes_ago)).timestamp())
        for _ in range(5):
            record_request(redis, "POST", "/api/v1/exports", 503, 200)

    monkeypatch.setattr("src.monitoring.time.time", lambda: now.timestamp())
    evaluate_alerts(store, exports_enabled=True, now=now)
    evaluate_alerts(store, exports_enabled=True, now=now)
    evaluation = request_metrics(redis)["alert_evaluation"]
    assert evaluation["active"] == [
        "export_queue_stalled", "export_worker_stale", "server_errors_sustained", "sync_stale",
    ]
    queue = evaluation["details"]["export_queue_stalled"]
    assert queue["since"] == now.isoformat()
    assert queue["checks"][0] == {"signal": "queued_export", "seconds": 22 * 60, "threshold_seconds": 300}
    failures = evaluation["details"]["server_errors_sustained"]
    assert failures["routes"]["POST /api/v1/exports"] == [{"errors": 5, "requests": 5}] * 2
    assert caplog.text.count("code=server_errors_sustained state=firing") == 1
    metrics = store.get_export_metrics(now=now)
    assert metrics["oldest_queued_export_age_seconds"] == 22 * 60

    recovered = now + timedelta(minutes=1)
    store.update_export_job(response.json()["job_id"], status="failed", completed_at=utc_iso(recovered))
    for name in ("sync_worker_at", "snapshot_at", "export_worker_at"):
        worker_tick(redis, name, timestamp=utc_iso(recovered))
    monkeypatch.setattr("src.monitoring.time.time", lambda: recovered.timestamp())
    evaluate_alerts(store, exports_enabled=True, now=recovered)
    assert request_metrics(redis)["alert_evaluation"]["active"] == []
    assert store.get_export_metrics(now=recovered)["failed_exports_last_hour"] == 1

    monkeypatch.setattr("src.routers.management.utc_now", lambda: recovered)
    assert "notification_events" not in client.get(STATUS, headers=ADMIN).json()["metrics"]
    events = client.get(STATUS, params={"include_notifications": "true"}, headers=ADMIN).json()["metrics"]["notification_events"]
    assert len(events) == 8
    assert [event["state"] for event in events if event["code"] == "server_errors_sustained"] == ["firing", "resolved"]
    assert len({event["id"] for event in events}) == 8
