"""Shared pytest fixtures for Table Data API tests."""

from __future__ import annotations

import os
from pathlib import Path

os.environ.setdefault("TABLE_DATA_API_FACTORY_ONLY", "1")
os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("ENABLE_MOCK_AUTH", "true")

import pytest
from fastapi.testclient import TestClient
from platform_core.redis_client import InMemoryRedisClient, RedisClient

from src.config import Settings
from src.main import create_app
from src.store import StateStore
from src.warehouse import SyntheticUnityCatalogExecutor
from src.worker import ExportWorker


@pytest.fixture()
def tmp_db_and_exports(tmp_path: Path) -> tuple[str, str]:
    snapshot_path = str(tmp_path / "shared_snapshot.duckdb")
    export_dir = str(tmp_path / "exports")
    Path(export_dir).mkdir(parents=True, exist_ok=True)
    return snapshot_path, export_dir


@pytest.fixture()
def redis_client() -> InMemoryRedisClient:
    return InMemoryRedisClient()


@pytest.fixture()
def dev_settings(tmp_db_and_exports: tuple[str, str]) -> Settings:
    snapshot_path, export_dir = tmp_db_and_exports
    return Settings(
        environment="development",
        enable_mock_auth=True,
        tenant_id="11111111-1111-1111-1111-111111111111",
        api_audience="api://table-data-api",
        entra_pkce_client_id="22222222-2222-2222-2222-222222222222",
        snapshot_path=snapshot_path,
        export_dir=export_dir,
        export_artifact_ttl_seconds=60,
        export_job_timeout_seconds=30,
        cursor_ttl_seconds=300,
        cursor_signing_secret="test-cursor-signing-secret-0123456789",
        warehouse_max_concurrency=8,
        per_caller_max_concurrency=3,
        query_timeout_seconds=15,
    )


@pytest.fixture()
def client(dev_settings: Settings, redis_client: InMemoryRedisClient) -> TestClient:
    app = create_app(settings=dev_settings, redis_client=redis_client)
    with TestClient(app) as c:
        yield c


def build_worker_for_settings(
    settings: Settings,
    *,
    redis_client: RedisClient | None = None,
) -> ExportWorker:
    store = StateStore(
        redis_client=redis_client,
        redis_url=settings.redis_url,
        snapshot_path=settings.snapshot_path,
        environment=settings.environment,
        seed_defaults=False,
    )
    warehouse = SyntheticUnityCatalogExecutor(store)
    return ExportWorker(settings=settings, store=store, warehouse=warehouse, worker_id="test-worker-1")
