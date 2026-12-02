# Table Data API

Governed, identity-scoped REST API for querying Unity Catalog tables and running asynchronous full-result exports, standardized on `data-platform-common` (`platform-core` + `charts/platform-app`), with Entra ID OBO/Managed Workload RBAC, Redis write-behind + RO DuckDB snapshots, APIM policies, authenticated Swagger UI, and scoped Admin Console integration.

## Key Capabilities

- **Zero-Trust Identity & Unity Catalog Enforcement (`platform_core.auth`)**:
  - Human delegated callers use `TableData.Read` and Entra On-Behalf-Of so Databricks Unity Catalog applies the caller's grants, row filters, and column masks. Token validation uses `platform_core.auth.EntraJWTValidator` (`PyJWT[crypto]` + `asyncio.Lock` `kid`-miss refresh). A configured Conditional Access authentication context prompts OAuth clients for a new token.
  - Managed workloads (`TableData.Workload.Read`) must also exist in the `workload_registrations` registry mapping `entra_app_id` -> least-privilege UC principal and allowed datasets, with per-workload Databricks federation (`DATABRICKS_WORKLOAD_CLIENT_IDS`).
- **Redis Write-Behind + RO DuckDB + Warehouse Outbox (`src/store.py`, `platform_core`)**:
  - Durable governance tables (`dataset_policies`, `workload_registrations`, `quota_configs`, `export_jobs`, `audit_events`, `uc_grants`) write atomically to Redis overlay + `stream:pending_sync` + `cache_epoch` via `WriteBehindStore`, and read by merging `ReadOnlyDuckDBManager` snapshots with the Redis overlay.
  - `PlatformSyncWorker` drains `stream:pending_sync` to the warehouse (`InMemoryWarehouseSink` / `DatabricksSQLWarehouseSink`) and rebuilds generation-tracked RO DuckDB snapshots.
  - Ephemeral Redis-only state stores `active_executions` concurrency leases, fixed-window rate limits, `IdempotencyGuard` records, and the `queue:export_jobs` list (`rpush`/`lpop`).
- **SQL-Injection-Free Query API**:
  - `POST /api/v1/tables/{catalog}/{schema}/{table}/query` accepts validated column projections and a typed structured filter AST (`eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `in`, `contains`), strictly parameterized with zero raw SQL interpolation.
- **HMAC-SHA256 Signed Opaque Pagination Cursors**:
  - Bound to `(caller_oid, table_full_name, query_fingerprint, snapshot_id, offset, expires_at)` — rejects tampered, expired, or cross-caller cursors.
- **Asynchronous Full-Result Exports (`jsonl` / `csv`)**:
  - The synthetic backend supports `POST /api/v1/exports`, the standalone worker (`src/worker.py`), TTL cleanup, and grant re-verification. Live Databricks exports remain gated pending delegated execution and download-time authorization.
- **Scoped Admin API & Developer Onboarding (`platform_core.admin`)**:
  - Matches the Cross-App Admin Contract (`/api/v1/admin/status`, `/api/v1/admin/audit`, `/api/v1/admin/datasets`, `/api/v1/admin/workloads`, `/api/v1/admin/quotas`, `/api/v1/admin/exports`) using `ServiceStatus`, `AuditEvent`, `sanitize_audit_details`, `validate_target_environment` (409 on missing/mismatch), and `IdempotencyGuard`.
  - Authenticated Swagger UI (`/docs`), `GET /api/v1/developer/onboarding`, `openapi/v1.json`, and `scripts/check_openapi_compat.py`.

## Quick Start (Local Development)

With `data-platform-common` checked out beside this repository, install from the shared source alongside the API requirements.

```bash
python -m pip install -r requirements-dev.txt ../data-platform-common/packages/platform-core
export ENVIRONMENT=development
export ENABLE_MOCK_AUTH=true
uvicorn src.main:app --reload --port 8000
```

Run the standalone export worker (or `--sync-once` warehouse drain) in a second terminal:

```bash
python -m src.worker --poll-interval 1.0
python -m src.worker --sync-once
```

## Verification

```bash
pytest tests/ -q
python scripts/check_openapi_compat.py
```

## Documentation Index

- [Architecture](ARCHITECTURE.md)
- [Security](SECURITY.md)
- [Deployment](DEPLOYMENT.md)
- [Developer Guide](docs/developer-guide.md)
- [ADR-001: Query-Time Identity & UC Enforcement](docs/adr-001-query-time-identity-and-uc-enforcement.md)
- [ADR-002: Pagination & Async Export Architecture](docs/adr-002-pagination-and-async-export-architecture.md)
- [ADR-003: APIM & Developer Onboarding](docs/adr-003-apim-developer-onboarding.md)
