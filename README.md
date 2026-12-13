# Table Data API

Governed, identity-scoped REST API for querying Unity Catalog tables and running asynchronous full-result exports, standardized on `data-platform-common` (`platform-core` + `charts/platform-app`), with Entra ID OBO/Managed Workload RBAC, Redis write-behind + RO DuckDB snapshots, APIM policies, authenticated Swagger UI, and scoped Admin Console integration.

## Key Capabilities

- **Zero-Trust Identity & Unity Catalog Enforcement (`platform_core.auth`)**:
  - Human delegated callers use `TableData.Read` and Entra On-Behalf-Of so Databricks Unity Catalog applies the caller's grants, row filters, and column masks. Token validation uses `platform_core.auth.EntraJWTValidator` (`PyJWT[crypto]` + `asyncio.Lock` `kid`-miss refresh). A configured Conditional Access authentication context prompts OAuth clients for a new token.
  - Managed workloads (`TableData.Workload.Read`) must also exist in the `workload_registrations` registry mapping `entra_app_id` -> least-privilege UC principal and allowed datasets, with per-workload Databricks federation (`DATABRICKS_WORKLOAD_CLIENT_IDS`).
- **Redis Write-Behind + RO DuckDB + Warehouse Outbox (`src/store.py`, `platform_core`)**:
  - Durable governance tables (`dataset_policies`, `workload_registrations`, `quota_configs`, `export_jobs`, `audit_events`, `uc_grants`) write atomically to the Redis overlay and the `table-data-api:stream:pending_sync` outbox. Reads merge the latest overlay with a generation-tagged DuckDB snapshot.
  - A singleton `PlatformSyncWorker` drains the service's stream and publishes snapshots. The demo stores its synthetic warehouse in AOF-backed Redis. Staging and production use a dedicated Databricks SQL service principal.
  - Ephemeral Redis-only state stores `active_executions` concurrency leases, fixed-window rate limits, `IdempotencyGuard` records, and the `queue:export_jobs` list (`rpush`/`lpop`).
- **Curated Consumer API v1.1 & SQL-Injection-Free Queries**:
  - **5-Operation APIM Consumer Contract** (`apim/table-data-v1.openapi.json`): `GET /api/v1/tables`, `GET /api/v1/tables/{catalog}/{schema}/{table}/schema`, `POST /api/v1/tables/{catalog}/{schema}/{table}/query` (structured filter AST, approved `sortable_columns` ordering blocking UC-masked columns with `403`, optional `curated_presets` usable in both `flexible` and `curated_presets_only` modes, server-merged `forced_filters`, RFC `Deprecation`/`Sunset` headers), `GET /api/v1/tables/{catalog}/{schema}/{table}/records/{record_id}` (`allow_pk_lookup`), and `POST /api/v1/tables/{catalog}/{schema}/{table}/aggregate` (`allow_aggregates`, live Databricks SQL Statement API execution).
  - **Smart Daily Cache & Conditional HTTP (`ETag`/`304`)**: Canonical cache keys with column re-projection, automatic `caller_private` downgrade whenever UC RLS or masking is active, `ETag` + `X-Data-Freshness` + `X-Cache*` headers, `304 Not Modified` short-circuit with full audit recording, fail-closed `require_dq_pass` cutover gate (`held_dq_failed` when missing or non-`PASS`), and background `DATA_DICTIONARY_URL` permission & schema drift sync (`src/worker.py`).
  - **Self-Service Publication Drafts**: `POST /api/v1/tables/publication-requests` lets interactive delegated users (`workload` principals rejected with `403`, rate-limited, identifier-validated) submit auditable `pending` policy drafts for Steward review.
- **HMAC-SHA256 Signed Opaque Pagination Cursors**:
  - Bound to `(caller_oid, table_full_name, query_fingerprint, snapshot_id, offset, expires_at)` — rejects tampered, expired, or cross-caller cursors.
- **Asynchronous Full-Result Exports (`jsonl` / `csv`)**:
  - The synthetic backend supports `POST /api/v1/exports`, the standalone worker (`src/worker.py`), TTL cleanup, and grant re-verification. Live Databricks exports remain gated pending delegated execution and download-time authorization.
- **Scoped Admin API & Developer Onboarding (`platform_core.admin`)**:
  - Matches the Cross-App Admin Contract (`/api/v1/admin/status`, `/api/v1/admin/audit`, `/api/v1/admin/datasets`, `/api/v1/admin/datasets/{dataset_id}/preflight`, `/api/v1/admin/datasets/{dataset_id}/try-query` (`LIMIT 5` steward sandbox), `/api/v1/admin/datasets/sync-permissions`, `/api/v1/admin/cache/*`, `/api/v1/admin/workloads`, `/api/v1/admin/quotas`, `/api/v1/admin/exports`) using `ServiceStatus`, `AuditEvent`, `sanitize_audit_details`, `validate_target_environment` (409 on missing/mismatch), and `IdempotencyGuard`.
  - Authenticated Swagger UI (`/docs`), `GET /api/v1/developer/onboarding`, `openapi/v1.json`, and `scripts/check_openapi_compat.py` + `scripts/apim_publish_check.py`.

## Quick Start (Local Development)

With `data-platform-common` checked out beside this repository, install from the shared source alongside the API requirements.

```bash
python -m pip install -c ../data-platform-common/constraints/platform-constraints.txt \
  -r requirements-dev.txt '../data-platform-common/packages/platform-core[databricks]'
export ENVIRONMENT=development
export ENABLE_MOCK_AUTH=true
uvicorn src.main:app --reload --port 8000
```

Set `REDIS_URL` to the same local Redis instance in each terminal when running separate API and worker processes. Use one terminal for the export worker and one for the snapshot worker:

```bash
python -m src.worker --poll-interval 1.0
python -m src.worker --sync-forever
```

Open Swagger UI at `http://localhost:8000/docs` for local development or use port 8090 in the full-platform demo. In the demo, open **Authorize**, enter `mock-human-finance` under **BearerAuth**, and try `GET /api/v1/tables`. Enter the token value on its own.

The API serves Swagger UI from the local `swagger-ui-dist` 5.36.0 assets in `src/swagger_assets`. The docs and OpenAPI schema load behind the firewall. Entra authorization outside demo mode still requires access to the configured identity provider. [Upstream distribution](https://www.npmjs.com/package/swagger-ui-dist/v/5.36.0)

## Verification

```bash
pytest tests/ -q
python scripts/check_openapi_compat.py
python scripts/apim_publish_check.py
```

Install Helm and `redis-server` to include the chart and real-Redis tests. Set `REDIS_SERVER_BIN` if Redis is outside `PATH`. See the [deployment guide](DEPLOYMENT.md) for the one-command demo, production privileges, and SQLite cutover.

## Documentation Index

- [Architecture](ARCHITECTURE.md)
- [Security](SECURITY.md)
- [Deployment](DEPLOYMENT.md)
- [Developer Guide](docs/developer-guide.md)
- [ADR-001: Query-Time Identity & UC Enforcement](docs/adr-001-query-time-identity-and-uc-enforcement.md)
- [ADR-002: Pagination & Async Export Architecture](docs/adr-002-pagination-and-async-export-architecture.md)
- [ADR-003: APIM & Developer Onboarding](docs/adr-003-apim-developer-onboarding.md)
- [ADR-004: Catalog Entra ID Permissions & Daily Query Cache](docs/adr-004-catalog-entra-permissions-and-daily-query-cache.md)
- [ADR-005: Curated Consumer API v1.1 & Cache Automation](docs/adr-005-curated-consumer-api-and-cache-automation.md)
