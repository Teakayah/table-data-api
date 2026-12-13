# Architecture

## System Overview

```
Client / App / Workload
        │  Bearer JWT (Entra ID)
        ▼
Azure API Management (apim/policy-table-data-api.xml)
  • validate-jwt (RS256, iss, aud, tid)
  • rate-limit-by-key / quota-by-key
  • X-Correlation-ID injection
        │
        ▼
Table Data API (FastAPI replicas — src/main.py + platform_core.middleware)
  ├─ src/auth.py                 EntraJWTValidator (PyJWT[crypto]), OBO & Workload Federation, RBAC
  ├─ src/governance.py           Dataset policy, column allowlist, concurrency/rate-limit admission
  ├─ src/cursors.py              HMAC-SHA256 signed pagination cursors & canonical cache fingerprints
  ├─ src/query_cache.py          Permission-safe Redis query cache, SWR, Blue/Green epochs
  ├─ src/cache_warmup.py         Deduplicated daily warmup spec builder & DQ-gated refresh status
  ├─ src/warehouse*.py           warehouse_sql, warehouse_synthetic (DuckDB), warehouse_databricks (SQL Statement API)
  └─ src/routers/                tables, tables_{conditional,curation}, exports, management_{datasets,workloads,cache,preflight}, health
        │
        ├──► Mandatory Redis (TLS + Auth + AOF — platform_core.redis_client)
        │      • Table Data API Redis namespace with write-behind overlay and outbox (WriteBehindStore)
        │      • Query result cache (v2 epochs), active_executions leases, rate limits, IdempotencyGuard, queues
        │
        ├──► Read-Only DuckDB Snapshot (platform_core.db.ReadOnlyDuckDBManager)
        │      • Generation-tracked snapshot merged with Redis overlay (SnapshotOutOfDate auto-swap)
        ▲
        │
Export, Warmup & Drift Workers (src/worker.py + platform_core.sync_worker.PlatformSyncWorker)
  • Worker drains queue:export_jobs & queue:cache_warmup and polls DATA_DICTIONARY_URL for Entra/schema drift
  • DatabricksStatementExecutor executes both /query and /aggregate live via /api/2.0/sql/statements
  • SyntheticUnityCatalogExecutor & SQL compiler block sorting/grouping/aggregating UC-masked columns (403)
  • Management routes expose admin-only POST /api/v1/admin/datasets/{dataset_id}/try-query (excluded from APIM)
  • PlatformSyncWorker drains table-data-api:stream:pending_sync to the warehouse, publishes a snapshot, and prunes confirmed revisions
```

## Multi-Replica & Worker Coordination

- API replicas are completely stateless with zero local write-locks (`sqlite3` eliminated).
- Durable tables (`dataset_policies`, `workload_registrations`, `quota_configs`, `export_jobs`, `audit_events`, `uc_grants`) write atomically to the API's Redis overlay and outbox. Reads merge the current snapshot generation and Redis overlay.
- A singleton worker authenticates to the Databricks SQL state warehouse with a dedicated OAuth credential. The demo uses a Redis-backed synthetic warehouse. An unavailable warehouse connection leaves pending writes intact for retry.
- Ephemeral coordination (`active_executions` TTL leases, rate limits, `IdempotencyGuard`, and `queue:export_jobs` list via `rpush`/`lpop`) lives strictly in Redis.
- Pagination cursors are self-contained HMAC-SHA256 tokens signed with a shared `CURSOR_SIGNING_SECRET`, allowing page 1 to hit Replica A and page 2 to hit Replica B seamlessly.
- `api`, `worker` (export worker), and `sync-worker` (`replicas: 1`) deploy via the shared `platform-app` Helm library chart (`charts/table-data-api/`) with separate HPAs for `api` and `worker`.
