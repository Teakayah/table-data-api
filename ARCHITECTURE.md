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
  ├─ src/auth.py          EntraJWTValidator (PyJWT[crypto]), OBO & Workload Federation, RBAC
  ├─ src/governance.py    Dataset policy, column allowlist, concurrency/rate-limit admission
  ├─ src/cursors.py       HMAC-SHA256 signed pagination cursors
  ├─ src/warehouse.py     DatabricksStatementExecutor & SyntheticUnityCatalogExecutor (DuckDB)
  └─ src/routers/         tables, exports, management (platform_core.admin), health
        │
        ├──► Mandatory Redis (TLS + Auth + AOF — platform_core.redis_client)
        │      • Write-behind overlay + stream:pending_sync + cache_epoch (WriteBehindStore)
        │      • Ephemeral active_executions leases, rate limits, IdempotencyGuard, queue:export_jobs
        │
        ├──► Read-Only DuckDB Snapshot (platform_core.db.ReadOnlyDuckDBManager)
        │      • Generation-tracked snapshot merged with Redis overlay (SnapshotOutOfDate auto-swap)
        ▲
        │
Export & Sync Workers (src/worker.py + platform_core.sync_worker.PlatformSyncWorker)
  • Export worker pops queue:export_jobs, enforces UC grants & caps, writes JSONL/CSV to EXPORT_DIR
  • PlatformSyncWorker drains stream:pending_sync -> WarehouseSink -> rebuild_ro_snapshot -> prunes overlay
```

## Multi-Replica & Worker Coordination

- API replicas are completely stateless with zero local write-locks (`sqlite3` eliminated).
- Durable tables (`dataset_policies`, `workload_registrations`, `quota_configs`, `export_jobs`, `audit_events`, `uc_grants`) write atomically to Redis overlay + `stream:pending_sync` + `cache_epoch` via `platform_core.outbox.WriteBehindStore`, and read by merging `ReadOnlyDuckDBManager` snapshots with Redis overlays (respecting delete tombstones and snapshot generations).
- Ephemeral coordination (`active_executions` TTL leases, rate limits, `IdempotencyGuard`, and `queue:export_jobs` list via `rpush`/`lpop`) lives strictly in Redis.
- Pagination cursors are self-contained HMAC-SHA256 tokens signed with a shared `CURSOR_SIGNING_SECRET`, allowing page 1 to hit Replica A and page 2 to hit Replica B seamlessly.
- `api`, `worker` (export worker), and `sync-worker` (`replicas: 1`) deploy via the shared `platform-app` Helm library chart (`charts/table-data-api/`) with separate HPAs for `api` and `worker`.
