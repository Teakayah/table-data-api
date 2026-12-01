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
Table Data API (FastAPI replicas — src/main.py)
  ├─ src/auth.py          RS256 JWKS (asyncio.Lock kid-miss refresh), OBO adapter, Workload RBAC
  ├─ src/governance.py    Dataset policy, column allowlist, concurrency/quota admission
  ├─ src/cursors.py       HMAC-SHA256 signed pagination cursors
  ├─ src/warehouse.py     DatabricksStatementExecutor & SyntheticUnityCatalogExecutor (DuckDB)
  └─ src/routers/         tables, exports, management, health
        │
        ▼
Durable Shared Store (src/store.py — SQLite WAL / PostgreSQL DDL)
  • dataset_policies, workload_registrations, quota_configs
  • active_executions, export_jobs, audit_events, idempotency_records, uc_grants
        ▲
        │
Export Worker Replicas (src/worker.py)
  • Claims queued jobs, enforces UC grants & caps, writes JSONL/CSV to EXPORT_DIR
  • Cleans expired artifacts & recovers timed-out jobs
```

## Multi-Replica & Worker Coordination

- API replicas are stateless; all policy, quota leases (`active_executions`), export job state (`export_jobs`), idempotency keys (`idempotency_records`), and audit logs (`audit_events`) reside in the shared durable store (`STATE_DB_PATH` or `DATABASE_URL`).
- Pagination cursors are self-contained HMAC-SHA256 tokens signed with a shared `CURSOR_SIGNING_SECRET`, allowing page 1 to hit Replica A and page 2 to hit Replica B seamlessly.
- `api` and `worker` scale independently via separate Kubernetes Deployments and HPAs (`charts/table-data-api/`).
