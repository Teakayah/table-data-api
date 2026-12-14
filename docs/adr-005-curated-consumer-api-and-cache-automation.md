# ADR-005: Curated Consumer API v1.1, Conditional Cache Semantics (`ETag`/`304`), and Automated Drift Governance

## Status
Accepted (2026-12-13)

## Context
Following ADR-004 (Catalog-Driven Entra ID Permissions and Blue/Green Daily Cache), real-world consumers and stewards identified four usability and operational gaps:
1. **Unbounded vs. Curated Table Queries**: Consumers lacked schema introspection (`/schema`), approved single-record lookup (`/records/{record_id}`), bounded SQL aggregation (`/aggregate`), controlled sorting (`order_by` over approved `sortable_columns`), mandatory server-side row guardrails (`forced_filters`), and locked-down curated preset execution (`query_mode=curated_presets_only`).
2. **Wasted Cache Misses & Unconditional Bandwidth**: Minor differences in requested column ordering or filter ordering missed otherwise identical cache pages, and unchanged daily reference reads downloaded full payloads without HTTP conditional revalidation (`ETag` / `304 Not Modified`).
3. **Silent Upstream Drift & DQ Regressions**: Scheduled ETL refreshes lacked a Data Quality gate (`require_dq_pass`) to protect the active cache epoch on failed loads, and permission or column drift waited for manual Console clicks.
4. **Discovery-to-API Friction**: Engineers browsing Unity Catalog assets in Data Dictionary or Data Portal could not immediately see which tables already exposed a governed API or request publication for unauthorized/unpublished `SELECT` tables.

## Decision

### 1. Refined 5-Operation APIM Consumer Contract & Curation Policy (`table-data-api`)
- **Dataset Policy Curation Fields**: Extended `dataset_policies` with `query_mode` (`flexible` | `curated_presets_only`), `curated_presets`, `forced_filters`, `primary_key_column`, `sortable_columns`, `allow_sorting`, `allow_pk_lookup`, `allow_aggregates`, `require_dq_pass`, `deprecation_status` (`active` | `deprecated`), and `sunset_at`.
- **APIM Contract (`apim/table-data-v1.openapi.json`)**: Refined consumer routes strictly to 5 operations (`list-tables`, `get-table-schema`, `query-table`, `get-table-record`, `aggregate-table`) while keeping management, health, async exports, and self-service publication drafts excluded.
- **Safety Invariants**:
  - `order_by` rejects unapproved columns (`400`), disabled sorting (`403`), or sorting on UC masked columns (`403`) without raw SQL interpolation.
  - `preset_name` applies in both `flexible` and `curated_presets_only` modes (`400` on unknown preset); `forced_filters` always merge server-side alongside Unity Catalog row filters and column masks.
  - `POST .../aggregate` executes live on Databricks via `/api/2.0/sql/statements` (`DatabricksStatementExecutor._submit_and_poll_statement`) and blocks UC masked columns in `group_by` and non-`count` metrics (`403`).
  - Deprecated policies emit standard RFC `Deprecation: true` and `Sunset` response headers (exposed in `apim/policy-table-data-api.xml`).

### 2. Canonical Cache Keys, `ETag`/`304`, DQ Cutover Gate & Background Drift Sync
- **Canonical Cache Key Normalization & Re-Projection (`src/cursors.py`, `src/query_cache.py`)**: `compute_canonical_cache_fingerprint` canonicalizes unique sorted `columns`, sorted `filters`, preserved `order_by`, `page_size`, and `operation` (`query` | `pk` | `agg`). On cache hits, `QueryCacheService.reproject_rows` returns columns in the caller's exact requested sequence. All RLS/masking downgrade rules (`caller_private`) apply uniformly across `/query`, `/records/{record_id}`, and `/aggregate`.
- **Conditional HTTP & Freshness**: Cached and schema endpoints emit `ETag` (`W/"<dataset_id>:e<epoch>:<scope_hash>:<fp>:<offset>"`) and `X-Data-Freshness`. When `If-None-Match` matches **after** Entra ID, dataset policy, and rate-limit enforcement, the API returns `304 Not Modified` with `Cache-Control: no-store`. All cache hits and `304` responses write full governance audit trail records.
- **Daily DQ Gate & Telemetry (`src/routers/management_cache.py`, `src/monitoring.py`)**: Datasets with `require_dq_pass=True` fail closed (`status="held_dq_failed"`, holding yesterday's verified `active_epoch`) whenever daily ETL reports a non-`PASS` DQ status or omits DQ status (`dq_status="UNKNOWN"`). Monitoring tracks avoided warehouse compute seconds and DBU savings plus `warmup_overdue` (> 26h) and `schema_drift_detected` alerts.
- **Automated Drift Sync (`src/worker.py`)**: `ExportWorker.process_drift_sync_once` runs on `PERMISSION_SYNC_INTERVAL_SECONDS` (default `3600`s) to detect dropped/missing catalog columns and poll `DATA_DICTIONARY_URL` for Entra ID group changes with `O(1)` cache epoch invalidation (retaining existing groups untouched if Data Dictionary is temporarily unavailable).

### 3. Admin Console Sandbox & Self-Service Discovery-to-API Flows
- **Admin Console (`admin-console`)**: Steward Wizard (with Step 1 selected columns flowing into Step 2 PK/sortable pickers) and Edit Policy expose all curation/lifecycle controls; `POST /api/v1/console/table-api/datasets/{dataset_id}/try-query` proxies to `POST /api/v1/admin/datasets/{dataset_id}/try-query` (`TableData.Admin`, capped at `LIMIT 5`) and records both Console and downstream audit events. Cache Advisor & API Monitor surface Schema Drift, DQ-held warnings, `warmup_overdue`, and compute/DBU savings KPIs.
- **Discovery Self-Service (`datadictionnary`, `dataportal`, `table-data-api`)**: When `TABLE_DATA_API_URL` is configured, both portals query `GET /api/v1/tables` via shared `platform_core.table_api_client` (60 s TTL cache + caller bearer token forwarding), surface an **API Available** badge + snippet drawer on published datasets, and offer **Request API Publication** (`POST /api/v1/tables/publication-requests`, gated on `SELECT` privileges, rate-limited, identifier-validated, and human/delegated-only) creating an auditable `pending` draft policy that requires explicit Steward approval.

## Addendum (2026-12-14 Security Hardening)
- Asynchronous exports now enforce `curated_presets_only` blocking (`403`), server-side `forced_filters`, incremental byte caps during chunked serialization, and `sanitize_csv_cell` formula escaping (`src/exports.py`, `src/worker.py`).
- Cache pre-warm (`_preflight_warm_gate`) fails closed when `uc_grants is None`, aggregate cache keys preserve `group_by` order while enforcing `max_bytes_per_query` on cache hits, and `POST /api/v1/tables/publication-requests` returns `403` before leaking existing policy conflict status, validates catalog `SELECT` grants when schema columns exist, and limits each caller to 10 pending requests (`429`).
- APIM gateway policy (`apim/policy-table-data-api.xml`) strips spoofed identity/environment headers and enforces pre-auth IP throttling and HSTS headers; Helm manifests isolate worker secrets (`CLIENT_SECRET`, `CURSOR_SIGNING_SECRET`) and NetworkPolicies per component (`tests/test_security_remediations.py`).
