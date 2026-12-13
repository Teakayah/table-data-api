# ADR-004: Catalog-Driven Entra ID Permissions, RLS-Safe Query Caching, and Daily Blue/Green Pre-Warming

## Status
Accepted (2026-12-12)

## Context
Publishing governed Unity Catalog tables through **Table Data API** serves two distinct goals compared with connecting BI or ad-hoc consumers directly to a Databricks SQL Warehouse:

1. **Consistent Catalog-Inherited Access Control**: Access policies for datasets published through the API must inherit and enforce the `SELECT`-level Microsoft Entra ID group permissions defined in the enterprise Data Dictionary / Unity Catalog, without duplicating stale allowlists by hand.
2. **Redis Query Offloading for Daily-Refreshed Datasets**: Many high-value platform datasets refresh once per day after ETL completion. Serving repeated paginated API queries directly from Redis avoids SQL Warehouse cold starts, queueing, and compute cost while enabling instant response times through atomic post-ETL pre-warming.

## Decision

### 1. Catalog Entra ID Permission Layer (Defense in Depth)
- **Catalog Sync vs. Subset Modes**: Every dataset policy stores `permission_mode` (`catalog_sync` or `catalog_subset`), `allowed_entra_groups`, and `permissions_synced_at`.
  - `catalog_sync`: Follows all `SELECT` and `ALL PRIVILEGES` principals resolved from Data Dictionary (`GET /api/v1/admin/catalog/tables/{catalog}/{schema}/{table}/permissions`). `BROWSE`-only principals are strictly excluded from data access.
  - `catalog_subset`: Permits stewards to restrict a published API to a subset of the catalog's `SELECT` principals; catalog permission syncs automatically prune any group revoked from Unity Catalog.
- **Shared Entra ID Group Resolution**: Both `datadictionnary` and `table-data-api` resolve caller group memberships through `platform_core.auth.resolve_entra_groups` (inline JWT `groups` claim -> Microsoft Graph OBO / client-credentials overage resolution with SSRF-safe `@odata.nextLink` validation, Redis caching keyed by epoch, and fail-closed `[]` fallback).
- **Fail-Closed Enforcement**: Empty `allowed_entra_groups` denies all delegated callers unless `SELECT_ALL_USERS` is explicitly present. Enforcement runs before OBO token exchange or SQL Warehouse execution in both `GET /api/v1/tables` (discovery filtering) and `GovernanceService.resolve_and_authorize_dataset` (query/export execution), while preserving Databricks OBO and Unity Catalog row filters / column masks as authoritative defense in depth.
- **Drift Remediation**: `POST /api/v1/admin/datasets/sync-permissions` recomputes `SELECT` principals from Data Dictionary, bumps cache epochs in `O(1)` when permissions change, and records `admin.dataset.sync_permissions` audit events.
- **Live sync identity**. Table Data API exchanges the caller's access token for the configured Dictionary delegated scope. It validates all selected catalog responses before applying group changes. Mock development accepts an explicit fixture map.

### 2. Redis query cache for the synthetic backend (`src/query_cache.py`)

Live Databricks queries bypass the Redis result cache and pre-warming. The SQL Statement adapter cannot prove from its response whether the caller's rows or values were filtered. Every live query therefore executes using the caller's Databricks credential.
- **Cache Keying & Isolation**: Cached result pages are stored under keys parameterized by `(dataset_id, active_epoch, scope_key, query_fingerprint, offset)`:
  - `caller_private` (default for `restricted` and `confidential` classifications): Scoped strictly per `caller.oid`.
  - `group_shared`: A synthetic caller can use a shared page after the synthetic warehouse grant check confirms SELECT with zero row filters and column masks. The cache also checks the result metadata before publishing a shared page.
- **Guardrails & Observability**:
  - Responses exceeding `cache_max_entry_bytes` return `X-Cache: BYPASS` and increment bypass telemetry.
  - Optional `stale_while_revalidate_seconds` returns `X-Cache: STALE` while triggering an asynchronous background refresh.
  - Single-flight coalescing (`execute_coalesced`) combines concurrent synthetic requests only for the same caller, query fingerprint, offset, and cursor snapshot.
  - Signed cursors remain verified against caller OID, table name, and query fingerprint before any cache lookup or hit response.
  - Responses include `X-Cache` (`HIT` | `MISS` | `STALE` | `BYPASS`), `X-Cache-Age`, and `X-Cache-TTL` headers (exposed in APIM CORS policy), and query audit events record granular `cache_status` (`hit_warmed` | `hit_ondemand` | `miss` | `stale` | `bypass`).

### 3. Daily Refresh Blue/Green Atomic Pre-Warming
- **Staged epoch cutover**. The synthetic refresh reserves a unique generation and switches the active generation only if all staged pages succeeded and the active generation is still the one it started from. A newer invalidation takes precedence.
- **Warmup sources and RLS guard**. Pre-warming executes configured `warmup_queries` and unfiltered Top-N query shapes. Hot-query diagnostics retain filter columns and operators. Datasets with `caller_private` scope or active RLS or masking grants invalidate their cache instead of sharing warmed pages.
- **Telemetry & Alerts**: `src/monitoring.py` surfaces per-dataset and global hit rates, `hit_warmed` vs `hit_ondemand` split, Hit vs Miss p95 latency, warehouse queries avoided, footprint bytes, and alert rules (`cache_hit_rate_low`, `cache_backend_bypass`, `warmup_failed`).

## Consequences
- Synthetic datasets can serve repeated queries from Redis for the demo. Admin Console reports the offload metrics and refresh outcomes.
- Revoking catalog permissions or dataset policies invalidates cached data in `O(1)` via epoch increment rather than expensive Redis `SCAN`/`KEYS` sweeps.
- Sensitive RLS-protected tables remain strictly isolated per caller OID, prioritizing correctness and confidentiality over shared cache reuse.
