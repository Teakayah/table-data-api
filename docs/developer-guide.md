# Table Data API Developer Guide

## 1. Interactive Discovery
- **APIM Developer Portal**: Sign in with your organization account and open **Table Data API** to browse the published operations. The test console uses your delegated Entra account. Ask the platform team for the environment's gateway URL and product subscription key.
- **Swagger UI (PKCE)**: `GET /docs`
- **OpenAPI v1 Specification**: `GET /openapi.json` (snapshot at `openapi/v1.json`)
- **Machine-Readable Onboarding Config**: `GET /api/v1/developer/onboarding`

## 2. Delegated User Flow & Catalog Entra ID Prerequisites

Datasets published through Table Data API inherit their Entra ID authorization from the Data Dictionary / Unity Catalog permission layer (`catalog_sync` or `catalog_subset`).

- **Discovery (`GET /api/v1/tables`)**: Only datasets that are `approved` **and** intersect your Entra ID group memberships (resolved inline or via Microsoft Graph overage, or marked `SELECT_ALL_USERS`) appear in the listing. `BROWSE`-only catalog grants do not permit API reads.
- **Fail-Closed Queries (`POST /api/v1/tables/{catalog}/{schema}/{table}/query`)**: Callers without matching Entra ID `SELECT` group membership receive `403 Forbidden` before SQL Warehouse execution. Unity Catalog row filters and column masks continue to be enforced per caller via Entra OBO.

1. Request access to the dataset through your API Steward or request catalog `SELECT` group membership. Acquire an Entra access token for `<API_SCOPE_URI>/TableData.Read` using Authorization Code with PKCE for a public client. For Entra v2 tokens the receiving API validates the `aud` claim against the API app's client ID. Complete any Conditional Access prompt.
2. List approved tables via `GET /api/v1/tables`.
3. Query rows via `POST /api/v1/tables/{catalog}/{schema}/{table}/query`:
   ```bash
   curl -i -X POST "${TABLE_DATA_API_BASE_URL}/api/v1/tables/prod_catalog/finance/gl_transactions/query" \
     -H "Authorization: Bearer ${ENTRA_USER_TOKEN}" \
     -H "Ocp-Apim-Subscription-Key: ${APIM_SUBSCRIPTION_KEY}" \
     -H "Content-Type: application/json" \
     -d '{
       "columns": ["transaction_id", "department", "amount"],
       "filters": [
         {"column": "region", "op": "eq", "value": "NA"},
         {"column": "amount", "op": "gte", "value": 500}
       ],
       "page_size": 50
     }'
   ```
4. Pass `next_cursor` from the response into subsequent calls with the exact same `columns`, `filters`, and `page_size`.

For requests outside the test console, set `TABLE_DATA_API_BASE_URL` to `https://<gateway-host>/table-data`. Send your bearer access token in `Authorization` and the APIM subscription key in `Ocp-Apim-Subscription-Key` when required. Supply a user access token issued for the Table Data API and keep it in the client session or process.

### Response Headers & Daily Cache Semantics

| Header | Meaning |
|---|---|
| `X-Cache` | Query cache outcome: `HIT` (warmed or on-demand cache hit), `MISS` (queried SQL Warehouse), `STALE` (served within SWR grace window while refreshing asynchronously), or `BYPASS` (uncached dataset or payload exceeded `cache_max_entry_bytes`). |
| `X-Cache-Age` | Elapsed age in seconds since the cached page was materialized or warmed. |
| `X-Cache-TTL` | Configured dataset cache lifetime in seconds (commonly `86400`s for daily-refreshed datasets). |
| `X-Correlation-ID` | Request trace ID for support lookup in APIM logs and Admin Console. |

Live Databricks queries return `X-Cache: BYPASS` and run with the caller's credential on every request. Daily pre-warming runs against the synthetic backend only. There, a successful refresh publishes the new cache generation atomically. Failed or superseded refreshes leave the active generation in place. Hot-query diagnostics retain filter columns and operators. Only unfiltered recorded shapes are eligible for automatic pre-warming. Stewards can still configure approved, explicit warmup filters.

### Conditional Access step-up

When `REQUIRED_AUTH_CONTEXT` is set and a delegated token lacks that context,
the API returns `401` with a Bearer `WWW-Authenticate` challenge. An OAuth client
can decode the Base64 `claims` parameter to JSON, request another Entra token for
the same scope with that claims request, and retry after successful authentication.
Only follow challenges from your configured API and tenant. Management endpoints
require the `TableData.Admin` delegated scope and the appropriate admin role.
`REQUIRED_ADMIN_AUTH_CONTEXT` can request a separate step-up policy for those endpoints.

See [Microsoft Entra claims challenges](https://learn.microsoft.com/en-us/entra/identity-platform/claims-challenge).

## 3. Managed Workload Flow (Daemon / ETL)
1. Identify the managed identity by its Entra client ID and service principal object ID. Request workload registration in Admin Console with the allowed datasets and a least-privilege Unity Catalog principal.
2. Ask the Entra administrator to assign the `TableData.Workload.Read` application role on the Table Data API. The issued access token must include `idtyp=app` and the assigned role.
3. From the Azure workload, acquire a token for `<API_SCOPE_URI>/.default` using its managed identity. For a user-assigned identity, configure its client ID. Call `GET /api/v1/tables`, then query one of the approved tables. Live execution requires the workload's own Databricks federation mapping.

### Verify the first client requests

After the Console onboarding request is saved and the dataset is approved, run the generated query through the environment's APIM gateway with the client's own identity. Repeat the query with the designated second identity, which needs permission to call the API and must lack access to the dataset. Confirm the client receives `200` and the second identity receives `403`, then share the two `X-Correlation-ID` response headers with the access approver.

The Console checks the Table Data API audit log for the requested dataset, approved policy revision, caller identities, and successful projection. If the request was stopped by APIM or Entra before the API recorded it, use the gateway or identity logs to investigate. Share request IDs and keep access tokens and subscription keys in the client environment.

## 4. Troubleshooting

| Response | What to check |
|---|---|
| `401` | Confirm that the token is current, has the right tenant and API audience, and comes with the subscription key if required. If `WWW-Authenticate` includes a claims challenge, complete the requested step-up. |
| `403` | Confirm that the token has the correct delegated scope or workload role and that the dataset grant is active. |
| `429` | Wait for the interval in `Retry-After` when present and slow down concurrent calls. |

Send support the environment, approximate time, and `X-Correlation-ID` from the response. Keep bearer tokens, subscription keys, and data out of support requests.

## 5. Asynchronous Full-Result Exports

The following flow is available directly against the synthetic demo backend. The APIM consumer API publishes table discovery and queries.

1. Submit `POST /api/v1/exports` with an `Idempotency-Key` header and `format` (`jsonl` or `csv`).
2. Poll `GET /api/v1/exports/{job_id}` until `status == "completed"`.
3. Download via `GET /api/v1/exports/{job_id}/download` before `expires_at`.

## 6. Upgrade catalog permissions and cache configuration

1. Pause traffic to the old API and stop the old sync workers. For a new schema, run [`create-sync-tables.sql`](../sql/create-sync-tables.sql). For an existing schema, select the API's sync catalog and schema, then apply the two statements in [migration 001](../sql/migrations/001-catalog-permissions-and-cache.sql). If a statement already ran, inspect the columns and apply only the remaining changes.
2. Deploy a Dictionary API version that serves the catalog permissions endpoint. Set `DATA_DICTIONARY_URL` to its HTTPS service origin and `DATA_DICTIONARY_SCOPE` to its delegated scope, such as `api://<dictionary-app-id>/Dictionary.Access`. Grant the Table Data API app that delegated scope and consent it. The operator needs the Table Data API admin scope and a role that can read catalog permissions in Dictionary.
3. Run permission sync in the maintenance window. Start with `POST /api/v1/admin/datasets/sync-permissions` and `dry_run=true` for the approved dataset IDs. Review the proposed groups against Unity Catalog. If a policy uses `catalog_subset`, configure its intended subset before syncing. Rerun with `dry_run=false`, drain the writes, and verify the new snapshot. Missing groups deny discovery and queries until the policy is backfilled. Test one authorized and one denied caller before restoring traffic.
4. Clear any remaining `table-data-api:qcache:hot:*` keys from the API's Redis database after the old replicas stop. These are disposable diagnostics from the previous version. The new API removes each legacy key when the corresponding dataset's telemetry is accessed or recorded. The new `table-data-api:qcache:hot-shapes:*` keys contain the redacted shapes.

## 7. Curated Consumer API v1.1 Features (`ETag` / `304`, Schema, PK Lookup, Aggregates)

1. **Inspect approved schema & capabilities:** Call `GET /api/v1/tables/{catalog}/{schema}/{table}/schema` to inspect approved columns, SQL types, PII hints, `primary_key_column`, `sortable_columns`, `curated_presets`, and feature flags (`allow_sorting`, `allow_pk_lookup`, `allow_aggregates`).
2. **Sorted or preset-governed queries:** Pass `"order_by": [{"column": "amount", "direction": "desc"}]` (when `allow_sorting=True`) or `"preset_name": "<preset>"` in `POST .../query`. Presets work in both `flexible` and `curated_presets_only` modes (unknown presets return `400`, and `curated_presets_only` requires `preset_name`). Sorting by a Unity Catalog masked column returns `403`.
3. **Single-record PK lookup & bounded aggregates:** Use `GET .../records/{record_id}` (when `allow_pk_lookup=True`) and `POST .../aggregate` (when `allow_aggregates=True`; live Databricks queries execute via `/api/2.0/sql/statements` while UC masked columns are blocked for `group_by`/non-`count` metrics).
4. **Conditional validation (`304 Not Modified`), freshness & audit:** Cacheable consumer endpoints return `ETag`, `X-Data-Freshness`, and `X-Cache*` headers (plus `Deprecation` / `Sunset` when deprecated). Re-send `If-None-Match: <etag>` to receive `304 Not Modified` with zero body transfer and zero SQL Warehouse execution after auth passes; cache hits and `304` responses are recorded in the audit trail.
5. **Self-service publication drafts & admin verification:** Interactive delegated callers (not workloads) with catalog `SELECT` privileges can submit `POST /api/v1/tables/publication-requests` (rate-limited, identifier-validated) to create a `pending` draft policy. Stewards verify policies in Admin Console via `POST /api/v1/admin/datasets/{dataset_id}/try-query` (`TableData.Admin`, capped at `LIMIT 5`).
6. **DQ cutover protection:** Datasets configured with `require_dq_pass=True` fail closed (`status="held_dq_failed"`, `dq_status="UNKNOWN"` when omitted) during daily cache refresh unless Data Dictionary reports `PASS`, keeping the prior verified cache epoch active.

## 8. Security & Least-Privilege Controls (December 2026 Audit)

- **SQL Identifier & Engine Safety (`src/schemas/management.py`, `src/warehouse_synthetic.py`, `src/routers/management_preflight.py`, `src/routers/management_cache.py`)**: All policy catalog/schema/table/column identifiers are strictly validated via `validate_identifier()`, local synthetic DuckDB execution disables external extension/network access (`SET enable_external_access = false;`), and admin preflight/try-query endpoints enforce per-caller query rate limits.
- **Data Quality Metadata OBO & SSRF Hardening (`src/routers/management_cache.py`)**: Live Data Dictionary DQ lookups encode table names safely, disable ambient HTTP proxy resolution (`trust_env=False`), and exchange the caller token via OBO (`DATA_DICTIONARY_SCOPE`) outside mock mode.
- **Export Governance & CSV Safety (`src/exports.py`, `src/worker.py`)**: Asynchronous exports block `curated_presets_only` bypasses (`403`), inject policy `forced_filters` server-side at both job creation and worker execution, enforce incremental artifact byte limits while streaming rows, and escape spreadsheet formulas via `sanitize_csv_cell`.
- **Preflight Cache & Self-Service Publication Guards (`src/query_cache.py`, `src/routers/tables_curation.py`)**: Pre-warm gating fails closed when UC grant resolution returns `None`, aggregate cache fingerprints preserve `group_by` order and enforce `max_bytes_per_query` on cache hits, and `POST /api/v1/tables/publication-requests` gates unauthorized policy existence probes (`403`), checks catalog `SELECT` privileges when schema columns are present, and caps pending drafts at 10 per caller (`429`).
- **APIM, Kubernetes & CD Hardening (`apim/policy-table-data-api.xml`, `charts/table-data-api/templates/platform.yaml`, `docker-compose.yml`, `.github/workflows/cd.yml`)**: APIM enforces pre-auth IP rate limiting, strips spoofed internal/proxy headers (`X-Target-Environment`, `X-Real-IP`, `X-Forwarded-Host/Proto`, `X-Demo-Persona`, `X-Actor`, `X-Internal-Actor`), enforces Entra-only daily quota, and adds HSTS/nosniff headers; worker pods drop Ingress and omit `CLIENT_SECRET`/`CURSOR_SIGNING_SECRET`. Operational follow-ups (external Action SHA-pinning and live `pip-audit --strict`) are tracked in [Data Dictionary Security Hardening Report](../../datadictionnary/docs/security/vulnerability-scan-and-remediation-2026-12.md).
