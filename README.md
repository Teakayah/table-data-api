# Table Data API

Governed, identity-scoped REST API for querying Unity Catalog tables and running asynchronous full-result exports, complete with Entra ID OBO/Managed Workload RBAC, APIM policies, authenticated Swagger UI, and scoped Admin Console integration.

## Key Capabilities

- **Zero-Trust Identity & Unity Catalog Enforcement**:
  - Human delegated callers use `TableData.Read` and Entra On-Behalf-Of so Databricks Unity Catalog applies the caller's grants, row filters, and column masks. Token validation uses `platform-core`. A configured Conditional Access authentication context prompts OAuth clients for a new token.
  - Managed workloads (`TableData.Workload.Read`) must also exist in the `workload_registrations` registry mapping `entra_app_id` -> least-privilege UC principal and allowed datasets.
- **SQL-Injection-Free Query API**:
  - `POST /api/v1/tables/{catalog}/{schema}/{table}/query` accepts validated column projections and a typed structured filter AST (`eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `in`, `contains`), strictly parameterized with zero raw SQL interpolation.
- **HMAC-SHA256 Signed Opaque Pagination Cursors**:
  - Bound to `(caller_oid, table_full_name, query_fingerprint, snapshot_id, offset, expires_at)` — rejects tampered, expired, or cross-caller cursors.
- **Asynchronous Full-Result Exports (`jsonl` / `csv`)**:
  - The synthetic backend supports `POST /api/v1/exports`, the standalone worker, TTL cleanup, and grant re-verification. Live Databricks exports remain gated pending delegated execution and download-time authorization.
- **Scoped Admin API & Developer Onboarding**:
  - Matches the Cross-App Admin Contract (`/api/v1/admin/status`, `/api/v1/admin/audit`, `/api/v1/admin/datasets`, `/api/v1/admin/workloads`, `/api/v1/admin/quotas`, `/api/v1/admin/exports`) with `X-Correlation-ID`, `X-Target-Environment` 409 guard, and `Idempotency-Key`.
  - Authenticated Swagger UI (`/docs`), `GET /api/v1/developer/onboarding`, `openapi/v1.json`, and `scripts/check_openapi_compat.py`.

## Quick Start (Local Development)

With `data-platform-common` checked out beside this repository, install from the shared source alongside the API requirements.

```bash
python -m pip install -r requirements-dev.txt ../data-platform-common/packages/platform-core
export ENVIRONMENT=development
export ENABLE_MOCK_AUTH=true
uvicorn src.main:app --reload --port 8000
```

Run the standalone export worker in a second terminal:

```bash
python -m src.worker --poll-interval 1.0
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
