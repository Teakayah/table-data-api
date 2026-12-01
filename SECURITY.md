# Security Architecture & Controls

## Fail-Closed Startup Validation (`src/config.py`)

Outside `ENVIRONMENT=development` + `ENABLE_MOCK_AUTH=true`:
1. `ENABLE_MOCK_AUTH=true` is rejected (`RuntimeError`) in `staging` and `production`.
2. `TENANT_ID` and `API_AUDIENCE` are mandatory.
3. `CURSOR_SIGNING_SECRET` must be explicitly configured and cannot equal the development default.
4. Wildcard CORS (`*`) is forbidden outside `development`.

## Authentication & Authorization (`src/auth.py`)

- **RS256 Entra JWKS Validation**: Rejects non-`RS256` algorithms (`none`, `HS256`), validates `iss` against Entra v1/v2 tenant issuers, validates `tid == TENANT_ID` and `aud == API_AUDIENCE`, enforces `exp`/`nbf`, and refreshes JWKS under an `asyncio.Lock` on `kid` miss.
- **Human Delegated Callers**: Require `TableData.Read` scope, optional `amr="mfa"` (`REQUIRE_MFA_AMR=true`), and exchange assertions via Entra On-Behalf-Of (`2ff814a6-3304-4ab8-85cb-cd0e6f879c1d/.default`).
- **Managed Workloads**: Require `TableData.Workload.Read` app role AND an `active` record in `workload_registrations` mapping `entra_app_id` -> least-privilege UC principal and `allowed_datasets`.
- **Scoped Admin Roles**: `operations_viewer`, `service_operator`, `brand_administrator`, `access_approver`, `api_steward`, and `admin` (superset). Mutating admin endpoints require `X-Target-Environment == ENVIRONMENT` (409 on mismatch).

## Data & Injection Protections

- **Zero Raw SQL Injection**: Table/schema/catalog/column names must match `^[A-Za-z_][A-Za-z0-9_]{0,127}$`; all filter values are passed via parameterized bindings.
- **No Sensitive Logging**: Tokens, credentials, secrets, and query row values are never written to logs or `audit_events`.
- **Grant Re-Verification**: Export status checks and artifact downloads re-verify caller ownership, dataset approval, and live UC `SELECT` grants so post-creation grant revocations immediately block downloads (`403`).
- **HTTP Hardening**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on `/api/*`, and non-root read-only container filesystems.
