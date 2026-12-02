# Security Architecture & Controls

## Fail-Closed Startup Validation (`src/config.py`, `platform_core.config`)

Outside `ENVIRONMENT=development` + `ENABLE_MOCK_AUTH=true`:
1. `ENABLE_MOCK_AUTH=true` is rejected (`ConfigError`) in `staging` and `production`.
2. `TENANT_ID` and `API_AUDIENCE` are mandatory (`validate_auth_config`).
3. `CURSOR_SIGNING_SECRET` must be explicitly configured and cannot equal the development default.
4. `REDIS_URL` is mandatory outside `development` and must use authenticated Redis over TLS (`rediss://` + `REDIS_PASSWORD`).
5. Wildcard CORS (`*`) is forbidden outside `development` (`platform_core.middleware.build_cors_origins`).

## Authentication & Authorization (`src/auth.py`, `platform_core.auth`)

- **RS256 Entra JWKS Validation**: Delegated to `platform_core.auth.EntraJWTValidator` (`PyJWT[crypto]`). Rejects non-`RS256` algorithms (`none`, `HS256`), validates `iss` against Entra v1/v2 tenant issuers, validates `tid == TENANT_ID` and `aud == API_AUDIENCE`, enforces `exp`/`nbf`, and refreshes JWKS under an `asyncio.Lock` on `kid` miss.
- **Human Delegated Callers**: Require `TableData.Read` scope, optional `amr="mfa"` (`REQUIRE_MFA_AMR=true`), optional Conditional Access `acrs` (`REQUIRED_AUTH_CONTEXT`), and exchange assertions via Entra On-Behalf-Of (`2ff814a6-3304-4ab8-85cb-cd0e6f879c1d/.default`).
- **Managed Workloads**: Require `TableData.Workload.Read` app role AND an `active` record in `workload_registrations` mapping `entra_app_id` -> least-privilege UC principal and `allowed_datasets`, with explicit Entra->Databricks workload client federation (`DATABRICKS_WORKLOAD_CLIENT_IDS`).
- **Scoped Admin Roles**: `operations_viewer`, `service_operator`, `brand_administrator`, `access_approver`, `api_steward`, and `admin` (superset). Mutating admin endpoints require `X-Target-Environment == ENVIRONMENT` (`platform_core.admin.validate_target_environment`, returning `409 Conflict` when missing or mismatched) and deduplicate via Redis-backed `IdempotencyGuard`.

## Data & Injection Protections

- **Zero Raw SQL Injection**: Table/schema/catalog/column names must match `^[A-Za-z_][A-Za-z0-9_]{0,127}$`; all filter values and warehouse sync `MERGE INTO`/`DELETE FROM` parameters are passed via parameterized bindings (`platform_core.sync_worker.validate_identifier`).
- **No Sensitive Logging**: Tokens, credentials, secrets, and query row values are stripped/redacted via `platform_core.admin.sanitize_audit_details` and never written to logs or `audit_events`.
- **Grant Re-Verification**: Export status checks and artifact downloads re-verify caller ownership, dataset approval, and live UC `SELECT` grants so post-creation grant revocations immediately block downloads (`403`).
- **HTTP Hardening (`platform_core.middleware`)**: `SecurityHeadersMiddleware` (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, strict CSP, prod HSTS), `CorrelationIDMiddleware`, and non-root `readOnlyRootFilesystem: true` containers (`automountServiceAccountToken: false`).
