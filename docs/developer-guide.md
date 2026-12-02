# Table Data API Developer Guide

## 1. Interactive Discovery
- **Swagger UI (PKCE)**: `GET /docs`
- **OpenAPI v1 Specification**: `GET /openapi.json` (snapshot at `openapi/v1.json`)
- **Machine-Readable Onboarding Config**: `GET /api/v1/developer/onboarding`

## 2. Delegated User Flow (Human Caller)
1. Acquire an Entra access token for `<API_SCOPE_URI>/TableData.Read`. The receiving API validates the token against `API_AUDIENCE`.
2. List approved tables via `GET /api/v1/tables`.
3. Query rows via `POST /api/v1/tables/{catalog}/{schema}/{table}/query`:
   ```json
   {
     "columns": ["transaction_id", "department", "amount", "customer_email"],
     "filters": [
       {"column": "region", "op": "eq", "value": "NA"},
       {"column": "amount", "op": "gte", "value": 500}
     ],
     "page_size": 50
   }
   ```
4. Pass `next_cursor` from the response into subsequent calls with the exact same `columns`, `filters`, and `page_size`.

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
1. Request registration of your Entra App / Managed Identity (`entra_app_id`, least-privilege `uc_principal`, `allowed_datasets`) via Admin Console / `POST /api/v1/admin/workloads`.
2. Assign the `TableData.Workload.Read` application role in Entra ID.
3. Acquire a token for `<API_SCOPE_URI>/.default` and call `/query`. Live execution requires the workload's own Databricks federation mapping.

## 4. Asynchronous Full-Result Exports

The following flow is available against the synthetic backend.

1. Submit `POST /api/v1/exports` with an `Idempotency-Key` header and `format` (`jsonl` or `csv`).
2. Poll `GET /api/v1/exports/{job_id}` until `status == "completed"`.
3. Download via `GET /api/v1/exports/{job_id}/download` before `expires_at`.
