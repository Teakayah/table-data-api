# Table Data API Developer Guide

## 1. Interactive Discovery
- **Swagger UI (PKCE)**: `GET /docs`
- **OpenAPI v1 Specification**: `GET /openapi.json` (snapshot at `openapi/v1.json`)
- **Machine-Readable Onboarding Config**: `GET /api/v1/developer/onboarding`

## 2. Delegated User Flow (Human Caller)
1. Acquire an Entra ID access token with scope `api://table-data-api/TableData.Read` (with MFA if `REQUIRE_MFA_AMR=true`).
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

## 3. Managed Workload Flow (Daemon / ETL)
1. Request registration of your Entra App / Managed Identity (`entra_app_id`, least-privilege `uc_principal`, `allowed_datasets`) via Admin Console / `POST /api/v1/admin/workloads`.
2. Assign the `TableData.Workload.Read` application role in Entra ID.
3. Acquire a token for `api://table-data-api/.default` and call `/query` or `/api/v1/exports`.

## 4. Asynchronous Full-Result Exports
1. Submit `POST /api/v1/exports` with an `Idempotency-Key` header and `format` (`jsonl` or `csv`).
2. Poll `GET /api/v1/exports/{job_id}` until `status == "completed"`.
3. Download via `GET /api/v1/exports/{job_id}/download` before `expires_at`.
