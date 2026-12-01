# Azure API Management (APIM) Onboarding & Import

This directory contains the APIM integration artifacts for **Table Data API**:

- `openapi-import.yaml` — APIM import descriptor referencing `../openapi/v1.json` with APIM gateway URLs, OAuth2 Entra configuration, and product tiers.
- `policy-table-data-api.xml` — APIM inbound/outbound policy XML enforcing:
  1. `validate-jwt` against Entra ID (`openid-config`, `aud`, `iss`, `tid`).
  2. Per-caller (`oid`) `rate-limit-by-key` (120 calls / 60s) and daily subscription `quota-by-key`.
  3. `X-Correlation-ID` generation and propagation.
  4. Stripping `Ocp-Apim-Subscription-Key` before forwarding the caller's Entra Bearer token (required for Databricks OBO exchange).

## Named Values Required in APIM
- `entra-tenant-id`: Your Microsoft Entra ID Tenant GUID.
- `table-data-api-audience`: API Application ID URI (e.g. `api://table-data-api`).
- `table-data-api-backend-url`: Internal private AKS / VNet URL of the `table-data-api` service.

See [docs/adr-003-apim-developer-onboarding.md](../docs/adr-003-apim-developer-onboarding.md) for the full developer onboarding runbook.
