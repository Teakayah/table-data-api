# ADR-003: Azure API Management (APIM) and Developer Onboarding

- **Status**: Accepted
- **Date**: 2026-12-01

## Context
Enterprise developers and partner engineering teams need self-service API discovery, interactive testing, predictable rate limiting, and clear onboarding for both delegated user apps and managed identities without exposing backend compute directly to the internet.

## Decision
1. **Versioned OpenAPI contracts**. The FastAPI-derived snapshot lives in `openapi/v1.json`. APIM imports the generated OpenAPI 3.0.3 consumer contract in `apim/table-data-v1.openapi.json`, which publishes table discovery and queries. CI checks both contracts.
2. **APIM gateway policy**. The API-scope policy validates Entra v2 issuer, tenant, audience and caller permissions. It throttles validated caller identities, applies a subscription quota when a subscription is present, and strips APIM keys before forwarding the original Entra bearer token. APIM supplies the correlation ID for gateway and backend diagnostics.
3. **Authenticated Swagger UI & Onboarding Endpoint**: `/docs` configures Entra OAuth2 Authorization Code + PKCE (`usePkceWithAuthorizationCodeGrant: True`), and `GET /api/v1/developer/onboarding` exposes machine-readable auth settings and copy-pasteable delegated & managed-identity examples.

## Consequences
- Developers discover and test the consumer contract in the APIM Developer Portal. Admin Console keeps dataset and workload approvals and uses the correlation ID for operational support. See the [APIM runbook](../apim/README.md) for the manual staging import and verification.
