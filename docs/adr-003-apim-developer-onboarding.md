# ADR-003: Azure API Management (APIM) and Developer Onboarding

- **Status**: Accepted
- **Date**: 2026-12-01

## Context
Enterprise developers and partner engineering teams need self-service API discovery, interactive testing, predictable rate limiting, and clear onboarding for both delegated user apps and managed identities without exposing backend compute directly to the internet.

## Decision
1. **Versioned OpenAPI Contract (`openapi/v1.json`)**: Generated directly from FastAPI and gated in CI by `scripts/check_openapi_compat.py` to catch breaking removals or schema type changes before release.
2. **APIM Gateway Policy (`apim/policy-table-data-api.xml`)**: Validates Entra RS256 JWTs (`iss`, `aud`, `tid`), enforces per-caller `rate-limit-by-key` and subscription `quota-by-key`, ensures `X-Correlation-ID` propagation, strips APIM subscription keys, and preserves the Entra Bearer token for downstream OBO exchange.
3. **Authenticated Swagger UI & Onboarding Endpoint**: `/docs` configures Entra OAuth2 Authorization Code + PKCE (`usePkceWithAuthorizationCodeGrant: True`), and `GET /api/v1/developer/onboarding` exposes machine-readable auth settings and copy-pasteable delegated & managed-identity examples.

## Consequences
- Developers can discover, test, and integrate against a single versioned contract with consistent gateway protection and observability.
