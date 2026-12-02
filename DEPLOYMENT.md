# Deployment Guide

## Container Build (`Dockerfile`)

Build with `data-platform-common` checked out beside this repository. Compose uses
the same sibling path by default. Set `PLATFORM_COMMON_SOURCE` to override it.

```bash
docker buildx build --load --build-context platform_common=../data-platform-common -t table-data-api:1.0.0 .
docker compose up --build
```

For GitHub CI and image publication, set `PLATFORM_COMMON_REPOSITORY` to the shared
GitHub repository and `PLATFORM_COMMON_REF` to its full commit SHA. For a private
shared repository, configure `PLATFORM_COMMON_READ_TOKEN` with read access.

## Kubernetes & Helm (`charts/table-data-api/`, `k8s/`)

The Helm chart deploys separate `api` and `worker` Deployments with independent HPAs, PodDisruptionBudgets, and NetworkPolicies:

```bash
helm upgrade --install table-data-api charts/table-data-api \
  --namespace table-data-api --create-namespace \
  --set environment=staging \
  --set entra.tenantId="<TENANT_ID>" \
  --set entra.apiAudience="<TABLE_API_CLIENT_ID>" \
  --set entra.apiScopeUri="api://<TABLE_API_CLIENT_ID>" \
  --set requireMfaAmr=false \
  --set requiredAuthContext="<DATA_AUTH_CONTEXT_ID>" \
  --set databricks.host="https://adb-xxxx.azuredatabricks.net" \
  --set databricks.warehouseId="<WAREHOUSE_ID>"
```

### Production Prerequisites

1. Create Kubernetes Secret `table-data-api-secrets` containing `client-id`, `client-secret`, `cursor-signing-secret`, and `database-url`.
2. For v2 tokens, set `requireMfaAmr: false` and enforce MFA through Entra Conditional Access. Optionally set `requiredAuthContext` for data and `requiredAdminAuthContext` for management. Configure the matching policies in Entra.
3. Import `openapi/v1.json` and `apim/policy-table-data-api.xml` into Azure API Management.

The current state store uses SQLite WAL and requires same-host access for
processes sharing its database. The distributed state-store migration and
multi-node rollout are tracked in the common-platform TODO.
