# Deployment Guide

## Container Build (`Dockerfile`) & Local Compose

Build with `data-platform-common` checked out beside this repository. Compose starts Redis (with AOF persistence enabled), `api`, and `worker` services using the sibling `data-platform-common` context by default (`PLATFORM_COMMON_SOURCE` overrides the path).

```bash
docker buildx build --load --build-context platform_common=../data-platform-common -t table-data-api:1.0.0 .
docker compose up --build
```

For GitHub CI and image publication, `ci.yml` and `cd.yml` invoke the reusable workflows in `data-platform-common` (`reusable-python-ci.yml` and `reusable-helm-cd.yml`), including Trivy image scanning and OpenAPI compatibility checks.

## Kubernetes & Helm (`charts/table-data-api/` -> `platform-app`)

`charts/table-data-api/` is a thin wrapper referencing the shared `platform-app` library chart in `data-platform-common`. It deploys:
- Stateless `api` Deployment + Service + Ingress + NetworkPolicy + PodDisruptionBudget + API HPA (`platform-app.hpa`).
- Horizontally scalable export `worker` Deployment + separate export worker HPA (`exportWorker.hpa`).
- Singleton `sync-worker` Deployment (`syncWorker.replicas: 1`, `strategy: Recreate`) draining `stream:pending_sync` to the warehouse and rebuilding RO DuckDB snapshots.
- Mandatory Redis TLS (`rediss://`), Secret-backed auth, and AOF persistence (`redis.persistence.appendonly: true`).

```bash
helm dependency build charts/table-data-api
helm upgrade --install table-data-api charts/table-data-api \
  --namespace table-data-api --create-namespace \
  --set platform-app.environment=staging \
  --set platform-app.auth.tenantId="<TENANT_ID>" \
  --set platform-app.auth.apiAudience="<TABLE_API_CLIENT_ID>" \
  --set platform-app.config.API_SCOPE_URI="api://<TABLE_API_CLIENT_ID>" \
  --set platform-app.config.REQUIRE_MFA_AMR="false" \
  --set platform-app.config.REQUIRED_AUTH_CONTEXT="<DATA_AUTH_CONTEXT_ID>" \
  --set platform-app.config.DATABRICKS_HOST="https://adb-xxxx.azuredatabricks.net" \
  --set platform-app.config.DATABRICKS_WAREHOUSE_ID="<WAREHOUSE_ID>"
```

### Production Prerequisites

1. Create Kubernetes Secret `table-data-api-redis` containing `url` (`rediss://...`) and `password`.
2. Create Kubernetes Secret `table-data-api-secrets` containing `client-id`, `client-secret`, and `cursor-signing-secret`.
3. For v2 tokens, set `REQUIRE_MFA_AMR: "false"` and enforce MFA through Entra Conditional Access (`REQUIRED_AUTH_CONTEXT` / `REQUIRED_ADMIN_AUTH_CONTEXT`).
4. Import `openapi/v1.json` and `apim/policy-table-data-api.xml` into Azure API Management.
