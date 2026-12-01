# Deployment Guide

## Container Build (`Dockerfile`)

Multi-stage build running as non-root UID/GID `10001`:

```bash
docker build -t table-data-api:1.0.0 .
docker compose up --build
```

## Kubernetes & Helm (`charts/table-data-api/`, `k8s/`)

The Helm chart deploys separate `api` and `worker` Deployments with independent HPAs, PodDisruptionBudgets, and NetworkPolicies:

```bash
helm upgrade --install table-data-api charts/table-data-api \
  --namespace table-data-api --create-namespace \
  --set environment=production \
  --set entra.tenantId="<TENANT_ID>" \
  --set entra.apiAudience="api://table-data-api" \
  --set databricks.host="https://adb-xxxx.azuredatabricks.net" \
  --set databricks.warehouseId="<WAREHOUSE_ID>"
```

### Production Prerequisites

1. Create Kubernetes Secret `table-data-api-secrets` containing `client-id`, `client-secret`, `cursor-signing-secret`, and `database-url`.
2. Provision PostgreSQL (DDL in `src/store.py` `POSTGRES_DDL`) or an RWX volume for shared export artifacts (`EXPORT_DIR`).
3. Import `openapi/v1.json` and `apim/policy-table-data-api.xml` into Azure API Management.
