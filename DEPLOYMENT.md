# Deployment guide

## Run a local demo

Check out `data-platform-common` beside this repository. From PowerShell or a shell with Docker Compose v2, run:

```text
docker compose up --build -d
docker compose ps
```

The API listens on port 8000 on the VM loopback interface. Open `http://localhost:8000/docs` on the VM. Compose starts the API, export worker, warehouse sync worker, and an internal Redis service with AOF persistence. In the demo, the synthetic warehouse also persists in Redis. The sync worker publishes DuckDB snapshots on a shared volume. Use `PLATFORM_COMMON_SOURCE` to override the sibling checkout path.

To build only the demo image:

```text
docker buildx build --load --build-context platform_common=../data-platform-common -t table-data-api:1.0.0 .
```

## Provision staging or production

- Provision authenticated TLS Redis with AOF and durable Redis storage. Use separate credentials for the application and restrict access to the Table Data API key prefix.
- Provision a Databricks SQL warehouse and a dedicated catalog and schema for the six API state tables. Run [the table DDL](sql/create-sync-tables.sql) with that catalog and schema selected. Grant the sync service principal warehouse access, catalog and schema usage, and `SELECT` and `MODIFY` on those six tables. Configure a Databricks OAuth M2M credential for that principal.
- Create `table-data-api-redis` with keys `url` and `password`, `table-data-api-secrets` with keys `client-secret` and `cursor-signing-secret`, and `table-data-api-warehouse-sync` with keys `client-id` and `client-secret`. The warehouse sync credential is mounted only as explicit environment references on the singleton worker.
- Provide a ReadWriteMany storage class backed by shared storage that supports atomic file replacement. The API and export worker mount the snapshot volume read-only. The API reports unready until the initial snapshot is available.
- Provide ingress TLS and, if required, adjust the allowed network ranges and the Redis port in the chart. Configure Entra tenant, application client ID and API audience. For v2 tokens, set `REQUIRE_MFA_AMR` to `false` and provide Entra Conditional Access authentication context IDs for data and management.
- Stage or production exports return HTTP 503 until delegated background execution is available. Synthetic exports are available in the local demo.

Create a values override with the actual identity, warehouse, auth context, image digest and storage settings. The keys needed beyond the chart defaults are:

```yaml
warehouseSync:
  catalog: data_governance
  schema: table_data_api
platform-app:
  environment: staging
  auth:
    tenantId: "<tenant-id>"
    clientId: "<app-registration-client-id>"
    apiAudience: "<token-audience>"
  config:
    API_SCOPE_URI: "api://<app-registration-client-id>"
    REQUIRED_AUTH_CONTEXT: "<data-auth-context>"
    REQUIRED_ADMIN_AUTH_CONTEXT: "<admin-auth-context>"
    DATABRICKS_HOST: "https://<workspace-host>"
    DATABRICKS_WAREHOUSE_ID: "<warehouse-id>"
  image:
    repository: "<published-image-repository>"
    digest: "sha256:<published-image-digest>"
  persistence:
    storageClassName: "<RWX-storage-class>"
exportsPersistence:
  storageClassName: "<RWX-storage-class>"
```

From the API checkout, with the common source beside it:

```bash
helm dependency build charts/table-data-api
helm lint --strict charts/table-data-api -f staging-values.yaml
helm upgrade --install table-data-api charts/table-data-api \
  --namespace table-data-api --create-namespace -f staging-values.yaml --atomic --timeout 5m
```

The API, export worker, and singleton warehouse sync worker use the same image digest. For GitHub Actions, make the common repository accessible to the API repository and provide a read-only `PLATFORM_COMMON_TOKEN` if the common checkout is private. The transition workflows reference `feat/common-platform`. Pin both the reusable workflow and its common-source checkout to the same commit for a release. Set `TABLE_DATA_API_HELM_VALUES` to the environment values file relative to the chart before dispatching a deployment. The release workflow scans the image before publishing it.

## Cut over existing SQLite state

1. Stop the legacy API and export workers. Make a SQLite backup with the legacy deployment quiesced. Store the backup and any old export artifacts securely for the approved retention period.
2. Check counts from the checkout with `python -m scripts.migrate_sqlite /path/to/backup.sqlite`. The default mode reads the backup and prints counts.
3. Configure the target Redis and snapshot path. Keep new API writers and the sync worker stopped. Run `python -m scripts.migrate_sqlite /path/to/backup.sqlite --apply`. It queues policies, workloads, quotas, grants, audit history and export metadata. An active or queued legacy export becomes a failed job that can be resubmitted. Completed legacy exports are imported as expired metadata.
4. Start one sync worker and wait for the state tables and snapshot to be populated. Check import counts and the dead-letter queue for the `table-data-api:stream:pending_sync` stream. Start the API and verify selected historic policies, revoked grants, quota values, and audit records before allowing traffic.
5. Retain the legacy backup through verification. If cutover fails before accepting writes on the new platform, stop the new services and resume the legacy deployment from the quiesced backup. A rollback after accepting new mutations requires reconciling those mutations before reopening the legacy deployment.

The importer rejects conflicting destination rows and can be rerun after an interruption while writers remain paused. Provision the target tables before connecting the production sync worker. Demo seed policies are restricted to development.
