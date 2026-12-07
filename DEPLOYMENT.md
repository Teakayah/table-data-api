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

## Monitor client traffic and workers

In Admin Console, open **API monitor** for the target environment. The corresponding Operations Viewer endpoint is `GET /api/v1/admin/status`. Rebuild or deploy the API, both workers, and Admin Console together to see the new signals.

- Request counts combine API replicas over the current minute and the preceding four. They cover query and export routes, including handled validation failures, throttles, and server errors. The p95 is the upper bound of the matching latency bucket. Use gateway telemetry for any request that ends before it reaches the API.
- **Traffic trends** show completed one-minute intervals for the last 15 or 60 minutes, filtered to all routes or one route. Redis keeps request buckets for about an hour. Values appear as traffic arrives after rollout, and minutes without requests have no error rate or p95. Authenticated clients can request the same series with `GET /api/v1/admin/status?trend_minutes=60`.
- Worker metrics show their last successful check-ins, the last published snapshot, the age of the oldest queued export, and failures in the past hour.
- When a client gets an error, use the response's `X-Correlation-ID` or `correlation_id` to search **Recent request errors** or **Unified Audit Trail**. Recent request errors show up to 100 entries from the last 15 minutes. Respect `Retry-After` on throttled requests. Fixed-window throttles return the seconds until the current window resets.

The API evaluates alerts once a minute using shared Redis state, even with Admin Console closed. It logs transitions as `table_data_api_alert code=<code> state=firing` or `state=resolved`. Route those log events through your deployment's log collector to deliver notifications to operators. In standalone Compose, follow the events with `docker compose logs -f api`. Use the platform's service-availability monitor for a full API or Redis outage.

### Deliver alerts and probe uptime

Admin Console can opt in to recent alert transitions at `GET /api/v1/admin/status?include_notifications=true`. This uses the existing Operations Viewer authorization and internal Redis. The notification payload includes the alert code, state, and time. Operator-level follows and browser permissions are managed by Admin Console.

The log event's `details` JSON includes the first observed firing time and the observed values and thresholds. Namespace and cluster identify the environment. Keep both warning and informational logs to capture firing and recovery. Group by environment and alert code and process `firing` and `resolved` separately. Use the first firing timestamp as part of the deduplication key.

For AKS with Container Insights, start with [the ContainerLogV2 query](docs/azure-monitor-alerts.kql). Scope the query to the API's cluster and namespace, then connect a [log search alert rule](https://learn.microsoft.com/en-us/azure/azure-monitor/alerts/alerts-create-log-alert-rule) to the operations team's existing action group. Test both event states in staging and configure the destination to deduplicate overlapping evaluations. [ContainerLogV2 reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/containerlogv2)

From a monitor outside the Table Data API pods, probe `/health/ready` on the same private ingress or service path clients use. Expect HTTP 200. A timeout, network error, or HTTP 503 should alert through the uptime monitor even if no API process is available to log an event. For a staging smoke check, substitute the private hostname in `curl --fail --silent --show-error --max-time 5 https://table-data-api.platform.internal/health/ready`.

| Alert code | Default trigger |
| --- | --- |
| `sync_stale` | Sync worker has missed check-ins for five minutes or the published snapshot is at least ten minutes old. Evaluated after a ten-minute startup grace period. |
| `export_worker_stale` | Export worker has missed check-ins for five minutes, where exports are enabled. |
| `export_queue_stalled` | An export has waited at least five minutes and no export has started in that period. |
| `server_errors_sustained` | The same route returned at least five 5xx responses and at least 10% 5xx in each of the last two complete minutes. |

## Cut over existing SQLite state

1. Stop the legacy API and export workers. Make a SQLite backup with the legacy deployment quiesced. Store the backup and any old export artifacts securely for the approved retention period.
2. Check counts from the checkout with `python -m scripts.migrate_sqlite /path/to/backup.sqlite`. The default mode reads the backup and prints counts.
3. Configure the target Redis and snapshot path. Keep new API writers and the sync worker stopped. Run `python -m scripts.migrate_sqlite /path/to/backup.sqlite --apply`. It queues policies, workloads, quotas, grants, audit history and export metadata. An active or queued legacy export becomes a failed job that can be resubmitted. Completed legacy exports are imported as expired metadata.
4. Start one sync worker and wait for the state tables and snapshot to be populated. Check import counts and the dead-letter queue for the `table-data-api:stream:pending_sync` stream. Start the API and verify selected historic policies, revoked grants, quota values, and audit records before allowing traffic.
5. Retain the legacy backup through verification. If cutover fails before accepting writes on the new platform, stop the new services and resume the legacy deployment from the quiesced backup. A rollback after accepting new mutations requires reconciling those mutations before reopening the legacy deployment.

The importer rejects conflicting destination rows and can be rerun after an interruption while writers remain paused. Provision the target tables before connecting the production sync worker. Demo seed policies are restricted to development.
