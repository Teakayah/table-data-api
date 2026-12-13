-- Set the target catalog and schema in the Databricks SQL session before running.
-- Provision with a deployment identity and grant the sync principal only its runtime privileges.
CREATE TABLE IF NOT EXISTS dataset_policies (
  dataset_id STRING NOT NULL, catalog_name STRING, schema_name STRING, table_name STRING,
  classification STRING, allowed_columns STRING, max_page_size BIGINT, export_enabled BOOLEAN,
  max_export_rows BIGINT, max_export_bytes BIGINT, approval_status STRING, description STRING,
  steward_email STRING, updated_by STRING, updated_at STRING,
  permission_mode STRING, allowed_entra_groups STRING, permissions_synced_at STRING,
  cache_enabled BOOLEAN, cache_ttl_seconds BIGINT, cache_scope STRING,
  stale_while_revalidate_seconds BIGINT, cache_max_entry_bytes BIGINT,
  warmup_enabled BOOLEAN, warmup_max_pages BIGINT, warmup_queries STRING, auto_warm_top_n BIGINT
) USING DELTA;

CREATE TABLE IF NOT EXISTS workload_registrations (
  workload_id STRING NOT NULL, name STRING, entra_app_id STRING, uc_principal STRING,
  allowed_datasets STRING, status STRING, description STRING, created_by STRING, updated_at STRING
) USING DELTA;

CREATE TABLE IF NOT EXISTS quota_configs (
  scope STRING NOT NULL, max_concurrent_queries BIGINT, max_concurrent_exports BIGINT,
  max_rows_per_query BIGINT, max_bytes_per_query BIGINT, query_timeout_seconds BIGINT,
  warehouse_max_concurrency BIGINT, updated_by STRING, updated_at STRING
) USING DELTA;

CREATE TABLE IF NOT EXISTS export_jobs (
  job_id STRING NOT NULL, caller_oid STRING, caller_email STRING, caller_type STRING,
  uc_principal STRING, dataset_id STRING, catalog_name STRING, schema_name STRING,
  table_name STRING, columns_json STRING, filters_json STRING, format STRING, status STRING,
  row_count BIGINT, byte_count BIGINT, artifact_path STRING, error_code STRING,
  error_message STRING, correlation_id STRING, created_at STRING, started_at STRING,
  completed_at STRING, expires_at STRING, worker_id STRING, caller_groups_json STRING
) USING DELTA;

CREATE TABLE IF NOT EXISTS audit_events (
  event_id STRING NOT NULL, correlation_id STRING, service STRING, environment STRING,
  actor_email STRING, actor_oid STRING, actor_role STRING, caller_type STRING, principal STRING,
  action STRING, resource STRING, table_full_name STRING, query_id STRING, rows_returned BIGINT,
  bytes_returned BIGINT, latency_ms BIGINT, outcome STRING, created_at STRING, details_json STRING
) USING DELTA;

CREATE TABLE IF NOT EXISTS uc_grants (
  grant_id STRING NOT NULL, principal STRING, dataset_id STRING, privilege STRING,
  row_filter_json STRING, masked_columns_json STRING, status STRING, updated_at STRING
) USING DELTA;
