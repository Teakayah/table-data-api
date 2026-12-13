-- Upgrade existing tables created before catalog permissions and query caching.
-- Select the Table Data API sync catalog and schema before running these statements.
-- Each statement adds columns to one table. On partial retry, apply only missing columns.
ALTER TABLE dataset_policies ADD COLUMNS (
  permission_mode STRING, allowed_entra_groups STRING, permissions_synced_at STRING,
  cache_enabled BOOLEAN, cache_ttl_seconds BIGINT, cache_scope STRING,
  stale_while_revalidate_seconds BIGINT, cache_max_entry_bytes BIGINT,
  warmup_enabled BOOLEAN, warmup_max_pages BIGINT, warmup_queries STRING, auto_warm_top_n BIGINT
);

ALTER TABLE export_jobs ADD COLUMNS (caller_groups_json STRING);
