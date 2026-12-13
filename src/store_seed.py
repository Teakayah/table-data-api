"""Idempotent default dataset, workload, quota, and UC grant seeding."""

from __future__ import annotations

import json
from typing import Any


def seed_default_state(
    store: Any,
    *,
    warehouse_max_concurrency: int,
    per_caller_max_concurrency: int,
    query_timeout_seconds: int,
) -> None:
    """Seed development defaults idempotently across replicas."""
    now = store._utc_iso()

    existing_datasets = {
        r["dataset_id"] for r in store._read_durable_table("dataset_policies", "dataset_id")
    }
    datasets = [
        {
            "dataset_id": "prod_catalog.finance.gl_transactions",
            "catalog_name": "prod_catalog",
            "schema_name": "finance",
            "table_name": "gl_transactions",
            "classification": "restricted",
            "allowed_columns": json.dumps([
                "transaction_id",
                "account_id",
                "department",
                "region",
                "amount",
                "currency",
                "posted_date",
                "customer_email",
            ]),
            "max_page_size": 100,
            "export_enabled": True,
            "max_export_rows": 50000,
            "max_export_bytes": 10485760,
            "approval_status": "approved",
            "description": "General ledger posted transactions",
            "steward_email": "finance-steward@contoso.com",
            "permission_mode": "catalog_sync",
            "allowed_entra_groups": json.dumps(["finance_analysts", "admin_principals"]),
            "permissions_synced_at": now,
            "cache_enabled": True,
            "cache_ttl_seconds": 86400,
            "cache_scope": "caller_private",
            "stale_while_revalidate_seconds": 0,
            "cache_max_entry_bytes": 1048576,
            "warmup_enabled": False,
            "warmup_max_pages": 1,
            "warmup_queries": json.dumps([]),
            "auto_warm_top_n": 0,
            "primary_key_column": "transaction_id",
            "sortable_columns": json.dumps(["transaction_id", "amount", "posted_date", "department", "region"]),
            "allow_sorting": True,
            "allow_pk_lookup": True,
            "allow_aggregates": True,
            "updated_by": "system",
            "updated_at": now,
        },
        {
            "dataset_id": "prod_catalog.finance.customer_accounts",
            "catalog_name": "prod_catalog",
            "schema_name": "finance",
            "table_name": "customer_accounts",
            "classification": "confidential",
            "allowed_columns": json.dumps([
                "customer_id",
                "full_name",
                "department",
                "region",
                "tier",
                "email",
                "ssn",
                "balance",
            ]),
            "max_page_size": 100,
            "export_enabled": True,
            "max_export_rows": 10000,
            "max_export_bytes": 5242880,
            "approval_status": "approved",
            "description": "Customer financial accounts with PII columns",
            "steward_email": "finance-steward@contoso.com",
            "permission_mode": "catalog_sync",
            "allowed_entra_groups": json.dumps(["finance_analysts", "admin_principals"]),
            "permissions_synced_at": now,
            "cache_enabled": True,
            "cache_ttl_seconds": 300,
            "cache_scope": "caller_private",
            "stale_while_revalidate_seconds": 0,
            "cache_max_entry_bytes": 1048576,
            "warmup_enabled": False,
            "warmup_max_pages": 1,
            "warmup_queries": json.dumps([]),
            "auto_warm_top_n": 0,
            "updated_by": "system",
            "updated_at": now,
        },
        {
            "dataset_id": "prod_catalog.research.clinical_trials",
            "catalog_name": "prod_catalog",
            "schema_name": "research",
            "table_name": "clinical_trials",
            "classification": "internal",
            "allowed_columns": json.dumps([
                "trial_id",
                "study_name",
                "region",
                "phase",
                "participant_count",
                "study_status",
                "lead_email",
            ]),
            "max_page_size": 100,
            "export_enabled": True,
            "max_export_rows": 20000,
            "max_export_bytes": 5242880,
            "approval_status": "approved",
            "description": "Aggregated regional clinical trial metrics",
            "steward_email": "research-steward@contoso.com",
            "permission_mode": "catalog_sync",
            "allowed_entra_groups": json.dumps(["research_analysts", "admin_principals"]),
            "permissions_synced_at": now,
            "cache_enabled": True,
            "cache_ttl_seconds": 86400,
            "cache_scope": "caller_private",
            "stale_while_revalidate_seconds": 60,
            "cache_max_entry_bytes": 1048576,
            "warmup_enabled": False,
            "warmup_max_pages": 2,
            "warmup_queries": json.dumps([]),
            "auto_warm_top_n": 0,
            "updated_by": "system",
            "updated_at": now,
        },
        {
            "dataset_id": "prod_catalog.hr.employee_roster",
            "catalog_name": "prod_catalog",
            "schema_name": "hr",
            "table_name": "employee_roster",
            "classification": "confidential",
            "allowed_columns": json.dumps([
                "employee_id",
                "full_name",
                "department",
                "region",
                "salary_band",
                "email",
                "ssn",
            ]),
            "max_page_size": 50,
            "export_enabled": False,
            "max_export_rows": 1000,
            "max_export_bytes": 1048576,
            "approval_status": "approved",
            "description": "Employee roster (export disabled)",
            "steward_email": "hr-steward@contoso.com",
            "permission_mode": "catalog_sync",
            "allowed_entra_groups": json.dumps(["hr_analysts", "admin_principals"]),
            "permissions_synced_at": now,
            "cache_enabled": True,
            "cache_ttl_seconds": 300,
            "cache_scope": "caller_private",
            "stale_while_revalidate_seconds": 0,
            "cache_max_entry_bytes": 1048576,
            "warmup_enabled": False,
            "warmup_max_pages": 1,
            "warmup_queries": json.dumps([]),
            "auto_warm_top_n": 0,
            "updated_by": "system",
            "updated_at": now,
        },
        {
            "dataset_id": "prod_catalog.staging.pending_metrics",
            "catalog_name": "prod_catalog",
            "schema_name": "staging",
            "table_name": "pending_metrics",
            "classification": "internal",
            "allowed_columns": json.dumps(["metric_id", "name", "value"]),
            "max_page_size": 100,
            "export_enabled": False,
            "max_export_rows": 1000,
            "max_export_bytes": 1048576,
            "approval_status": "pending",
            "description": "Unapproved staging metrics table",
            "steward_email": "platform-steward@contoso.com",
            "permission_mode": "catalog_sync",
            "allowed_entra_groups": json.dumps(["platform_admins"]),
            "permissions_synced_at": now,
            "cache_enabled": True,
            "cache_ttl_seconds": 86400,
            "cache_scope": "group_shared",
            "stale_while_revalidate_seconds": 0,
            "cache_max_entry_bytes": 1048576,
            "warmup_enabled": False,
            "warmup_max_pages": 1,
            "warmup_queries": json.dumps([]),
            "auto_warm_top_n": 0,
            "updated_by": "system",
            "updated_at": now,
        },
    ]
    for ds in datasets:
        if ds["dataset_id"] not in existing_datasets:
            store.outbox.write_upsert("dataset_policies", "dataset_id", ds, updated_at=now, actor="system")

    existing_workloads = {
        r["workload_id"] for r in store._read_durable_table("workload_registrations", "workload_id")
    }
    if "wl-etl-001" not in existing_workloads:
        store.outbox.write_upsert(
            "workload_registrations",
            "workload_id",
            {
                "workload_id": "wl-etl-001",
                "name": "finance-etl-pipeline",
                "entra_app_id": "app-etl-001",
                "uc_principal": "etl_service_principal",
                "allowed_datasets": json.dumps([
                    "prod_catalog.finance.gl_transactions",
                    "prod_catalog.research.clinical_trials",
                ]),
                "status": "active",
                "description": "Nightly finance & research ingestion workload",
                "created_by": "system",
                "updated_at": now,
            },
            updated_at=now,
            actor="system",
        )

    existing_quotas = {
        r["scope"] for r in store._read_durable_table("quota_configs", "scope")
    }
    if "default" not in existing_quotas:
        store.outbox.write_upsert(
            "quota_configs",
            "scope",
            {
                "scope": "default",
                "max_concurrent_queries": int(per_caller_max_concurrency),
                "max_concurrent_exports": max(1, int(per_caller_max_concurrency) // 2),
                "max_rows_per_query": 1000,
                "max_bytes_per_query": 2097152,
                "query_timeout_seconds": int(query_timeout_seconds),
                "warehouse_max_concurrency": int(warehouse_max_concurrency),
                "updated_by": "system",
                "updated_at": now,
            },
            updated_at=now,
            actor="system",
        )

    existing_grants = {
        r["grant_id"] for r in store._read_durable_table("uc_grants", "grant_id")
    }
    grants = [
        ("finance_analysts", "prod_catalog.finance.gl_transactions", {"department": ["finance"]}, ["customer_email"]),
        ("finance_analysts", "prod_catalog.finance.customer_accounts", {"department": ["finance"]}, ["ssn", "email"]),
        ("research_analysts", "prod_catalog.research.clinical_trials", {"region": ["NA", "EU"]}, ["lead_email"]),
        ("etl_service_principal", "prod_catalog.finance.gl_transactions", {"region": ["NA"]}, ["customer_email"]),
        ("etl_service_principal", "prod_catalog.research.clinical_trials", {}, ["lead_email"]),
        ("admin_principals", "prod_catalog.finance.gl_transactions", {}, []),
        ("admin_principals", "prod_catalog.finance.customer_accounts", {}, ["ssn"]),
    ]
    for principal, dataset_id, row_filter, masked_cols in grants:
        grant_id = f"{principal}::{dataset_id}"
        if grant_id not in existing_grants:
            store.outbox.write_upsert(
                "uc_grants",
                "grant_id",
                {
                    "grant_id": grant_id,
                    "principal": principal,
                    "dataset_id": dataset_id,
                    "privilege": "SELECT",
                    "row_filter_json": json.dumps(row_filter),
                    "masked_columns_json": json.dumps(masked_cols),
                    "status": "active",
                    "updated_at": now,
                },
                updated_at=now,
                actor="system",
            )
