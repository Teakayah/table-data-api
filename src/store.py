"""Durable shared state store for policies, workloads, quotas, exports, grants, and audit logs.

Uses SQLite (WAL mode + explicit IMMEDIATE transactions) for zero-dependency multi-replica /
worker coordination on a shared volume, while also defining Postgres-compatible DDL for
cloud-managed PostgreSQL deployments via DATABASE_URL.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

POSTGRES_DDL = """
CREATE TABLE IF NOT EXISTS dataset_policies (
    dataset_id TEXT PRIMARY KEY,
    catalog_name TEXT NOT NULL,
    schema_name TEXT NOT NULL,
    table_name TEXT NOT NULL,
    classification TEXT NOT NULL,
    allowed_columns JSONB NOT NULL,
    max_page_size INTEGER NOT NULL DEFAULT 100,
    export_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    max_export_rows INTEGER NOT NULL DEFAULT 50000,
    max_export_bytes INTEGER NOT NULL DEFAULT 10485760,
    approval_status TEXT NOT NULL DEFAULT 'pending',
    description TEXT NOT NULL DEFAULT '',
    steward_email TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS workload_registrations (
    workload_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    entra_app_id TEXT NOT NULL UNIQUE,
    uc_principal TEXT NOT NULL,
    allowed_datasets JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    description TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'system',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS quota_configs (
    scope TEXT PRIMARY KEY,
    max_concurrent_queries INTEGER NOT NULL DEFAULT 4,
    max_concurrent_exports INTEGER NOT NULL DEFAULT 2,
    max_rows_per_query INTEGER NOT NULL DEFAULT 1000,
    max_bytes_per_query INTEGER NOT NULL DEFAULT 2097152,
    query_timeout_seconds INTEGER NOT NULL DEFAULT 30,
    warehouse_max_concurrency INTEGER NOT NULL DEFAULT 16,
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS active_executions (
    execution_id TEXT PRIMARY KEY,
    caller_oid TEXT NOT NULL,
    execution_type TEXT NOT NULL,
    started_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS export_jobs (
    job_id TEXT PRIMARY KEY,
    caller_oid TEXT NOT NULL,
    caller_email TEXT NOT NULL,
    caller_type TEXT NOT NULL,
    uc_principal TEXT NOT NULL,
    dataset_id TEXT NOT NULL,
    catalog_name TEXT NOT NULL,
    schema_name TEXT NOT NULL,
    table_name TEXT NOT NULL,
    columns_json JSONB NOT NULL,
    filters_json JSONB NOT NULL,
    format TEXT NOT NULL,
    status TEXT NOT NULL,
    row_count INTEGER NOT NULL DEFAULT 0,
    byte_count INTEGER NOT NULL DEFAULT 0,
    artifact_path TEXT,
    error_code TEXT,
    error_message TEXT,
    correlation_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    worker_id TEXT
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id TEXT PRIMARY KEY,
    correlation_id TEXT NOT NULL,
    service TEXT NOT NULL,
    environment TEXT NOT NULL,
    actor_email TEXT NOT NULL,
    actor_oid TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    caller_type TEXT NOT NULL,
    principal TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    table_full_name TEXT,
    query_id TEXT,
    rows_returned INTEGER NOT NULL DEFAULT 0,
    bytes_returned INTEGER NOT NULL DEFAULT 0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    outcome TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    details_json JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency_records (
    idempotency_key TEXT NOT NULL,
    actor_oid TEXT NOT NULL,
    action TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (idempotency_key, actor_oid, action)
);

CREATE TABLE IF NOT EXISTS uc_grants (
    principal TEXT NOT NULL,
    dataset_id TEXT NOT NULL,
    privilege TEXT NOT NULL DEFAULT 'SELECT',
    row_filter_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    masked_columns_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    status TEXT NOT NULL DEFAULT 'active',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (principal, dataset_id)
);
"""

SQLITE_DDL = """
CREATE TABLE IF NOT EXISTS dataset_policies (
    dataset_id TEXT PRIMARY KEY,
    catalog_name TEXT NOT NULL,
    schema_name TEXT NOT NULL,
    table_name TEXT NOT NULL,
    classification TEXT NOT NULL,
    allowed_columns TEXT NOT NULL,
    max_page_size INTEGER NOT NULL DEFAULT 100,
    export_enabled INTEGER NOT NULL DEFAULT 1,
    max_export_rows INTEGER NOT NULL DEFAULT 50000,
    max_export_bytes INTEGER NOT NULL DEFAULT 10485760,
    approval_status TEXT NOT NULL DEFAULT 'pending',
    description TEXT NOT NULL DEFAULT '',
    steward_email TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workload_registrations (
    workload_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    entra_app_id TEXT NOT NULL UNIQUE,
    uc_principal TEXT NOT NULL,
    allowed_datasets TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    description TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'system',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS quota_configs (
    scope TEXT PRIMARY KEY,
    max_concurrent_queries INTEGER NOT NULL DEFAULT 4,
    max_concurrent_exports INTEGER NOT NULL DEFAULT 2,
    max_rows_per_query INTEGER NOT NULL DEFAULT 1000,
    max_bytes_per_query INTEGER NOT NULL DEFAULT 2097152,
    query_timeout_seconds INTEGER NOT NULL DEFAULT 30,
    warehouse_max_concurrency INTEGER NOT NULL DEFAULT 16,
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS active_executions (
    execution_id TEXT PRIMARY KEY,
    caller_oid TEXT NOT NULL,
    execution_type TEXT NOT NULL,
    started_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS export_jobs (
    job_id TEXT PRIMARY KEY,
    caller_oid TEXT NOT NULL,
    caller_email TEXT NOT NULL,
    caller_type TEXT NOT NULL,
    uc_principal TEXT NOT NULL,
    dataset_id TEXT NOT NULL,
    catalog_name TEXT NOT NULL,
    schema_name TEXT NOT NULL,
    table_name TEXT NOT NULL,
    columns_json TEXT NOT NULL,
    filters_json TEXT NOT NULL,
    format TEXT NOT NULL,
    status TEXT NOT NULL,
    row_count INTEGER NOT NULL DEFAULT 0,
    byte_count INTEGER NOT NULL DEFAULT 0,
    artifact_path TEXT,
    error_code TEXT,
    error_message TEXT,
    correlation_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT,
    expires_at TEXT,
    worker_id TEXT
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id TEXT PRIMARY KEY,
    correlation_id TEXT NOT NULL,
    service TEXT NOT NULL,
    environment TEXT NOT NULL,
    actor_email TEXT NOT NULL,
    actor_oid TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    caller_type TEXT NOT NULL,
    principal TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    table_full_name TEXT,
    query_id TEXT,
    rows_returned INTEGER NOT NULL DEFAULT 0,
    bytes_returned INTEGER NOT NULL DEFAULT 0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    outcome TEXT NOT NULL,
    created_at TEXT NOT NULL,
    details_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_correlation ON audit_events(correlation_id);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_events(actor_email);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events(action);

CREATE TABLE IF NOT EXISTS idempotency_records (
    idempotency_key TEXT NOT NULL,
    actor_oid TEXT NOT NULL,
    action TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (idempotency_key, actor_oid, action)
);

CREATE TABLE IF NOT EXISTS uc_grants (
    principal TEXT NOT NULL,
    dataset_id TEXT NOT NULL,
    privilege TEXT NOT NULL DEFAULT 'SELECT',
    row_filter_json TEXT NOT NULL DEFAULT '{}',
    masked_columns_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'active',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (principal, dataset_id)
);
"""


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso(dt: datetime | None = None) -> str:
    target = dt or utc_now()
    return target.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(value: str | None) -> datetime | None:
    if not value:
        return None
    normalized = value.replace("Z", "+00:00")
    return datetime.fromisoformat(normalized).astimezone(timezone.utc)


class StateStore:
    """Thread-safe and multi-process-safe durable state store."""

    def __init__(
        self,
        db_path: str = "./data/table_data_api.db",
        database_url: str = "",
        seed_defaults: bool = True,
        default_warehouse_max_concurrency: int = 16,
        default_per_caller_max_concurrency: int = 4,
        default_query_timeout_seconds: int = 30,
    ) -> None:
        self.db_path = db_path
        self.database_url = database_url
        self._lock = threading.RLock()
        self._memory_conn: sqlite3.Connection | None = None
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()
        if seed_defaults:
            self._seed_defaults(
                warehouse_max_concurrency=default_warehouse_max_concurrency,
                per_caller_max_concurrency=default_per_caller_max_concurrency,
                query_timeout_seconds=default_query_timeout_seconds,
            )

    def _connect(self) -> tuple[sqlite3.Connection, bool]:
        if self.db_path == ":memory:":
            if self._memory_conn is None:
                conn = sqlite3.connect(":memory:", timeout=30.0, isolation_level=None, check_same_thread=False)
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA foreign_keys=ON;")
                self._memory_conn = conn
            return self._memory_conn, False
        conn = sqlite3.connect(self.db_path, timeout=30.0, isolation_level=None, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=10000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn, True

    @contextmanager
    def transaction(self, immediate: bool = True) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn, should_close = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
                yield conn
                if conn.in_transaction:
                    conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                raise
            finally:
                if should_close:
                    conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            conn, should_close = self._connect()
            try:
                conn.executescript(SQLITE_DDL)
            finally:
                if should_close:
                    conn.close()

    def _seed_defaults(
        self,
        warehouse_max_concurrency: int,
        per_caller_max_concurrency: int,
        query_timeout_seconds: int,
    ) -> None:
        now = utc_iso()
        datasets = [
            (
                "prod_catalog.finance.gl_transactions",
                "prod_catalog",
                "finance",
                "gl_transactions",
                "restricted",
                json.dumps([
                    "transaction_id",
                    "account_id",
                    "department",
                    "region",
                    "amount",
                    "currency",
                    "posted_date",
                    "customer_email",
                ]),
                100,
                1,
                50000,
                10485760,
                "approved",
                "General ledger posted transactions",
                "finance-steward@contoso.com",
                "system",
                now,
            ),
            (
                "prod_catalog.finance.customer_accounts",
                "prod_catalog",
                "finance",
                "customer_accounts",
                "confidential",
                json.dumps([
                    "customer_id",
                    "full_name",
                    "department",
                    "region",
                    "tier",
                    "email",
                    "ssn",
                    "balance",
                ]),
                100,
                1,
                10000,
                5242880,
                "approved",
                "Customer financial accounts with PII columns",
                "finance-steward@contoso.com",
                "system",
                now,
            ),
            (
                "prod_catalog.research.clinical_trials",
                "prod_catalog",
                "research",
                "clinical_trials",
                "internal",
                json.dumps([
                    "trial_id",
                    "study_name",
                    "region",
                    "phase",
                    "participant_count",
                    "study_status",
                    "lead_email",
                ]),
                100,
                1,
                20000,
                5242880,
                "approved",
                "Aggregated regional clinical trial metrics",
                "research-steward@contoso.com",
                "system",
                now,
            ),
            (
                "prod_catalog.hr.employee_roster",
                "prod_catalog",
                "hr",
                "employee_roster",
                "confidential",
                json.dumps([
                    "employee_id",
                    "full_name",
                    "department",
                    "region",
                    "salary_band",
                    "email",
                    "ssn",
                ]),
                50,
                0,
                1000,
                1048576,
                "approved",
                "Employee roster (export disabled)",
                "hr-steward@contoso.com",
                "system",
                now,
            ),
            (
                "prod_catalog.staging.pending_metrics",
                "prod_catalog",
                "staging",
                "pending_metrics",
                "internal",
                json.dumps(["metric_id", "name", "value"]),
                100,
                0,
                1000,
                1048576,
                "pending",
                "Unapproved staging metrics table",
                "platform-steward@contoso.com",
                "system",
                now,
            ),
        ]

        workloads = [
            (
                "wl-etl-001",
                "finance-etl-pipeline",
                "app-etl-001",
                "etl_service_principal",
                json.dumps([
                    "prod_catalog.finance.gl_transactions",
                    "prod_catalog.research.clinical_trials",
                ]),
                "active",
                "Nightly finance & research ingestion workload",
                "system",
                now,
            ),
        ]

        grants = [
            (
                "finance_analysts",
                "prod_catalog.finance.gl_transactions",
                "SELECT",
                json.dumps({"department": ["finance"]}),
                json.dumps(["customer_email"]),
                "active",
                now,
            ),
            (
                "finance_analysts",
                "prod_catalog.finance.customer_accounts",
                "SELECT",
                json.dumps({"department": ["finance"]}),
                json.dumps(["ssn", "email"]),
                "active",
                now,
            ),
            (
                "research_analysts",
                "prod_catalog.research.clinical_trials",
                "SELECT",
                json.dumps({"region": ["NA", "EU"]}),
                json.dumps(["lead_email"]),
                "active",
                now,
            ),
            (
                "etl_service_principal",
                "prod_catalog.finance.gl_transactions",
                "SELECT",
                json.dumps({"region": ["NA"]}),
                json.dumps(["customer_email"]),
                "active",
                now,
            ),
            (
                "etl_service_principal",
                "prod_catalog.research.clinical_trials",
                "SELECT",
                json.dumps({}),
                json.dumps(["lead_email"]),
                "active",
                now,
            ),
            (
                "admin_principals",
                "prod_catalog.finance.gl_transactions",
                "SELECT",
                json.dumps({}),
                json.dumps([]),
                "active",
                now,
            ),
            (
                "admin_principals",
                "prod_catalog.finance.customer_accounts",
                "SELECT",
                json.dumps({}),
                json.dumps(["ssn"]),
                "active",
                now,
            ),
        ]

        with self.transaction(immediate=True) as conn:
            conn.executemany(
                """
                INSERT OR IGNORE INTO dataset_policies (
                    dataset_id, catalog_name, schema_name, table_name, classification,
                    allowed_columns, max_page_size, export_enabled, max_export_rows,
                    max_export_bytes, approval_status, description, steward_email, updated_by, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                datasets,
            )
            conn.executemany(
                """
                INSERT OR IGNORE INTO workload_registrations (
                    workload_id, name, entra_app_id, uc_principal, allowed_datasets,
                    status, description, created_by, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                workloads,
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO quota_configs (
                    scope, max_concurrent_queries, max_concurrent_exports,
                    max_rows_per_query, max_bytes_per_query, query_timeout_seconds,
                    warehouse_max_concurrency, updated_by, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "default",
                    per_caller_max_concurrency,
                    max(1, per_caller_max_concurrency // 2),
                    1000,
                    2097152,
                    query_timeout_seconds,
                    warehouse_max_concurrency,
                    "system",
                    now,
                ),
            )
            conn.executemany(
                """
                INSERT OR IGNORE INTO uc_grants (
                    principal, dataset_id, privilege, row_filter_json,
                    masked_columns_json, status, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                grants,
            )

    # ------------------------------------------------------------------
    # Health & diagnostics
    # ------------------------------------------------------------------
    def ping(self) -> bool:
        with self.transaction(immediate=False) as conn:
            row = conn.execute("SELECT 1 AS ok").fetchone()
            return bool(row and row["ok"] == 1)

    # ------------------------------------------------------------------
    # Dataset Policies
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_dataset(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "dataset_id": row["dataset_id"],
            "catalog_name": row["catalog_name"],
            "schema_name": row["schema_name"],
            "table_name": row["table_name"],
            "classification": row["classification"],
            "allowed_columns": json.loads(row["allowed_columns"]),
            "max_page_size": int(row["max_page_size"]),
            "export_enabled": bool(row["export_enabled"]),
            "max_export_rows": int(row["max_export_rows"]),
            "max_export_bytes": int(row["max_export_bytes"]),
            "approval_status": row["approval_status"],
            "description": row["description"],
            "steward_email": row["steward_email"],
            "updated_by": row["updated_by"],
            "updated_at": row["updated_at"],
        }

    def list_dataset_policies(self, approval_status: str | None = None) -> list[dict[str, Any]]:
        with self.transaction(immediate=False) as conn:
            if approval_status:
                rows = conn.execute(
                    "SELECT * FROM dataset_policies WHERE approval_status = ? ORDER BY dataset_id",
                    (approval_status,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM dataset_policies ORDER BY dataset_id").fetchall()
            return [self._row_to_dataset(r) for r in rows]

    def get_dataset_policy(self, dataset_id: str) -> dict[str, Any] | None:
        with self.transaction(immediate=False) as conn:
            row = conn.execute(
                "SELECT * FROM dataset_policies WHERE dataset_id = ?",
                (dataset_id,),
            ).fetchone()
            return self._row_to_dataset(row) if row else None

    def upsert_dataset_policy(self, policy: dict[str, Any]) -> dict[str, Any]:
        now = utc_iso()
        dataset_id = policy.get("dataset_id") or (
            f"{policy['catalog_name']}.{policy['schema_name']}.{policy['table_name']}"
        )
        with self.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO dataset_policies (
                    dataset_id, catalog_name, schema_name, table_name, classification,
                    allowed_columns, max_page_size, export_enabled, max_export_rows,
                    max_export_bytes, approval_status, description, steward_email, updated_by, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(dataset_id) DO UPDATE SET
                    classification = excluded.classification,
                    allowed_columns = excluded.allowed_columns,
                    max_page_size = excluded.max_page_size,
                    export_enabled = excluded.export_enabled,
                    max_export_rows = excluded.max_export_rows,
                    max_export_bytes = excluded.max_export_bytes,
                    approval_status = excluded.approval_status,
                    description = excluded.description,
                    steward_email = excluded.steward_email,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at
                """,
                (
                    dataset_id,
                    policy["catalog_name"],
                    policy["schema_name"],
                    policy["table_name"],
                    policy["classification"],
                    json.dumps(policy["allowed_columns"]),
                    int(policy["max_page_size"]),
                    1 if policy["export_enabled"] else 0,
                    int(policy["max_export_rows"]),
                    int(policy["max_export_bytes"]),
                    policy["approval_status"],
                    policy.get("description", ""),
                    policy.get("steward_email", ""),
                    policy.get("updated_by", "system"),
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM dataset_policies WHERE dataset_id = ?",
                (dataset_id,),
            ).fetchone()
            return self._row_to_dataset(row)

    # ------------------------------------------------------------------
    # Managed Workloads
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_workload(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "workload_id": row["workload_id"],
            "name": row["name"],
            "entra_app_id": row["entra_app_id"],
            "uc_principal": row["uc_principal"],
            "allowed_datasets": json.loads(row["allowed_datasets"]),
            "status": row["status"],
            "description": row["description"],
            "created_by": row["created_by"],
            "updated_at": row["updated_at"],
        }

    def list_workloads(self) -> list[dict[str, Any]]:
        with self.transaction(immediate=False) as conn:
            rows = conn.execute("SELECT * FROM workload_registrations ORDER BY workload_id").fetchall()
            return [self._row_to_workload(r) for r in rows]

    def get_workload(self, workload_id: str) -> dict[str, Any] | None:
        with self.transaction(immediate=False) as conn:
            row = conn.execute(
                "SELECT * FROM workload_registrations WHERE workload_id = ?",
                (workload_id,),
            ).fetchone()
            return self._row_to_workload(row) if row else None

    def get_workload_by_app_id(self, app_id: str) -> dict[str, Any] | None:
        with self.transaction(immediate=False) as conn:
            row = conn.execute(
                "SELECT * FROM workload_registrations WHERE entra_app_id = ?",
                (app_id,),
            ).fetchone()
            return self._row_to_workload(row) if row else None

    def upsert_workload(self, workload: dict[str, Any]) -> dict[str, Any]:
        now = utc_iso()
        workload_id = workload.get("workload_id") or f"wl-{uuid.uuid4().hex[:10]}"
        with self.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO workload_registrations (
                    workload_id, name, entra_app_id, uc_principal, allowed_datasets,
                    status, description, created_by, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(workload_id) DO UPDATE SET
                    name = excluded.name,
                    entra_app_id = excluded.entra_app_id,
                    uc_principal = excluded.uc_principal,
                    allowed_datasets = excluded.allowed_datasets,
                    status = excluded.status,
                    description = excluded.description,
                    updated_at = excluded.updated_at
                """,
                (
                    workload_id,
                    workload["name"],
                    workload["entra_app_id"],
                    workload["uc_principal"],
                    json.dumps(workload["allowed_datasets"]),
                    workload.get("status", "active"),
                    workload.get("description", ""),
                    workload.get("created_by", "system"),
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM workload_registrations WHERE workload_id = ?",
                (workload_id,),
            ).fetchone()
            return self._row_to_workload(row)

    def delete_workload(self, workload_id: str) -> bool:
        with self.transaction(immediate=True) as conn:
            cur = conn.execute(
                "DELETE FROM workload_registrations WHERE workload_id = ?",
                (workload_id,),
            )
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # UC Grants
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_grant(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "principal": row["principal"],
            "dataset_id": row["dataset_id"],
            "privilege": row["privilege"],
            "row_filter": json.loads(row["row_filter_json"]),
            "masked_columns": json.loads(row["masked_columns_json"]),
            "status": row["status"],
            "updated_at": row["updated_at"],
        }

    def get_uc_grant(self, principal: str, dataset_id: str) -> dict[str, Any] | None:
        with self.transaction(immediate=False) as conn:
            row = conn.execute(
                "SELECT * FROM uc_grants WHERE principal = ? AND dataset_id = ?",
                (principal, dataset_id),
            ).fetchone()
            return self._row_to_grant(row) if row else None

    def set_uc_grant(
        self,
        principal: str,
        dataset_id: str,
        privilege: str = "SELECT",
        row_filter: dict[str, list[Any]] | None = None,
        masked_columns: list[str] | None = None,
        status: str = "active",
    ) -> dict[str, Any]:
        now = utc_iso()
        with self.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO uc_grants (
                    principal, dataset_id, privilege, row_filter_json, masked_columns_json, status, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(principal, dataset_id) DO UPDATE SET
                    privilege = excluded.privilege,
                    row_filter_json = excluded.row_filter_json,
                    masked_columns_json = excluded.masked_columns_json,
                    status = excluded.status,
                    updated_at = excluded.updated_at
                """,
                (
                    principal,
                    dataset_id,
                    privilege,
                    json.dumps(row_filter or {}),
                    json.dumps(masked_columns or []),
                    status,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM uc_grants WHERE principal = ? AND dataset_id = ?",
                (principal, dataset_id),
            ).fetchone()
            return self._row_to_grant(row)

    def revoke_uc_grant(self, principal: str, dataset_id: str) -> bool:
        now = utc_iso()
        with self.transaction(immediate=True) as conn:
            cur = conn.execute(
                "UPDATE uc_grants SET status = 'revoked', updated_at = ? WHERE principal = ? AND dataset_id = ?",
                (now, principal, dataset_id),
            )
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Quotas & Active Executions
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_quota(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "scope": row["scope"],
            "max_concurrent_queries": int(row["max_concurrent_queries"]),
            "max_concurrent_exports": int(row["max_concurrent_exports"]),
            "max_rows_per_query": int(row["max_rows_per_query"]),
            "max_bytes_per_query": int(row["max_bytes_per_query"]),
            "query_timeout_seconds": int(row["query_timeout_seconds"]),
            "warehouse_max_concurrency": int(row["warehouse_max_concurrency"]),
            "updated_by": row["updated_by"],
            "updated_at": row["updated_at"],
        }

    def get_quotas(self, scope: str = "default") -> dict[str, Any]:
        with self.transaction(immediate=False) as conn:
            row = conn.execute("SELECT * FROM quota_configs WHERE scope = ?", (scope,)).fetchone()
            if not row and scope != "default":
                row = conn.execute("SELECT * FROM quota_configs WHERE scope = 'default'").fetchone()
            if not row:
                return {
                    "scope": "default",
                    "max_concurrent_queries": 4,
                    "max_concurrent_exports": 2,
                    "max_rows_per_query": 1000,
                    "max_bytes_per_query": 2097152,
                    "query_timeout_seconds": 30,
                    "warehouse_max_concurrency": 16,
                    "updated_by": "system",
                    "updated_at": utc_iso(),
                }
            return self._row_to_quota(row)

    def update_quotas(self, updates: dict[str, Any], updated_by: str, scope: str = "default") -> dict[str, Any]:
        current = self.get_quotas(scope)
        now = utc_iso()
        merged = {**current, **updates, "scope": scope, "updated_by": updated_by, "updated_at": now}
        with self.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO quota_configs (
                    scope, max_concurrent_queries, max_concurrent_exports,
                    max_rows_per_query, max_bytes_per_query, query_timeout_seconds,
                    warehouse_max_concurrency, updated_by, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scope) DO UPDATE SET
                    max_concurrent_queries = excluded.max_concurrent_queries,
                    max_concurrent_exports = excluded.max_concurrent_exports,
                    max_rows_per_query = excluded.max_rows_per_query,
                    max_bytes_per_query = excluded.max_bytes_per_query,
                    query_timeout_seconds = excluded.query_timeout_seconds,
                    warehouse_max_concurrency = excluded.warehouse_max_concurrency,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at
                """,
                (
                    scope,
                    int(merged["max_concurrent_queries"]),
                    int(merged["max_concurrent_exports"]),
                    int(merged["max_rows_per_query"]),
                    int(merged["max_bytes_per_query"]),
                    int(merged["query_timeout_seconds"]),
                    int(merged["warehouse_max_concurrency"]),
                    updated_by,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM quota_configs WHERE scope = ?", (scope,)).fetchone()
            return self._row_to_quota(row)

    def acquire_execution_slot(
        self,
        caller_oid: str,
        execution_type: str,
        lease_seconds: int = 60,
    ) -> tuple[bool, str | None, str | None]:
        """Atomically reserve both per-caller and global warehouse execution slots.

        Returns (acquired, execution_id, reason) where reason is 'caller_quota' or 'warehouse_busy'.
        """
        now_dt = utc_now()
        now = utc_iso(now_dt)
        expires = utc_iso(now_dt + timedelta(seconds=lease_seconds))
        exec_id = f"exec-{uuid.uuid4().hex[:16]}"
        with self.transaction(immediate=True) as conn:
            # Clean up expired leases first
            conn.execute("DELETE FROM active_executions WHERE expires_at <= ?", (now,))

            q_row = conn.execute("SELECT * FROM quota_configs WHERE scope = ?", (caller_oid,)).fetchone()
            if not q_row:
                q_row = conn.execute("SELECT * FROM quota_configs WHERE scope = 'default'").fetchone()
            quotas = self._row_to_quota(q_row) if q_row else {
                "max_concurrent_queries": 4,
                "max_concurrent_exports": 2,
                "warehouse_max_concurrency": 16,
            }

            caller_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM active_executions WHERE caller_oid = ? AND execution_type = ?",
                (caller_oid, execution_type),
            ).fetchone()
            caller_active = int(caller_row["cnt"]) if caller_row else 0
            limit = (
                int(quotas["max_concurrent_exports"])
                if execution_type == "export"
                else int(quotas["max_concurrent_queries"])
            )
            if caller_active >= limit:
                return False, None, "caller_quota"

            total_row = conn.execute("SELECT COUNT(*) AS cnt FROM active_executions").fetchone()
            total_active = int(total_row["cnt"]) if total_row else 0
            if total_active >= int(quotas["warehouse_max_concurrency"]):
                return False, None, "warehouse_busy"

            conn.execute(
                """
                INSERT INTO active_executions (execution_id, caller_oid, execution_type, started_at, expires_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (exec_id, caller_oid, execution_type, now, expires),
            )
            return True, exec_id, None

    def release_execution_slot(self, execution_id: str | None) -> None:
        if not execution_id:
            return
        with self.transaction(immediate=True) as conn:
            conn.execute("DELETE FROM active_executions WHERE execution_id = ?", (execution_id,))

    def count_active_executions(self, caller_oid: str | None = None, execution_type: str | None = None) -> int:
        now = utc_iso()
        with self.transaction(immediate=True) as conn:
            conn.execute("DELETE FROM active_executions WHERE expires_at <= ?", (now,))
            query = "SELECT COUNT(*) AS cnt FROM active_executions WHERE 1=1"
            params: list[Any] = []
            if caller_oid:
                query += " AND caller_oid = ?"
                params.append(caller_oid)
            if execution_type:
                query += " AND execution_type = ?"
                params.append(execution_type)
            row = conn.execute(query, params).fetchone()
            return int(row["cnt"]) if row else 0

    # ------------------------------------------------------------------
    # Export Jobs
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_export_job(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "job_id": row["job_id"],
            "caller_oid": row["caller_oid"],
            "caller_email": row["caller_email"],
            "caller_type": row["caller_type"],
            "uc_principal": row["uc_principal"],
            "dataset_id": row["dataset_id"],
            "catalog_name": row["catalog_name"],
            "schema_name": row["schema_name"],
            "table_name": row["table_name"],
            "columns": json.loads(row["columns_json"]),
            "filters": json.loads(row["filters_json"]),
            "format": row["format"],
            "status": row["status"],
            "row_count": int(row["row_count"]),
            "byte_count": int(row["byte_count"]),
            "artifact_path": row["artifact_path"],
            "error_code": row["error_code"],
            "error_message": row["error_message"],
            "correlation_id": row["correlation_id"],
            "created_at": row["created_at"],
            "started_at": row["started_at"],
            "completed_at": row["completed_at"],
            "expires_at": row["expires_at"],
            "worker_id": row["worker_id"],
        }

    def create_export_job(self, job: dict[str, Any]) -> dict[str, Any]:
        now = utc_iso()
        job_id = job.get("job_id") or f"exp-{uuid.uuid4().hex[:14]}"
        with self.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO export_jobs (
                    job_id, caller_oid, caller_email, caller_type, uc_principal,
                    dataset_id, catalog_name, schema_name, table_name,
                    columns_json, filters_json, format, status,
                    row_count, byte_count, artifact_path, error_code, error_message,
                    correlation_id, created_at, started_at, completed_at, expires_at, worker_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, NULL, NULL, NULL, ?, ?, NULL, NULL, NULL, NULL)
                """,
                (
                    job_id,
                    job["caller_oid"],
                    job["caller_email"],
                    job["caller_type"],
                    job["uc_principal"],
                    job["dataset_id"],
                    job["catalog_name"],
                    job["schema_name"],
                    job["table_name"],
                    json.dumps(job["columns"]),
                    json.dumps(job.get("filters", [])),
                    job["format"],
                    job.get("status", "queued"),
                    job["correlation_id"],
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM export_jobs WHERE job_id = ?", (job_id,)).fetchone()
            return self._row_to_export_job(row)

    def get_export_job(self, job_id: str) -> dict[str, Any] | None:
        with self.transaction(immediate=False) as conn:
            row = conn.execute("SELECT * FROM export_jobs WHERE job_id = ?", (job_id,)).fetchone()
            return self._row_to_export_job(row) if row else None

    def list_export_jobs(self, caller_oid: str | None = None, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self.transaction(immediate=False) as conn:
            query = "SELECT * FROM export_jobs WHERE 1=1"
            params: list[Any] = []
            if caller_oid:
                query += " AND caller_oid = ?"
                params.append(caller_oid)
            if status:
                query += " AND status = ?"
                params.append(status)
            query += " ORDER BY created_at DESC LIMIT ?"
            params.append(min(max(1, limit), 500))
            rows = conn.execute(query, params).fetchall()
            return [self._row_to_export_job(r) for r in rows]

    def count_active_exports_for_caller(self, caller_oid: str) -> int:
        with self.transaction(immediate=False) as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM export_jobs WHERE caller_oid = ? AND status IN ('queued', 'running')",
                (caller_oid,),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def claim_next_export_job(self, worker_id: str) -> dict[str, Any] | None:
        now = utc_iso()
        with self.transaction(immediate=True) as conn:
            row = conn.execute(
                "SELECT * FROM export_jobs WHERE status = 'queued' ORDER BY created_at ASC LIMIT 1"
            ).fetchone()
            if not row:
                return None
            cur = conn.execute(
                """
                UPDATE export_jobs
                SET status = 'running', started_at = ?, worker_id = ?
                WHERE job_id = ? AND status = 'queued'
                """,
                (now, worker_id, row["job_id"]),
            )
            if cur.rowcount == 0:
                return None
            claimed = conn.execute("SELECT * FROM export_jobs WHERE job_id = ?", (row["job_id"],)).fetchone()
            return self._row_to_export_job(claimed)

    def update_export_job(self, job_id: str, **fields: Any) -> dict[str, Any] | None:
        allowed_cols = {
            "status",
            "row_count",
            "byte_count",
            "artifact_path",
            "error_code",
            "error_message",
            "completed_at",
            "expires_at",
            "worker_id",
        }
        updates = {k: v for k, v in fields.items() if k in allowed_cols}
        if not updates:
            return self.get_export_job(job_id)
        assignments = ", ".join(f"{col} = ?" for col in updates)
        params = list(updates.values()) + [job_id]
        with self.transaction(immediate=True) as conn:
            conn.execute(f"UPDATE export_jobs SET {assignments} WHERE job_id = ?", params)
            row = conn.execute("SELECT * FROM export_jobs WHERE job_id = ?", (job_id,)).fetchone()
            return self._row_to_export_job(row) if row else None

    def cancel_export_job(self, job_id: str, reason: str = "Cancelled by request") -> dict[str, Any] | None:
        now = utc_iso()
        with self.transaction(immediate=True) as conn:
            conn.execute(
                """
                UPDATE export_jobs
                SET status = 'cancelled', error_code = 'cancelled', error_message = ?, completed_at = ?
                WHERE job_id = ? AND status IN ('queued', 'running')
                """,
                (reason, now, job_id),
            )
            row = conn.execute("SELECT * FROM export_jobs WHERE job_id = ?", (job_id,)).fetchone()
            return self._row_to_export_job(row) if row else None

    def recover_timed_out_exports(self, timeout_seconds: int) -> list[str]:
        cutoff = utc_iso(utc_now() - timedelta(seconds=timeout_seconds))
        now = utc_iso()
        with self.transaction(immediate=True) as conn:
            rows = conn.execute(
                "SELECT job_id FROM export_jobs WHERE status = 'running' AND started_at <= ?",
                (cutoff,),
            ).fetchall()
            timed_out_ids = [r["job_id"] for r in rows]
            if timed_out_ids:
                conn.execute(
                    """
                    UPDATE export_jobs
                    SET status = 'failed', error_code = 'timeout',
                        error_message = 'Export job exceeded execution timeout', completed_at = ?
                    WHERE status = 'running' AND started_at <= ?
                    """,
                    (now, cutoff),
                )
            return timed_out_ids

    def cleanup_expired_exports(self) -> list[dict[str, Any]]:
        now = utc_iso()
        expired: list[dict[str, Any]] = []
        with self.transaction(immediate=True) as conn:
            rows = conn.execute(
                """
                SELECT * FROM export_jobs
                WHERE expires_at IS NOT NULL AND expires_at <= ? AND status = 'completed'
                """,
                (now,),
            ).fetchall()
            for r in rows:
                item = self._row_to_export_job(r)
                expired.append(item)
                artifact_path = item.get("artifact_path")
                if artifact_path and os.path.exists(artifact_path):
                    try:
                        os.remove(artifact_path)
                    except OSError:
                        pass
            if expired:
                conn.execute(
                    """
                    UPDATE export_jobs
                    SET status = 'expired', artifact_path = NULL
                    WHERE expires_at IS NOT NULL AND expires_at <= ? AND status = 'completed'
                    """,
                    (now,),
                )
        return expired

    # ------------------------------------------------------------------
    # Idempotency
    # ------------------------------------------------------------------
    def get_idempotency_record(self, idempotency_key: str, actor_oid: str, action: str) -> dict[str, Any] | None:
        with self.transaction(immediate=False) as conn:
            row = conn.execute(
                """
                SELECT * FROM idempotency_records
                WHERE idempotency_key = ? AND actor_oid = ? AND action = ?
                """,
                (idempotency_key, actor_oid, action),
            ).fetchone()
            if not row:
                return None
            return {
                "idempotency_key": row["idempotency_key"],
                "actor_oid": row["actor_oid"],
                "action": row["action"],
                "request_hash": row["request_hash"],
                "status_code": int(row["status_code"]),
                "response": json.loads(row["response_json"]),
                "created_at": row["created_at"],
            }

    def save_idempotency_record(
        self,
        idempotency_key: str,
        actor_oid: str,
        action: str,
        request_hash: str,
        status_code: int,
        response: Any,
    ) -> None:
        now = utc_iso()
        with self.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO idempotency_records (
                    idempotency_key, actor_oid, action, request_hash, status_code, response_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (idempotency_key, actor_oid, action, request_hash, int(status_code), json.dumps(response), now),
            )

    # ------------------------------------------------------------------
    # Immutable Audit Log
    # ------------------------------------------------------------------
    @staticmethod
    def _sanitize_details(details: dict[str, Any] | None) -> dict[str, Any]:
        if not details:
            return {}
        forbidden = {"token", "raw_token", "secret", "password", "authorization", "rows", "row_values", "credentials"}
        cleaned: dict[str, Any] = {}
        for k, v in details.items():
            if k.lower() in forbidden:
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = v
        return cleaned

    def append_audit_event(
        self,
        *,
        correlation_id: str,
        service: str,
        environment: str,
        actor_email: str,
        actor_oid: str,
        actor_role: str,
        caller_type: str,
        principal: str,
        action: str,
        resource: str,
        outcome: str,
        table_full_name: str | None = None,
        query_id: str | None = None,
        rows_returned: int = 0,
        bytes_returned: int = 0,
        latency_ms: int = 0,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        event_id = f"evt-{uuid.uuid4().hex[:16]}"
        created_at = utc_iso()
        safe_details = self._sanitize_details(details)
        with self.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO audit_events (
                    event_id, correlation_id, service, environment, actor_email, actor_oid,
                    actor_role, caller_type, principal, action, resource, table_full_name,
                    query_id, rows_returned, bytes_returned, latency_ms, outcome, created_at, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    correlation_id,
                    service,
                    environment,
                    actor_email,
                    actor_oid,
                    actor_role,
                    caller_type,
                    principal,
                    action,
                    resource,
                    table_full_name,
                    query_id,
                    int(rows_returned),
                    int(bytes_returned),
                    int(latency_ms),
                    outcome,
                    created_at,
                    json.dumps(safe_details),
                ),
            )
        return {
            "event_id": event_id,
            "correlation_id": correlation_id,
            "service": service,
            "environment": environment,
            "actor_email": actor_email,
            "actor_role": actor_role,
            "action": action,
            "resource": resource,
            "outcome": outcome,
            "created_at": created_at,
            "details": {
                **safe_details,
                "caller_type": caller_type,
                "principal": principal,
                "table_full_name": table_full_name,
                "query_id": query_id,
                "rows_returned": int(rows_returned),
                "bytes_returned": int(bytes_returned),
                "latency_ms": int(latency_ms),
            },
        }

    def query_audit_events(
        self,
        *,
        correlation_id: str | None = None,
        actor: str | None = None,
        action: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        capped_limit = min(max(1, limit), 200)
        with self.transaction(immediate=False) as conn:
            query = "SELECT * FROM audit_events WHERE 1=1"
            params: list[Any] = []
            if correlation_id:
                query += " AND correlation_id = ?"
                params.append(correlation_id)
            if actor:
                query += " AND (actor_email = ? OR actor_oid = ?)"
                params.extend([actor, actor])
            if action:
                query += " AND action = ?"
                params.append(action)
            query += " ORDER BY created_at DESC LIMIT ?"
            params.append(capped_limit)
            rows = conn.execute(query, params).fetchall()
            result: list[dict[str, Any]] = []
            for r in rows:
                details = json.loads(r["details_json"])
                details.setdefault("caller_type", r["caller_type"])
                details.setdefault("principal", r["principal"])
                if r["table_full_name"]:
                    details["table_full_name"] = r["table_full_name"]
                if r["query_id"]:
                    details["query_id"] = r["query_id"]
                details["rows_returned"] = int(r["rows_returned"])
                details["bytes_returned"] = int(r["bytes_returned"])
                details["latency_ms"] = int(r["latency_ms"])
                result.append(
                    {
                        "event_id": r["event_id"],
                        "correlation_id": r["correlation_id"],
                        "service": r["service"],
                        "environment": r["environment"],
                        "actor_email": r["actor_email"],
                        "actor_role": r["actor_role"],
                        "action": r["action"],
                        "resource": r["resource"],
                        "outcome": r["outcome"],
                        "created_at": r["created_at"],
                        "details": details,
                    }
                )
            return result

    def get_metrics_snapshot(self) -> dict[str, Any]:
        with self.transaction(immediate=False) as conn:
            datasets_cnt = int(
                conn.execute("SELECT COUNT(*) AS cnt FROM dataset_policies WHERE approval_status = 'approved'").fetchone()["cnt"]
            )
            workloads_cnt = int(
                conn.execute("SELECT COUNT(*) AS cnt FROM workload_registrations WHERE status = 'active'").fetchone()["cnt"]
            )
            queued_exports = int(
                conn.execute("SELECT COUNT(*) AS cnt FROM export_jobs WHERE status = 'queued'").fetchone()["cnt"]
            )
            running_exports = int(
                conn.execute("SELECT COUNT(*) AS cnt FROM export_jobs WHERE status = 'running'").fetchone()["cnt"]
            )
            audit_cnt = int(conn.execute("SELECT COUNT(*) AS cnt FROM audit_events").fetchone()["cnt"])
            return {
                "approved_datasets": datasets_cnt,
                "active_workloads": workloads_cnt,
                "queued_exports": queued_exports,
                "running_exports": running_exports,
                "active_executions": self.count_active_executions(),
                "audit_events_total": audit_cnt,
            }
