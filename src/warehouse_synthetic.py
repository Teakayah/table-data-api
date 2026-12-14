"""Local DuckDB-backed Synthetic Unity Catalog warehouse executor."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from typing import Any

import duckdb
from fastapi import HTTPException, status

from src.auth import CallerIdentity
from src.governance import validate_identifier
from src.store import StateStore
from src.warehouse_sql import (
    AggregateExecutionResult,
    AggregateMetricSpec,
    FilterCondition,
    QueryExecutionResult,
    SortSpec,
    UnityCatalogAccessDenied,
    compile_aggregate_select,
    compile_order_by,
    compile_parameterized_where,
    mask_value,
)

logger = logging.getLogger("table_data_api.warehouse")


class SyntheticUnityCatalogExecutor:
    """Local DuckDB-backed Unity Catalog executor enforcing grants, row filters, and PII masks."""

    _PRIMARY_KEYS = {
        "prod_catalog.finance.gl_transactions": "transaction_id",
        "prod_catalog.finance.customer_accounts": "customer_id",
        "prod_catalog.research.clinical_trials": "trial_id",
        "prod_catalog.hr.employee_roster": "employee_id",
    }

    def __init__(self, store: StateStore, simulated_delay_seconds: float = 0.0) -> None:
        self.store = store
        self.simulated_delay_seconds = simulated_delay_seconds
        self._conn = duckdb.connect(":memory:")
        self._init_synthetic_tables()
        self._conn.execute("SET enable_external_access = false;")

    def _init_synthetic_tables(self) -> None:
        self._conn.execute("CREATE SCHEMA IF NOT EXISTS finance;")
        self._conn.execute("CREATE SCHEMA IF NOT EXISTS research;")
        self._conn.execute("CREATE SCHEMA IF NOT EXISTS hr;")

        self._conn.execute(
            """
            CREATE TABLE finance.gl_transactions (
                transaction_id VARCHAR,
                account_id VARCHAR,
                department VARCHAR,
                region VARCHAR,
                amount DOUBLE,
                currency VARCHAR,
                posted_date VARCHAR,
                customer_email VARCHAR
            );
            """
        )
        depts = ["finance", "hr", "operations"]
        regions = ["NA", "EU", "APAC"]
        gl_rows = [
            (
                f"TXN-{i:05d}",
                f"ACC-{(i % 25) + 1:03d}",
                depts[(i - 1) % len(depts)],
                regions[(i - 1) % len(regions)],
                round(100.0 + i * 17.25, 2),
                "USD" if regions[(i - 1) % len(regions)] == "NA" else ("EUR" if regions[(i - 1) % len(regions)] == "EU" else "JPY"),
                f"2026-11-{(i % 28) + 1:02d}",
                f"client{i}@contoso.com",
            )
            for i in range(1, 151)
        ]
        self._conn.executemany(
            "INSERT INTO finance.gl_transactions VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            gl_rows,
        )

        self._conn.execute(
            """
            CREATE TABLE finance.customer_accounts (
                customer_id VARCHAR,
                full_name VARCHAR,
                department VARCHAR,
                region VARCHAR,
                tier VARCHAR,
                email VARCHAR,
                ssn VARCHAR,
                balance DOUBLE
            );
            """
        )
        cust_rows = [
            (
                f"CUST-{i:04d}",
                f"Customer {i}",
                "finance" if i % 2 == 0 else "retail",
                regions[i % 3],
                "gold" if i % 3 == 0 else "standard",
                f"person{i}@example.com",
                f"123-45-{1000 + i:04d}",
                round(1500.0 + i * 250.5, 2),
            )
            for i in range(1, 61)
        ]
        self._conn.executemany(
            "INSERT INTO finance.customer_accounts VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            cust_rows,
        )

        self._conn.execute(
            """
            CREATE TABLE research.clinical_trials (
                trial_id VARCHAR,
                study_name VARCHAR,
                region VARCHAR,
                phase VARCHAR,
                participant_count INTEGER,
                study_status VARCHAR,
                lead_email VARCHAR
            );
            """
        )
        trial_rows = [
            (
                f"TRIAL-{i:04d}",
                f"Cardio Study {i}",
                regions[(i - 1) % 3],
                f"Phase {(i % 3) + 1}",
                50 + i * 10,
                "published" if i % 2 == 0 else "active",
                f"pi{i}@research.org",
            )
            for i in range(1, 46)
        ]
        self._conn.executemany(
            "INSERT INTO research.clinical_trials VALUES (?, ?, ?, ?, ?, ?, ?)",
            trial_rows,
        )

        self._conn.execute(
            """
            CREATE TABLE hr.employee_roster (
                employee_id VARCHAR,
                full_name VARCHAR,
                department VARCHAR,
                region VARCHAR,
                salary_band VARCHAR,
                email VARCHAR,
                ssn VARCHAR
            );
            """
        )
        emp_rows = [
            (
                f"EMP-{i:04d}",
                f"Employee {i}",
                depts[i % 3],
                regions[i % 3],
                f"L{(i % 5) + 3}",
                f"emp{i}@contoso.com",
                f"999-00-{2000 + i:04d}",
            )
            for i in range(1, 31)
        ]
        self._conn.executemany(
            "INSERT INTO hr.employee_roster VALUES (?, ?, ?, ?, ?, ?, ?)",
            emp_rows,
        )

    async def check_select_grant(
        self,
        caller: CallerIdentity,
        catalog: str,
        schema: str,
        table: str,
    ) -> dict[str, Any]:
        validate_identifier(catalog, "catalog")
        validate_identifier(schema, "schema")
        validate_identifier(table, "table")
        dataset_id = f"{catalog}.{schema}.{table}"
        principal = caller.uc_principal or caller.app_id or caller.email
        grant = self.store.get_uc_grant(principal, dataset_id)
        if not grant or grant["status"] != "active" or grant["privilege"].upper() != "SELECT":
            raise UnityCatalogAccessDenied(
                detail=f"Unity Catalog SELECT privilege denied for principal on '{dataset_id}'",
            )
        return grant

    async def execute_query(
        self,
        *,
        caller: CallerIdentity,
        scoped_token: str,
        catalog: str,
        schema: str,
        table: str,
        columns: list[str],
        filters: list[FilterCondition],
        offset: int,
        limit: int,
        timeout_seconds: int,
        snapshot_id: str | None = None,
        order_by: list[SortSpec] | None = None,
    ) -> QueryExecutionResult:
        if self.simulated_delay_seconds > 0:
            if self.simulated_delay_seconds > timeout_seconds:
                await asyncio.sleep(min(timeout_seconds, 0.2))
                raise HTTPException(
                    status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                    detail="Warehouse query exceeded configured timeout",
                )
            await asyncio.sleep(self.simulated_delay_seconds)

        validate_identifier(catalog, "catalog")
        validate_identifier(schema, "schema")
        validate_identifier(table, "table")
        dataset_id = f"{catalog}.{schema}.{table}"
        grant = await self.check_select_grant(caller, catalog, schema, table)
        row_filters = grant.get("row_filter", {})
        masked_set = set(grant.get("masked_columns", []))

        for col in columns:
            validate_identifier(col, "column")
        proj_sql = ", ".join(f'"{c}"' for c in columns)
        where_sql, params, _ = compile_parameterized_where(filters, row_filters, param_style="positional")
        default_order_col = self._PRIMARY_KEYS.get(dataset_id, columns[0])
        order_sql = compile_order_by(order_by, default_col=default_order_col, masked_columns=masked_set)

        local_table = f'"{schema}"."{table}"'
        sql = f"SELECT {proj_sql} FROM {local_table} {where_sql} ORDER BY {order_sql} LIMIT ? OFFSET ?"
        exec_params = [*params, int(limit) + 1, int(offset)]

        try:
            fetched = self._conn.execute(sql, exec_params).fetchall()
        except duckdb.Error as exc:
            logger.warning("Synthetic UC query execution error: %s", type(exc).__name__)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Query execution failed due to invalid column or filter type",
            ) from exc

        has_more = len(fetched) > limit
        slice_rows = fetched[:limit]
        applied_masks = [c for c in columns if c in masked_set]

        rows_out: list[dict[str, Any]] = []
        for raw_row in slice_rows:
            row_dict: dict[str, Any] = {}
            for idx, col in enumerate(columns):
                val = raw_row[idx]
                if col in masked_set:
                    val = mask_value(col, val)
                row_dict[col] = val
            rows_out.append(row_dict)

        byte_count = len(json.dumps(rows_out, default=str).encode("utf-8"))
        return QueryExecutionResult(
            query_id=f"qry-{uuid.uuid4().hex[:14]}",
            snapshot_id=snapshot_id or f"snap-{uuid.uuid4().hex[:12]}",
            columns=columns,
            rows=rows_out,
            has_more=has_more,
            masked_columns=applied_masks,
            applied_row_filters=row_filters,
            byte_count=byte_count,
        )

    def describe_table(self, catalog: str, schema: str, table: str) -> list[str] | None:
        """Return actual DuckDB columns for a synthetic table, or None if absent."""
        validate_identifier(catalog, "catalog")
        validate_identifier(schema, "schema")
        validate_identifier(table, "table")
        rows = self._conn.execute(
            """
            SELECT column_name
            FROM information_schema.columns
            WHERE table_schema = ? AND table_name = ?
            ORDER BY ordinal_position
            """,
            [schema, table],
        ).fetchall()
        if not rows:
            return None
        return [str(r[0]) for r in rows]

    def describe_table_schema(self, catalog: str, schema: str, table: str) -> list[dict[str, Any]] | None:
        """Return DuckDB column metadata (name, data_type, is_nullable), or None if absent."""
        validate_identifier(catalog, "catalog")
        validate_identifier(schema, "schema")
        validate_identifier(table, "table")
        rows = self._conn.execute(
            """
            SELECT column_name, data_type, is_nullable
            FROM information_schema.columns
            WHERE table_schema = ? AND table_name = ?
            ORDER BY ordinal_position
            """,
            [schema, table],
        ).fetchall()
        if not rows:
            return None
        return [
            {
                "column_name": str(r[0]),
                "data_type": str(r[1]),
                "is_nullable": str(r[2]).upper() != "NO",
            }
            for r in rows
        ]

    async def execute_aggregate(
        self,
        *,
        caller: CallerIdentity,
        scoped_token: str,
        catalog: str,
        schema: str,
        table: str,
        group_by: list[str],
        metrics: list[AggregateMetricSpec],
        filters: list[FilterCondition],
        limit: int,
        timeout_seconds: int,
    ) -> AggregateExecutionResult:
        """Execute a bounded GROUP BY aggregate query respecting UC grants and masks."""
        validate_identifier(catalog, "catalog")
        validate_identifier(schema, "schema")
        validate_identifier(table, "table")
        for col in group_by:
            validate_identifier(col, "group_by column")
        grant = await self.check_select_grant(caller, catalog, schema, table)
        row_filters = grant.get("row_filter", {})
        masked_set = set(grant.get("masked_columns", []))

        select_parts, output_cols = compile_aggregate_select(group_by, metrics, masked_columns=masked_set)
        where_sql, params, _ = compile_parameterized_where(filters, row_filters, param_style="positional")
        group_cols_sql = ", ".join(f'"{c}"' for c in group_by)
        group_sql = f"GROUP BY {group_cols_sql}" if group_by else ""
        order_sql = f'ORDER BY "{group_by[0]}" ASC' if group_by else ""
        local_table = f'"{schema}"."{table}"'
        sql = f"SELECT {', '.join(select_parts)} FROM {local_table} {where_sql} {group_sql} {order_sql} LIMIT ?"
        try:
            fetched = self._conn.execute(sql, [*params, int(limit)]).fetchall()
        except duckdb.Error as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Aggregate execution failed due to invalid column or metric type",
            ) from exc

        rows_out = [dict(zip(output_cols, r)) for r in fetched]
        byte_count = len(json.dumps(rows_out, default=str).encode("utf-8"))
        return AggregateExecutionResult(
            query_id=f"agg-{uuid.uuid4().hex[:14]}",
            snapshot_id=f"snap-{uuid.uuid4().hex[:12]}",
            group_by=list(group_by),
            rows=rows_out,
            masked_columns=sorted(masked_set),
            applied_row_filters=row_filters,
            byte_count=byte_count,
        )

    def dry_run_select(
        self,
        catalog: str,
        schema: str,
        table: str,
        columns: list[str],
    ) -> dict[str, Any]:
        """Execute a 1-row projection check against DuckDB for preflight validation."""
        validate_identifier(catalog, "catalog")
        validate_identifier(schema, "schema")
        validate_identifier(table, "table")
        if not columns:
            return {"skipped": True, "reason": "no_allowed_columns"}
        for col in columns:
            validate_identifier(col, "column")
        proj_sql = ", ".join(f'"{c}"' for c in columns)
        rows = self._conn.execute(f'SELECT {proj_sql} FROM "{schema}"."{table}" LIMIT 1').fetchall()
        sample = [dict(zip(columns, r)) for r in rows]
        return {
            "skipped": False,
            "row_count": len(sample),
            "byte_count": len(json.dumps(sample, default=str).encode("utf-8")),
        }
