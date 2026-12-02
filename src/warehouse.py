"""Query execution adapters for Databricks SQL Statement Execution and Synthetic Unity Catalog."""

from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol

import duckdb
import httpx
from fastapi import HTTPException, status
from platform_core.http_client import create_async_client
from pydantic import BaseModel, Field, model_validator

from src.auth import CallerIdentity
from src.config import Settings
from src.governance import validate_identifier
from src.store import StateStore

logger = logging.getLogger("table_data_api.warehouse")


class FilterOperator(str, Enum):
    EQ = "eq"
    NEQ = "neq"
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"
    IN = "in"
    CONTAINS = "contains"


ScalarValue = str | int | float | bool


class FilterCondition(BaseModel):
    """Typed structured filter AST node (never raw SQL)."""

    column: str = Field(..., min_length=1, max_length=128)
    op: FilterOperator
    value: ScalarValue | list[ScalarValue]

    @model_validator(mode="after")
    def validate_shape(self) -> "FilterCondition":
        validate_identifier(self.column, "filter column")
        if self.op == FilterOperator.IN:
            if not isinstance(self.value, list) or len(self.value) == 0 or len(self.value) > 100:
                raise ValueError("'in' operator requires a non-empty list of 1..100 scalar values")
        elif self.op == FilterOperator.CONTAINS:
            if not isinstance(self.value, str):
                raise ValueError("'contains' operator requires a string value")
        elif isinstance(self.value, list):
            raise ValueError(f"Operator '{self.op.value}' requires a scalar value")
        return self


@dataclass
class QueryExecutionResult:
    """Result returned by a warehouse executor."""

    query_id: str
    snapshot_id: str
    columns: list[str]
    rows: list[dict[str, Any]]
    has_more: bool
    masked_columns: list[str]
    applied_row_filters: dict[str, list[Any]]
    byte_count: int


def _infer_databricks_type(value: Any) -> str:
    if isinstance(value, bool):
        return "BOOLEAN"
    if isinstance(value, int):
        return "BIGINT"
    if isinstance(value, float):
        return "DOUBLE"
    return "STRING"


def compile_parameterized_where(
    filters: list[FilterCondition],
    row_filters: dict[str, list[Any]] | None = None,
    *,
    param_style: str = "positional",
) -> tuple[str, list[Any], list[dict[str, str]]]:
    """Compile typed filters and UC row filters into parameterized SQL predicates.

    Zero string interpolation of filter values is ever performed.
    """
    clauses: list[str] = []
    positional_params: list[Any] = []
    named_params: list[dict[str, str]] = []
    idx = 0

    def next_placeholder(val: Any) -> str:
        nonlocal idx
        idx += 1
        if param_style == "named":
            pname = f"p_{idx}"
            named_params.append(
                {"name": pname, "value": str(val), "type": _infer_databricks_type(val)}
            )
            return f":{pname}"
        positional_params.append(val)
        return "?"

    for col, allowed_vals in (row_filters or {}).items():
        validate_identifier(col, "row filter column")
        if not allowed_vals:
            clauses.append("1 = 0")
            continue
        placeholders = ", ".join(next_placeholder(v) for v in allowed_vals)
        clauses.append(f'"{col}" IN ({placeholders})')

    op_map = {
        FilterOperator.EQ: "=",
        FilterOperator.NEQ: "!=",
        FilterOperator.GT: ">",
        FilterOperator.GTE: ">=",
        FilterOperator.LT: "<",
        FilterOperator.LTE: "<=",
    }

    for cond in filters:
        validate_identifier(cond.column, "filter column")
        col_ident = f'"{cond.column}"'
        if cond.op in op_map:
            ph = next_placeholder(cond.value)
            clauses.append(f"{col_ident} {op_map[cond.op]} {ph}")
        elif cond.op == FilterOperator.IN:
            vals = cond.value if isinstance(cond.value, list) else [cond.value]
            placeholders = ", ".join(next_placeholder(v) for v in vals)
            clauses.append(f"{col_ident} IN ({placeholders})")
        elif cond.op == FilterOperator.CONTAINS:
            escaped = str(cond.value).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            ph = next_placeholder(f"%{escaped}%")
            clauses.append(f"CAST({col_ident} AS VARCHAR) LIKE {ph} ESCAPE '\\'")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    return where_sql, positional_params, named_params


def mask_value(column_name: str, value: Any) -> Any:
    """Apply deterministic column-level PII masking."""
    if value is None:
        return None
    col_lower = column_name.lower()
    text = str(value)
    if "ssn" in col_lower:
        digits = text[-4:] if len(text) >= 4 else "XXXX"
        return f"***-**-{digits}"
    if "email" in col_lower and "@" in text:
        local, domain = text.split("@", 1)
        prefix = local[:1] if local else "*"
        return f"{prefix}***@{domain}"
    return "***REDACTED***"


class WarehouseExecutor(Protocol):
    async def check_select_grant(
        self,
        caller: CallerIdentity,
        catalog: str,
        schema: str,
        table: str,
    ) -> dict[str, Any]:
        ...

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
    ) -> QueryExecutionResult:
        ...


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

    def _init_synthetic_tables(self) -> None:
        self._conn.execute("CREATE SCHEMA IF NOT EXISTS finance;")
        self._conn.execute("CREATE SCHEMA IF NOT EXISTS research;")
        self._conn.execute("CREATE SCHEMA IF NOT EXISTS hr;")

        # 1. finance.gl_transactions (150 rows across finance/hr/ops & NA/EU/APAC)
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
        gl_rows = []
        for i in range(1, 151):
            dept = depts[(i - 1) % len(depts)]
            reg = regions[(i - 1) % len(regions)]
            gl_rows.append(
                (
                    f"TXN-{i:05d}",
                    f"ACC-{(i % 25) + 1:03d}",
                    dept,
                    reg,
                    round(100.0 + i * 17.25, 2),
                    "USD" if reg == "NA" else ("EUR" if reg == "EU" else "JPY"),
                    f"2026-11-{(i % 28) + 1:02d}",
                    f"client{i}@contoso.com",
                )
            )
        self._conn.executemany(
            "INSERT INTO finance.gl_transactions VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            gl_rows,
        )

        # 2. finance.customer_accounts (60 rows with PII email & ssn)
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
        cust_rows = []
        for i in range(1, 61):
            dept = "finance" if i % 2 == 0 else "retail"
            reg = regions[i % 3]
            cust_rows.append(
                (
                    f"CUST-{i:04d}",
                    f"Customer {i}",
                    dept,
                    reg,
                    "gold" if i % 3 == 0 else "standard",
                    f"person{i}@example.com",
                    f"123-45-{1000 + i:04d}",
                    round(1500.0 + i * 250.5, 2),
                )
            )
        self._conn.executemany(
            "INSERT INTO finance.customer_accounts VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            cust_rows,
        )

        # 3. research.clinical_trials (45 rows)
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
        trial_rows = []
        for i in range(1, 46):
            reg = regions[(i - 1) % 3]
            trial_rows.append(
                (
                    f"TRIAL-{i:04d}",
                    f"Cardio Study {i}",
                    reg,
                    f"Phase {(i % 3) + 1}",
                    50 + i * 10,
                    "published" if i % 2 == 0 else "active",
                    f"pi{i}@research.org",
                )
            )
        self._conn.executemany(
            "INSERT INTO research.clinical_trials VALUES (?, ?, ?, ?, ?, ?, ?)",
            trial_rows,
        )

        # 4. hr.employee_roster (30 rows)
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
        dataset_id = f"{catalog}.{schema}.{table}"
        principal = caller.uc_principal or caller.app_id or caller.email
        grant = self.store.get_uc_grant(principal, dataset_id)
        if not grant or grant["status"] != "active" or grant["privilege"].upper() != "SELECT":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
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
    ) -> QueryExecutionResult:
        if self.simulated_delay_seconds > 0:
            if self.simulated_delay_seconds > timeout_seconds:
                await asyncio.sleep(min(timeout_seconds, 0.2))
                raise HTTPException(
                    status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                    detail="Warehouse query exceeded configured timeout",
                )
            await asyncio.sleep(self.simulated_delay_seconds)

        dataset_id = f"{catalog}.{schema}.{table}"
        grant = await self.check_select_grant(caller, catalog, schema, table)
        row_filters = grant.get("row_filter", {})
        masked_set = set(grant.get("masked_columns", []))

        for col in columns:
            validate_identifier(col, "column")
        proj_sql = ", ".join(f'"{c}"' for c in columns)
        where_sql, params, _ = compile_parameterized_where(filters, row_filters, param_style="positional")

        order_col = self._PRIMARY_KEYS.get(dataset_id, columns[0])
        validate_identifier(order_col, "order column")
        local_table = f'"{schema}"."{table}"'
        sql = f"SELECT {proj_sql} FROM {local_table} {where_sql} ORDER BY \"{order_col}\" ASC LIMIT ? OFFSET ?"
        exec_params = [*params, int(limit) + 1, int(offset)]

        try:
            cursor = self._conn.execute(sql, exec_params)
            fetched = cursor.fetchall()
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


class DatabricksStatementExecutor:
    """Databricks SQL Statement Execution REST API adapter using caller-scoped OBO/MI tokens."""

    def __init__(
        self,
        settings: Settings,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self._http_client = http_client

    async def check_select_grant(
        self,
        caller: CallerIdentity,
        catalog: str,
        schema: str,
        table: str,
    ) -> dict[str, Any]:
        # Unity Catalog enforces SELECT/row-filters/column-masks authoritatively at SQL execution time
        # using the caller's OBO/federated Databricks token.
        return {"principal": caller.uc_principal or caller.email, "row_filter": {}, "masked_columns": []}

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
    ) -> QueryExecutionResult:
        validate_identifier(catalog, "catalog")
        validate_identifier(schema, "schema")
        validate_identifier(table, "table")
        for c in columns:
            validate_identifier(c, "column")

        proj_sql = ", ".join(f'"{c}"' for c in columns)
        where_sql, _, named_params = compile_parameterized_where(filters, None, param_style="named")
        named_params.append({"name": "p_limit", "value": str(int(limit) + 1), "type": "BIGINT"})
        named_params.append({"name": "p_offset", "value": str(int(offset)), "type": "BIGINT"})

        statement = (
            f'SELECT {proj_sql} FROM "{catalog}"."{schema}"."{table}" '
            f'{where_sql} ORDER BY "{columns[0]}" ASC LIMIT :p_limit OFFSET :p_offset'
        )

        body = {
            "warehouse_id": self.settings.databricks_warehouse_id,
            "catalog": catalog,
            "schema": schema,
            "statement": statement,
            "parameters": named_params,
            "wait_timeout": f"{max(5, min(timeout_seconds, 50))}s",
            "on_wait_timeout": "CONTINUE",
            "disposition": "INLINE",
            "format": "JSON_ARRAY",
        }
        headers = {
            "Authorization": f"Bearer {scoped_token}",
            "Content-Type": "application/json",
        }

        owns_client = self._http_client is None
        client = self._http_client or create_async_client(timeout=float(timeout_seconds) + 5.0)
        deadline = time.monotonic() + float(timeout_seconds)
        try:
            url = f"{self.settings.databricks_host}/api/2.0/sql/statements"
            resp = await client.post(url, json=body, headers=headers)
            if resp.status_code in (401, 403):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Unity Catalog denied query execution for caller token",
                )
            if resp.status_code >= 400:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Databricks SQL execution error ({resp.status_code})",
                )
            payload = resp.json()
            statement_id = payload.get("statement_id", f"stmt-{uuid.uuid4().hex[:12]}")

            while payload.get("status", {}).get("state") in {"PENDING", "RUNNING"}:
                if time.monotonic() >= deadline:
                    await client.post(
                        f"{self.settings.databricks_host}/api/2.0/sql/statements/{statement_id}/cancel",
                        headers={"Authorization": f"Bearer {scoped_token}"},
                    )
                    raise HTTPException(
                        status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                        detail="Databricks SQL statement timed out",
                    )
                await asyncio.sleep(0.25)
                poll = await client.get(
                    f"{self.settings.databricks_host}/api/2.0/sql/statements/{statement_id}",
                    headers={"Authorization": f"Bearer {scoped_token}"},
                )
                poll.raise_for_status()
                payload = poll.json()

            state = payload.get("status", {}).get("state")
            if state != "SUCCEEDED":
                err_msg = payload.get("status", {}).get("error", {}).get("message", "Execution failed")
                if "PERMISSION_DENIED" in err_msg or "UNAUTHORIZED" in err_msg:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="Unity Catalog denied table access",
                    )
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Databricks statement ended in state {state}",
                )

            schema_cols = [
                col["name"] for col in payload.get("manifest", {}).get("schema", {}).get("columns", [])
            ] or columns
            data_array = payload.get("result", {}).get("data_array", [])
            has_more = len(data_array) > limit
            rows_out = [
                dict(zip(schema_cols, row_vals))
                for row_vals in data_array[:limit]
            ]
            byte_count = len(json.dumps(rows_out, default=str).encode("utf-8"))
            return QueryExecutionResult(
                query_id=statement_id,
                snapshot_id=snapshot_id or f"snap-{statement_id}",
                columns=schema_cols,
                rows=rows_out,
                has_more=has_more,
                masked_columns=[],
                applied_row_filters={},
                byte_count=byte_count,
            )
        finally:
            if owns_client:
                await client.aclose()
