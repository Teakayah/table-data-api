"""Databricks SQL Statement Execution REST API adapter using caller-scoped OBO/MI tokens."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from typing import Any

import httpx
from fastapi import HTTPException, status
from platform_core.http_client import create_async_client

from src.auth import CallerIdentity
from src.config import Settings
from src.governance import validate_identifier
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

    def describe_table(self, catalog: str, schema: str, table: str) -> list[str] | None:
        return None

    def describe_table_schema(self, catalog: str, schema: str, table: str) -> list[dict[str, Any]] | None:
        return None

    def dry_run_select(
        self,
        catalog: str,
        schema: str,
        table: str,
        columns: list[str],
    ) -> dict[str, Any]:
        return {"skipped": True, "reason": "live_databricks_requires_delegated_token"}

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

    async def _submit_and_poll_statement(
        self,
        *,
        catalog: str,
        schema: str,
        statement: str,
        parameters: list[dict[str, Any]],
        scoped_token: str,
        fallback_cols: list[str],
        timeout_seconds: int,
    ) -> tuple[str, list[str], list[list[Any]]]:
        body = {
            "warehouse_id": self.settings.databricks_warehouse_id,
            "catalog": catalog,
            "schema": schema,
            "statement": statement,
            "parameters": parameters,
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
                err_code = payload.get("status", {}).get("error", {}).get("error_code")
                if err_code == "PERMISSION_DENIED" or "PERMISSION_DENIED" in err_msg:
                    raise UnityCatalogAccessDenied("Unity Catalog denied table access")
                if "UNAUTHORIZED" in err_msg:
                    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Unity Catalog denied table access")
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Databricks statement ended in state {state}",
                )

            schema_cols = [
                col["name"] for col in payload.get("manifest", {}).get("schema", {}).get("columns", [])
            ] or fallback_cols
            data_array = payload.get("result", {}).get("data_array", [])
            return statement_id, schema_cols, data_array
        finally:
            if owns_client:
                await client.aclose()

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
        validate_identifier(catalog, "catalog")
        validate_identifier(schema, "schema")
        validate_identifier(table, "table")
        for col in columns:
            validate_identifier(col, "column")

        proj_sql = ", ".join(f'"{c}"' for c in columns)
        where_sql, _, named_params = compile_parameterized_where(filters, None, param_style="named")
        named_params.append({"name": "p_limit", "value": str(int(limit) + 1), "type": "BIGINT"})
        named_params.append({"name": "p_offset", "value": str(int(offset)), "type": "BIGINT"})
        order_sql = compile_order_by(order_by, default_col=columns[0])
        statement = (
            f'SELECT {proj_sql} FROM "{catalog}"."{schema}"."{table}" '
            f"{where_sql} ORDER BY {order_sql} LIMIT :p_limit OFFSET :p_offset"
        )

        statement_id, schema_cols, data_array = await self._submit_and_poll_statement(
            catalog=catalog,
            schema=schema,
            statement=statement,
            parameters=named_params,
            scoped_token=scoped_token,
            fallback_cols=columns,
            timeout_seconds=timeout_seconds,
        )
        has_more = len(data_array) > limit
        rows_out = [dict(zip(schema_cols, row_vals)) for row_vals in data_array[:limit]]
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
        validate_identifier(catalog, "catalog")
        validate_identifier(schema, "schema")
        validate_identifier(table, "table")
        select_parts, output_cols = compile_aggregate_select(group_by, metrics)
        where_sql, _, named_params = compile_parameterized_where(filters, None, param_style="named")
        named_params.append({"name": "p_limit", "value": str(int(limit)), "type": "BIGINT"})
        group_cols_sql = ", ".join(f'"{c}"' for c in group_by)
        group_sql = f"GROUP BY {group_cols_sql}" if group_by else ""
        order_sql = f'ORDER BY "{group_by[0]}" ASC' if group_by else ""
        statement = (
            f'SELECT {", ".join(select_parts)} FROM "{catalog}"."{schema}"."{table}" '
            f"{where_sql} {group_sql} {order_sql} LIMIT :p_limit"
        )
        statement_id, schema_cols, data_array = await self._submit_and_poll_statement(
            catalog=catalog,
            schema=schema,
            statement=statement,
            parameters=named_params,
            scoped_token=scoped_token,
            fallback_cols=output_cols,
            timeout_seconds=timeout_seconds,
        )
        rows_out = [dict(zip(schema_cols, row_vals)) for row_vals in data_array[:limit]]
        byte_count = len(json.dumps(rows_out, default=str).encode("utf-8"))
        return AggregateExecutionResult(
            query_id=statement_id,
            snapshot_id=f"snap-{statement_id}",
            group_by=list(group_by),
            rows=rows_out,
            masked_columns=[],
            applied_row_filters={},
            byte_count=byte_count,
        )
