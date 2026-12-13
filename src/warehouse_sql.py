"""Shared SQL query/aggregate models, parameterization, and masking helpers."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Literal, Protocol

from fastapi import HTTPException, status
from pydantic import BaseModel, Field, model_validator

from src.auth import CallerIdentity
from src.governance import validate_identifier


class UnityCatalogAccessDenied(HTTPException):
    """Unity Catalog reported a table access denial."""

    def __init__(self, detail: str) -> None:
        super().__init__(status_code=status.HTTP_403_FORBIDDEN, detail=detail)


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


class SortSpec(BaseModel):
    """Typed sort clause restricted by approved ``sortable_columns``."""

    column: str = Field(..., min_length=1, max_length=128)
    direction: Literal["asc", "desc"] = "asc"

    @model_validator(mode="after")
    def validate_shape(self) -> "SortSpec":
        validate_identifier(self.column, "sort column")
        return self


class AggregateMetricSpec(BaseModel):
    """Typed aggregate metric specification (parameterized, zero raw SQL)."""

    op: Literal["count", "sum", "avg", "min", "max"]
    column: str | None = Field(default=None, min_length=1, max_length=128)
    alias: str | None = Field(default=None, min_length=1, max_length=128)

    @model_validator(mode="after")
    def validate_shape(self) -> "AggregateMetricSpec":
        if self.op != "count" and not self.column:
            raise ValueError(f"Aggregate operator '{self.op}' requires a column name")
        if self.column:
            validate_identifier(self.column, "aggregate column")
        if self.alias:
            validate_identifier(self.alias, "aggregate alias")
        return self

    @property
    def output_name(self) -> str:
        if self.alias:
            return self.alias
        return f"{self.op}_{self.column}" if self.column else "count_all"


@dataclass
class AggregateExecutionResult:
    """Result returned by a bounded aggregate warehouse execution."""

    query_id: str
    snapshot_id: str
    group_by: list[str]
    rows: list[dict[str, Any]]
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


def compile_order_by(
    order_by: list[SortSpec] | None,
    *,
    default_col: str,
    masked_columns: set[str] | None = None,
) -> str:
    """Validate and compile SQL ORDER BY clauses, blocking sort on UC-masked columns."""
    masked = masked_columns or set()
    if order_by:
        clauses: list[str] = []
        for spec in order_by:
            col = validate_identifier(spec.column, "sort column")
            if col in masked:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Cannot sort by Unity Catalog masked column",
                )
            clauses.append(f'"{col}" {"DESC" if spec.direction == "desc" else "ASC"}')
        return ", ".join(clauses)
    col = validate_identifier(default_col, "order column")
    return f'"{col}" ASC'


def compile_aggregate_select(
    group_by: list[str],
    metrics: list[AggregateMetricSpec],
    *,
    masked_columns: set[str] | None = None,
) -> tuple[list[str], list[str]]:
    """Validate group-by & metric expressions, enforcing UC masking checks."""
    masked = masked_columns or set()
    select_parts: list[str] = []
    output_cols: list[str] = []
    for col in group_by:
        ident = validate_identifier(col, "group_by column")
        if ident in masked:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cannot group by Unity Catalog masked column",
            )
        select_parts.append(f'"{ident}"')
        output_cols.append(ident)

    for metric in metrics:
        if metric.column:
            ident = validate_identifier(metric.column, "aggregate column")
            if metric.op != "count" and ident in masked:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Cannot aggregate Unity Catalog masked column",
                )
        alias = validate_identifier(metric.output_name, "aggregate alias")
        output_cols.append(alias)
        expr = f'{metric.op.upper()}("{metric.column}")' if metric.column else "COUNT(*)"
        select_parts.append(f'{expr} AS "{alias}"')
    return select_parts, output_cols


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
        order_by: list[SortSpec] | None = None,
    ) -> QueryExecutionResult:
        ...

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
        ...
