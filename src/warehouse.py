"""Query execution adapters for Databricks SQL Statement Execution and Synthetic Unity Catalog."""

from __future__ import annotations

from src.warehouse_databricks import DatabricksStatementExecutor
from src.warehouse_sql import (
    AggregateExecutionResult,
    AggregateMetricSpec,
    FilterCondition,
    FilterOperator,
    QueryExecutionResult,
    ScalarValue,
    SortSpec,
    UnityCatalogAccessDenied,
    WarehouseExecutor,
    compile_aggregate_select,
    compile_order_by,
    compile_parameterized_where,
    mask_value,
)
from src.warehouse_synthetic import SyntheticUnityCatalogExecutor

__all__ = [
    "AggregateExecutionResult",
    "AggregateMetricSpec",
    "DatabricksStatementExecutor",
    "FilterCondition",
    "FilterOperator",
    "QueryExecutionResult",
    "ScalarValue",
    "SortSpec",
    "SyntheticUnityCatalogExecutor",
    "UnityCatalogAccessDenied",
    "WarehouseExecutor",
    "compile_aggregate_select",
    "compile_order_by",
    "compile_parameterized_where",
    "mask_value",
]
