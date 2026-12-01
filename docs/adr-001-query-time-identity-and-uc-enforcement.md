# ADR-001: Query-Time Identity and Unity Catalog Enforcement

- **Status**: Accepted
- **Date**: 2026-12-01

## Context
Data consumers (interactive analysts, downstream applications, and ETL workloads) need programmatic REST access to governed Databricks Unity Catalog tables without bypassing row-level filters, column PII masks, or auditability. Sharing a static service PAT across callers would violate least-privilege governance and obscure caller attribution.

## Decision
1. **Human Delegated Callers**: Validate incoming Entra RS256 JWT (`TableData.Read`, optional `amr="mfa"`), then exchange the caller assertion via Microsoft Entra On-Behalf-Of (OBO) targeting Databricks (`2ff814a6-3304-4ab8-85cb-cd0e6f879c1d`). `DatabricksStatementExecutor` executes SQL using the resulting caller-scoped token.
2. **Managed Workloads**: Require `TableData.Workload.Read` app role AND an active record in `workload_registrations` mapping `entra_app_id` -> least-privilege UC principal and explicit `allowed_datasets`. Unmapped or revoked workloads fail closed (`403`).
3. **Structured Query Surface**: Prohibit arbitrary SQL strings. Callers supply an allowlisted column projection list and a typed filter AST (`eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `in`, `contains`) compiled strictly with bound parameters.
4. **Local/Test Parity**: `SyntheticUnityCatalogExecutor` uses DuckDB plus `uc_grants` in the shared store to enforce real table `SELECT` grants, row-level filters, PII column masking, and dynamic grant revocation in tests and local dev.

## Consequences
- Every query and export is attributable to a verified Entra identity and governed by Unity Catalog rules.
- Callers cannot escalate privileges or bypass row/column protections through SQL injection.
