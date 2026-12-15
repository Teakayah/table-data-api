"""Dataset governance, identifier validation, quota admission control, and audit logging."""

from __future__ import annotations

import re
from contextlib import contextmanager
from typing import Any, Iterator

from fastapi import HTTPException, status

from src.auth import CallerIdentity
from src.config import Settings
from src.store import StateStore

IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")


def validate_identifier(name: str, kind: str = "identifier") -> str:
    """Strictly validate SQL catalog/schema/table/column identifiers."""
    if not isinstance(name, str) or not IDENTIFIER_RE.match(name):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid {kind} identifier",
        )
    return name


class DatasetAccessDenied(HTTPException):
    """A caller failed a dataset-level authorization check."""

    def __init__(self, detail: str, *, policy_updated_at: str) -> None:
        super().__init__(status_code=status.HTTP_403_FORBIDDEN, detail=detail)
        self.policy_updated_at = policy_updated_at


class GovernanceService:
    """Enforces dataset policies, Entra ID groups, workload dataset allowlists, quotas, and audit logging."""

    def __init__(self, settings: Settings, store: StateStore) -> None:
        self.settings = settings
        self.store = store

    @staticmethod
    def is_caller_authorized_for_entra_groups(
        caller: CallerIdentity, policy: dict[str, Any],
    ) -> bool:
        """Fail-closed Entra ID group authorization against dataset policy ``allowed_entra_groups``."""
        if caller.caller_type == "workload":
            return True
        allowed = {str(g).strip() for g in (policy.get("allowed_entra_groups") or []) if str(g).strip()}
        if not allowed:
            return False
        if "SELECT_ALL_USERS" in allowed:
            return True
        return bool(allowed.intersection(caller.groups))

    def resolve_and_authorize_dataset(
        self,
        caller: CallerIdentity,
        catalog: str,
        schema: str,
        table: str,
        *,
        requested_columns: list[str] | None = None,
        filter_columns: list[str] | None = None,
        for_export: bool = False,
    ) -> tuple[dict[str, Any], list[str]]:
        """Validate identifiers, dataset approval policy, workload allowlist, and column projection."""
        policy = self.resolve_dataset_policy(caller, catalog, schema, table, for_export=for_export)
        return policy, self.validate_dataset_columns(policy, requested_columns, filter_columns)

    def resolve_dataset_policy(
        self, caller: CallerIdentity, catalog: str, schema: str, table: str, *, for_export: bool = False,
    ) -> dict[str, Any]:
        """Load one authorized dataset policy for the request."""
        validate_identifier(catalog, "catalog")
        validate_identifier(schema, "schema")
        validate_identifier(table, "table")
        dataset_id = f"{catalog}.{schema}.{table}"

        policy = self.store.get_dataset_policy(dataset_id)
        if not policy or policy["approval_status"] != "approved":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Dataset '{dataset_id}' is not approved for API access",
            )

        if for_export and not policy["export_enabled"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Asynchronous export is disabled for dataset '{dataset_id}'",
            )

        if caller.caller_type == "workload":
            workload = self.store.get_workload_by_app_id(caller.app_id or caller.oid)
            if not workload or workload["status"] != "active":
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Workload registration is missing or revoked",
                )
            if dataset_id not in workload["allowed_datasets"] and "*" not in workload["allowed_datasets"]:
                raise DatasetAccessDenied(
                    detail=f"Workload is not authorized for dataset '{dataset_id}'",
                    policy_updated_at=policy["updated_at"],
                )
        elif not self.is_caller_authorized_for_entra_groups(caller, policy):
            raise DatasetAccessDenied(
                detail=f"Caller Entra ID groups are not authorized for dataset '{dataset_id}'",
                policy_updated_at=policy["updated_at"],
            )
        return policy

    @staticmethod
    def validate_dataset_columns(
        policy: dict[str, Any], requested_columns: list[str] | None, filter_columns: list[str] | None,
    ) -> list[str]:
        """Validate a requested or curated projection against the authorized policy."""
        dataset_id = policy["dataset_id"]
        allowed_cols = list(policy["allowed_columns"])
        allowed_set = set(allowed_cols)

        if requested_columns:
            if len(requested_columns) > 250:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="At most 250 columns may be requested per query.",
                )
            effective_columns: list[str] = []
            for col in requested_columns:
                validate_identifier(col, "column")
                if col not in allowed_set:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail=f"Column '{col}' is not in approved projection for '{dataset_id}'",
                    )
                if col not in effective_columns:
                    effective_columns.append(col)
        else:
            effective_columns = allowed_cols

        for fcol in filter_columns or []:
            validate_identifier(fcol, "filter column")
            if fcol not in allowed_set:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Filter column '{fcol}' is not allowed on '{dataset_id}'",
                )

        return effective_columns

    def compute_effective_page_size(
        self, requested_page_size: int | None, policy: dict[str, Any], caller: CallerIdentity,
        *, quotas: dict[str, Any] | None = None,
    ) -> int:
        if quotas is None:
            quotas = self.store.get_quotas(caller.oid)
        cap = min(int(policy["max_page_size"]), int(quotas["max_rows_per_query"]))
        if requested_page_size is None:
            return min(100, cap)
        if requested_page_size < 1:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="page_size must be >= 1")
        return min(int(requested_page_size), cap)

    def enforce_rate_limit(self, caller: CallerIdentity, scope: str = "api") -> None:
        allowed, retry_after = self.store.check_rate_limit(
            caller.oid,
            scope=scope,
            limit=self.settings.rate_limit_per_minute,
        )
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Per-caller API rate limit exceeded",
                headers={"Retry-After": str(retry_after)},
            )

    @contextmanager
    def execution_slot(
        self,
        caller: CallerIdentity,
        execution_type: str = "query",
        *,
        enforce_limit: bool = True,
    ) -> Iterator[str]:
        if enforce_limit:
            self.enforce_rate_limit(caller, scope=execution_type)
        quotas = self.store.get_quotas(caller.oid)
        lease = max(30, int(quotas["query_timeout_seconds"]) + 15)
        acquired, exec_id, reason = self.store.acquire_execution_slot(
            caller_oid=caller.oid,
            execution_type=execution_type,
            lease_seconds=lease,
        )
        if not acquired:
            if reason == "caller_quota":
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Per-caller concurrent execution quota exceeded",
                    headers={"Retry-After": "5"},
                )
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Warehouse concurrency capacity saturated; retry shortly",
                headers={"Retry-After": "5"},
            )
        try:
            yield exec_id or ""
        finally:
            self.store.release_execution_slot(exec_id)

    def record_audit(
        self,
        *,
        correlation_id: str,
        caller: CallerIdentity,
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
        return self.store.append_audit_event(
            correlation_id=correlation_id,
            service=self.settings.service_name,
            environment=self.settings.environment,
            actor_email=caller.email,
            actor_oid=caller.oid,
            actor_role=caller.primary_role_label,
            caller_type=caller.caller_type,
            principal=caller.uc_principal or caller.app_id or caller.oid,
            action=action,
            resource=resource,
            table_full_name=table_full_name,
            query_id=query_id,
            rows_returned=rows_returned,
            bytes_returned=bytes_returned,
            latency_ms=latency_ms,
            outcome=outcome,
            details=details,
        )
