"""Idempotency guard and immutable audit log store operations."""

from __future__ import annotations

import json
import uuid
from typing import Any, Awaitable, Callable, TypeVar

from platform_core.admin import AuditEvent, sanitize_audit_details
from platform_core.outbox import run_with_snapshot_reload

from src.store_constants import _json_load_dict

_AuditOverlay = dict[str, dict[str, Any] | None]
_AuditResult = TypeVar("_AuditResult")


def _audit_key_expression(columns: frozenset[str]) -> str:
    # Match WriteBehindStore.merge_overlay for null or absent primary keys.
    return "COALESCE(CAST(event_id AS VARCHAR), 'None')" if "event_id" in columns else "''"


def _matches_audit_filter(
    row: dict[str, Any],
    *,
    correlation_id: str | None,
    actor: str | None,
    action: str | None,
) -> bool:
    """Return True when an audit row satisfies all non-None filter criteria."""
    if correlation_id and row.get("correlation_id") != correlation_id:
        return False
    if actor and row.get("actor_email") != actor and row.get("actor_oid") != actor:
        return False
    if action and row.get("action") != action:
        return False
    return True


def _serialize_audit_row(row: dict[str, Any]) -> dict[str, Any]:
    """Convert a durable audit_events row into an API AuditEvent dictionary."""
    details = sanitize_audit_details(_json_load_dict(row.get("details_json")))
    details.setdefault("caller_type", row.get("caller_type", ""))
    details.setdefault("principal", row.get("principal", ""))
    if row.get("table_full_name"):
        details["table_full_name"] = row["table_full_name"]
    if row.get("query_id"):
        details["query_id"] = row["query_id"]
    details["rows_returned"] = int(row.get("rows_returned") or 0)
    details["bytes_returned"] = int(row.get("bytes_returned") or 0)
    details["latency_ms"] = int(row.get("latency_ms") or 0)
    return AuditEvent(
        event_id=str(row["event_id"]),
        correlation_id=str(row.get("correlation_id") or ""),
        service=str(row.get("service") or ""),
        environment=str(row.get("environment") or ""),
        actor_email=str(row.get("actor_email") or ""),
        actor_role=str(row.get("actor_role") or ""),
        action=str(row.get("action") or ""),
        resource=str(row.get("resource") or ""),
        outcome=str(row.get("outcome") or "success"),
        created_at=str(row.get("created_at") or ""),
        details=details,
    ).model_dump()


class AuditAndIdempotencyMixin:
    """Mixin managing idempotency reservations and immutable audit logs."""

    def _read_audit_snapshot(
        self, query: Callable[[frozenset[str], _AuditOverlay], _AuditResult],
    ) -> _AuditResult:
        def read() -> _AuditResult:
            for _ in range(2):
                version = self.db_manager.snapshot_version
                overlay = self.outbox.read_overlay("audit_events", snapshot_generation=version[0])
                with self.db_manager.snapshot_read() as active_version:
                    if active_version == version:
                        return query(self.db_manager.table_columns("audit_events"), overlay)
            return self._raise_snapshot_refreshing()

        return run_with_snapshot_reload(
            read, self._reload_snapshot_if_present, on_exhausted=self._raise_snapshot_refreshing,
        )

    def find_onboarding_events(self, dataset_id: str, caller_oid: str, correlation_id: str) -> list[dict[str, Any]]:
        criteria = {
            "action": "table.query", "table_full_name": dataset_id,
            "actor_oid": caller_oid, "correlation_id": correlation_id,
        }

        def read(columns: frozenset[str], overlay: _AuditOverlay) -> list[dict[str, Any]]:
            where = []
            params = []
            if criteria.keys() <= columns:
                where.append("(action = ? AND table_full_name = ? AND actor_oid = ? AND correlation_id = ?)")
                params.extend(criteria.values())
            if columns and overlay:
                # Include overridden rows even when their old values fail the predicate.
                # Matching replacements inherit their snapshot rows' multiplicity.
                where.append(f"{_audit_key_expression(columns)} IN (SELECT unnest(?::VARCHAR[]))")
                params.append(list(overlay))
            base_rows = self.db_manager.query_dicts(
                f"SELECT * FROM audit_events WHERE {' OR '.join(where)} ORDER BY rowid", params,  # nosec B608
            ) if where else []
            rows = self.outbox.merge_overlay(base_rows, "event_id", overlay)
            return [row for row in rows if all(row.get(key) == value for key, value in criteria.items())]

        return self._read_audit_snapshot(read)

    def count_audit_events(self) -> int:
        def read(columns: frozenset[str], overlay: _AuditOverlay) -> int:
            live_ids = [key for key, row in overlay.items() if row is not None]
            if not columns:
                return len(live_ids)
            if not overlay:
                return int(self.db_manager.query("SELECT COUNT(*) FROM audit_events")[0][0])

            deleted_ids = [key for key, row in overlay.items() if row is None]
            pk = _audit_key_expression(columns)
            total, deleted, existing = self.db_manager.query(
                f"SELECT COUNT(*), "  # nosec B608
                f"COUNT(*) FILTER (WHERE {pk} IN (SELECT unnest(?::VARCHAR[]))), "
                f"COUNT(DISTINCT {pk}) FILTER (WHERE {pk} IN (SELECT unnest(?::VARCHAR[]))) "
                "FROM audit_events",
                [deleted_ids, live_ids],
            )[0]
            return total - deleted + len(live_ids) - existing

        return self._read_audit_snapshot(read)

    # ------------------------------------------------------------------
    # Idempotency (delegated to platform_core.admin.IdempotencyGuard)
    # ------------------------------------------------------------------
    async def execute_idempotent_async(
        self,
        operation: Callable[[], Awaitable[tuple[int, Any]]],
        *,
        actor_oid: str,
        action: str,
        idempotency_key: str | None,
        payload: Any,
    ) -> tuple[int, Any, bool]:
        """Atomically reserve an idempotency key via Redis SET NX + CAS for async mutations."""
        result = await self.idempotency_guard.execute_async(
            operation,
            actor=actor_oid,
            action=action,
            idempotency_key=idempotency_key,
            payload=payload,
            release_on_error=False,
        )
        return int(result["status_code"]), result["body"], bool(result["replayed"])

    def get_idempotency_record(
        self,
        idempotency_key: str,
        actor_oid: str,
        action: str,
        payload: Any = None,
    ) -> dict[str, Any] | None:
        return self.idempotency_guard.check(
            actor=actor_oid,
            action=action,
            idempotency_key=idempotency_key,
            payload=payload,
        )

    def save_idempotency_record(
        self,
        idempotency_key: str,
        actor_oid: str,
        action: str,
        payload: Any,
        status_code: int,
        response: Any,
    ) -> None:
        self.idempotency_guard.record(
            actor=actor_oid,
            action=action,
            idempotency_key=idempotency_key,
            payload=payload,
            status_code=status_code,
            body=response,
        )

    # ------------------------------------------------------------------
    # Immutable Audit Log (Durable + platform_core.admin AuditEvent / sanitize_audit_details)
    # ------------------------------------------------------------------
    @staticmethod
    def _sanitize_details(details: dict[str, Any] | None) -> dict[str, Any]:
        return sanitize_audit_details(details)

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
        created_at = self._utc_iso()
        safe_details = sanitize_audit_details(details)
        event = AuditEvent(
            event_id=event_id,
            correlation_id=correlation_id,
            service=service,
            environment=environment,
            actor_email=actor_email,
            actor_role=actor_role,
            action=action,
            resource=resource,
            outcome=outcome,
            created_at=created_at,
            details={
                **safe_details,
                "caller_type": caller_type,
                "principal": principal,
                "table_full_name": table_full_name,
                "query_id": query_id,
                "rows_returned": int(rows_returned),
                "bytes_returned": int(bytes_returned),
                "latency_ms": int(latency_ms),
            },
        )
        row = {
            "event_id": event.event_id,
            "correlation_id": event.correlation_id,
            "service": event.service,
            "environment": event.environment,
            "actor_email": event.actor_email,
            "actor_oid": actor_oid,
            "actor_role": event.actor_role,
            "caller_type": caller_type,
            "principal": principal,
            "action": event.action,
            "resource": event.resource,
            "table_full_name": table_full_name,
            "query_id": query_id,
            "rows_returned": int(rows_returned),
            "bytes_returned": int(bytes_returned),
            "latency_ms": int(latency_ms),
            "outcome": event.outcome,
            "created_at": event.created_at,
            "details_json": json.dumps(safe_details, sort_keys=True),
        }
        self.outbox.write_upsert(
            "audit_events",
            "event_id",
            row,
            updated_at=event.created_at,
            actor=actor_email,
            correlation_id=correlation_id,
        )
        return event.model_dump()

    def query_audit_events(
        self,
        *,
        correlation_id: str | None = None,
        actor: str | None = None,
        action: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        rows = self._read_durable_table("audit_events", "event_id")
        result = [
            _serialize_audit_row(r)
            for r in rows
            if _matches_audit_filter(
                r, correlation_id=correlation_id, actor=actor, action=action
            )
        ]
        result.sort(key=lambda e: e["created_at"], reverse=True)
        capped = min(max(1, limit), 200)
        return result[:capped]
