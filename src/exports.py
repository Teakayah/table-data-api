"""Asynchronous full-result export state machine, re-authorization, and artifact management."""

from __future__ import annotations

import csv
import io
import json
import os
from datetime import timedelta
from pathlib import Path
from typing import Any

from fastapi import HTTPException, status
from platform_core.admin import sanitize_csv_cell

from src.auth import CallerIdentity, EntraOBOAdapter
from src.config import Settings
from src.governance import GovernanceService
from src.store import StateStore, parse_utc, utc_iso, utc_now
from src.warehouse import FilterCondition, WarehouseExecutor


class ExportService:
    """Coordinates durable export jobs, ownership/grant re-verification, and TTL cleanup."""

    def __init__(
        self,
        settings: Settings,
        store: StateStore,
        governance: GovernanceService,
        warehouse: WarehouseExecutor,
        obo_adapter: EntraOBOAdapter,
    ) -> None:
        self.settings = settings
        self.store = store
        self.governance = governance
        self.warehouse = warehouse
        self.obo_adapter = obo_adapter
        Path(self.settings.export_dir).mkdir(parents=True, exist_ok=True)

    async def create_export_job(
        self,
        *,
        caller: CallerIdentity,
        catalog: str,
        schema: str,
        table: str,
        columns: list[str] | None,
        filters: list[FilterCondition],
        export_format: str,
        correlation_id: str,
        idempotency_key: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Validate policies/grants/quotas and enqueue a durable export job."""
        if self.settings.warehouse_backend == "databricks":
            raise HTTPException(503, "Live exports are unavailable until delegated execution is configured.")
        action = "POST:/api/v1/exports"
        payload_sig = {
            "catalog": catalog,
            "schema": schema,
            "table": table,
            "columns": columns or [],
            "filters": [f.model_dump(mode="json") for f in filters],
            "format": export_format,
        }

        async def _op() -> tuple[int, dict[str, Any]]:
            filter_cols = [f.column for f in filters]
            policy, effective_cols = self.governance.resolve_and_authorize_dataset(
                caller,
                catalog,
                schema,
                table,
                requested_columns=columns,
                filter_columns=filter_cols,
                for_export=True,
            )

            # Verify caller has active SELECT grant (and OBO credential exchange works)
            if policy.get("query_mode") == "curated_presets_only":
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Full-table exports are disabled for curated_presets_only datasets.",
                )
            await self.obo_adapter.exchange_for_databricks(caller)
            await self.warehouse.check_select_grant(caller, catalog, schema, table)

            quotas = self.store.get_quotas(caller.oid)
            active_for_caller = self.store.count_active_exports_for_caller(caller.oid)
            if active_for_caller >= int(quotas["max_concurrent_exports"]):
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Per-caller concurrent export quota exceeded",
                    headers={"Retry-After": "10"},
                )

            forced_filters = [dict(f) for f in (policy.get("forced_filters") or [])]
            stored_filters = [*[f.model_dump(mode="json") for f in filters], *forced_filters]
            job = self.store.create_export_job(
                {
                    "caller_oid": caller.oid,
                    "caller_email": caller.email,
                    "caller_type": caller.caller_type,
                    "caller_groups": list(caller.groups),
                    "uc_principal": caller.uc_principal or caller.app_id or caller.email,
                    "dataset_id": policy["dataset_id"],
                    "catalog_name": catalog,
                    "schema_name": schema,
                    "table_name": table,
                    "columns": effective_cols,
                    "filters": stored_filters,
                    "format": export_format,
                    "status": "queued",
                    "correlation_id": correlation_id,
                }
            )

            response_body = self._format_job_response(job)
            self.governance.record_audit(
                correlation_id=correlation_id,
                caller=caller,
                action="export.create",
                resource=job["job_id"],
                table_full_name=policy["dataset_id"],
                outcome="success",
                details={"format": export_format, "column_count": len(effective_cols)},
            )
            return status.HTTP_202_ACCEPTED, response_body

        _status_code, response_body, replayed = await self.store.execute_idempotent_async(
            _op,
            actor_oid=caller.oid,
            action=action,
            idempotency_key=idempotency_key,
            payload=payload_sig,
        )
        return response_body, replayed

    @staticmethod
    def _format_job_response(job: dict[str, Any]) -> dict[str, Any]:
        return {
            "job_id": job["job_id"],
            "status": job["status"],
            "format": job["format"],
            "dataset_id": job["dataset_id"],
            "row_count": job["row_count"],
            "byte_count": job["byte_count"],
            "status_url": f"/api/v1/exports/{job['job_id']}",
            "download_url": f"/api/v1/exports/{job['job_id']}/download",
            "created_at": job["created_at"],
            "started_at": job["started_at"],
            "completed_at": job["completed_at"],
            "expires_at": job["expires_at"],
            "error_code": job["error_code"],
            "error_message": job["error_message"],
        }

    def _resolve_safe_artifact_path(self, artifact_path: str) -> Path:
        base_dir = Path(self.settings.export_dir).resolve()
        candidate = Path(artifact_path).resolve()
        if not candidate.is_relative_to(base_dir):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Export artifact path escapes configured export directory",
            )
        return candidate

    def _check_lazy_expiry(self, job: dict[str, Any]) -> dict[str, Any]:
        if job["status"] == "completed" and job.get("expires_at"):
            exp_dt = parse_utc(job["expires_at"])
            if exp_dt and utc_now() >= exp_dt:
                artifact_path = job.get("artifact_path")
                if artifact_path:
                    safe_path = self._resolve_safe_artifact_path(artifact_path)
                    if safe_path.exists():
                        try:
                            os.remove(safe_path)
                        except OSError:
                            pass
                updated = self.store.update_export_job(
                    job["job_id"],
                    expected_statuses={"completed"},
                    status="expired",
                    artifact_path=None,
                )
                return updated or job
        return job

    async def verify_export_access(self, caller: CallerIdentity, job_id: str) -> dict[str, Any]:
        """Re-verify ownership, active dataset policy, and live UC grant on poll or download."""
        if self.settings.warehouse_backend == "databricks":
            raise HTTPException(503, "Live exports are unavailable until delegated execution is configured.")
        job = self.store.get_export_job(job_id)
        if not job:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Export job not found")

        if job["caller_oid"] != caller.oid:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Export job belongs to a different caller",
            )

        # Re-verify dataset policy and UC grant on every poll/download
        self.governance.resolve_and_authorize_dataset(
            caller,
            job["catalog_name"],
            job["schema_name"],
            job["table_name"],
            requested_columns=job["columns"],
            for_export=True,
        )
        await self.warehouse.check_select_grant(
            caller,
            job["catalog_name"],
            job["schema_name"],
            job["table_name"],
        )

        return self._check_lazy_expiry(job)

    async def get_status(self, caller: CallerIdentity, job_id: str) -> dict[str, Any]:
        job = await self.verify_export_access(caller, job_id)
        return self._format_job_response(job)

    async def get_download_payload(
        self,
        caller: CallerIdentity,
        job_id: str,
        correlation_id: str,
    ) -> tuple[dict[str, Any], bytes, str, str]:
        job = await self.verify_export_access(caller, job_id)

        if job["status"] == "expired":
            raise HTTPException(
                status_code=status.HTTP_410_GONE,
                detail="Export artifact has expired and been removed",
            )
        if job["status"] != "completed":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Export job is in state '{job['status']}' and cannot be downloaded",
            )

        artifact_path = job.get("artifact_path")
        if not artifact_path:
            raise HTTPException(
                status_code=status.HTTP_410_GONE,
                detail="Export artifact is no longer available",
            )

        safe_path = self._resolve_safe_artifact_path(artifact_path)
        try:
            data = safe_path.read_bytes()
        except FileNotFoundError:
            raise HTTPException(
                status_code=status.HTTP_410_GONE,
                detail="Export artifact is no longer available",
            ) from None
        media_type = "application/x-ndjson" if job["format"] == "jsonl" else "text/csv; charset=utf-8"
        filename = f"{job['job_id']}.{job['format']}"

        self.governance.record_audit(
            correlation_id=correlation_id,
            caller=caller,
            action="export.download",
            resource=job["job_id"],
            table_full_name=job["dataset_id"],
            rows_returned=job["row_count"],
            bytes_returned=len(data),
            outcome="success",
        )
        return job, data, media_type, filename

    async def cancel_job(
        self,
        caller: CallerIdentity,
        job_id: str,
        correlation_id: str,
        *,
        admin_override: bool = False,
    ) -> dict[str, Any]:
        job = self.store.get_export_job(job_id)
        if not job:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Export job not found")

        if not admin_override and job["caller_oid"] != caller.oid:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cannot cancel another caller's export job",
            )

        if job["status"] in {"completed", "failed", "cancelled", "expired"}:
            return self._format_job_response(job)

        updated = self.store.cancel_export_job(
            job_id,
            reason=f"Cancelled by {'operator' if admin_override else 'caller'}",
        )
        self.governance.record_audit(
            correlation_id=correlation_id,
            caller=caller,
            action="export.cancel",
            resource=job_id,
            table_full_name=job["dataset_id"],
            outcome="success",
            details={"admin_override": admin_override},
        )
        return self._format_job_response(updated or job)


def serialize_export_rows(rows: list[dict[str, Any]], columns: list[str], fmt: str) -> bytes:
    """Serialize export rows into JSONL or CSV bytes."""
    if fmt == "jsonl":
        lines = [json.dumps(row, default=str, separators=(",", ":")) for row in rows]
        payload = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
        return payload

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        safe_row = {col: sanitize_csv_cell(row[col]) for col in columns if col in row}
        writer.writerow(safe_row)
    return buf.getvalue().encode("utf-8")


def compute_artifact_expiry(ttl_seconds: int) -> str:
    return utc_iso(utc_now() + timedelta(seconds=ttl_seconds))
