"""Asynchronous export job persistence, worker claim, timeout recovery, and metrics."""

from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi import HTTPException
from platform_core.outbox import WriteGuardExpired

from src.store_constants import EXPORT_QUEUE_KEY, STATE_PREFIX, _json_load_list


class ExportStoreMixin:
    """Mixin managing durable export job state and the Redis job queue."""

    @staticmethod
    def _row_to_export_job(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "job_id": str(row["job_id"]),
            "caller_oid": str(row["caller_oid"]),
            "caller_email": str(row["caller_email"]),
            "caller_type": str(row["caller_type"]),
            "caller_groups": _json_load_list(row.get("caller_groups_json")),
            "uc_principal": str(row["uc_principal"]),
            "dataset_id": str(row["dataset_id"]),
            "catalog_name": str(row["catalog_name"]),
            "schema_name": str(row["schema_name"]),
            "table_name": str(row["table_name"]),
            "columns": _json_load_list(row.get("columns_json")),
            "filters": _json_load_list(row.get("filters_json")),
            "format": str(row["format"]),
            "status": str(row["status"]),
            "row_count": int(row.get("row_count") or 0),
            "byte_count": int(row.get("byte_count") or 0),
            "artifact_path": row.get("artifact_path"),
            "error_code": row.get("error_code"),
            "error_message": row.get("error_message"),
            "correlation_id": str(row["correlation_id"]),
            "created_at": str(row["created_at"]),
            "started_at": row.get("started_at"),
            "completed_at": row.get("completed_at"),
            "expires_at": row.get("expires_at"),
            "worker_id": row.get("worker_id"),
        }

    def _export_job_to_row(self, job: dict[str, Any]) -> dict[str, Any]:
        return {
            "job_id": job["job_id"],
            "caller_oid": job["caller_oid"],
            "caller_email": job["caller_email"],
            "caller_type": job["caller_type"],
            "caller_groups_json": json.dumps(list(job.get("caller_groups") or [])),
            "uc_principal": job["uc_principal"],
            "dataset_id": job["dataset_id"],
            "catalog_name": job["catalog_name"],
            "schema_name": job["schema_name"],
            "table_name": job["table_name"],
            "columns_json": json.dumps(job["columns"]),
            "filters_json": json.dumps(job.get("filters", [])),
            "format": job["format"],
            "status": job["status"],
            "row_count": int(job.get("row_count") or 0),
            "byte_count": int(job.get("byte_count") or 0),
            "artifact_path": job.get("artifact_path"),
            "error_code": job.get("error_code"),
            "error_message": job.get("error_message"),
            "correlation_id": job["correlation_id"],
            "created_at": job["created_at"],
            "started_at": job.get("started_at"),
            "completed_at": job.get("completed_at"),
            "expires_at": job.get("expires_at"),
            "worker_id": job.get("worker_id"),
        }

    def create_export_job(self, job: dict[str, Any]) -> dict[str, Any]:
        now = self._utc_iso()
        job_id = job.get("job_id") or f"exp-{uuid.uuid4().hex[:14]}"
        row = {
            "job_id": job_id,
            "caller_oid": job["caller_oid"],
            "caller_email": job["caller_email"],
            "caller_type": job["caller_type"],
            "caller_groups_json": json.dumps(list(job.get("caller_groups") or [])),
            "uc_principal": job["uc_principal"],
            "dataset_id": job["dataset_id"],
            "catalog_name": job["catalog_name"],
            "schema_name": job["schema_name"],
            "table_name": job["table_name"],
            "columns_json": json.dumps(job["columns"]),
            "filters_json": json.dumps(job.get("filters", [])),
            "format": job["format"],
            "status": job.get("status", "queued"),
            "row_count": 0,
            "byte_count": 0,
            "artifact_path": None,
            "error_code": None,
            "error_message": None,
            "correlation_id": job["correlation_id"],
            "created_at": now,
            "started_at": None,
            "completed_at": None,
            "expires_at": None,
            "worker_id": None,
        }
        self.outbox.write_upsert(
            "export_jobs",
            "job_id",
            row,
            updated_at=now,
            actor=job["caller_email"],
            correlation_id=job["correlation_id"],
            enqueue=EXPORT_QUEUE_KEY if row["status"] == "queued" else None,
        )
        return self._row_to_export_job(row)

    def get_export_job(self, job_id: str) -> dict[str, Any] | None:
        row = self._read_durable_row("export_jobs", "job_id", job_id)
        return self._row_to_export_job(row) if row else None

    def list_export_jobs(
        self,
        caller_oid: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        rows = self._read_durable_table("export_jobs", "job_id")
        jobs = [self._row_to_export_job(r) for r in rows]
        if caller_oid:
            jobs = [j for j in jobs if j["caller_oid"] == caller_oid]
        if status:
            jobs = [j for j in jobs if j["status"] == status]
        jobs.sort(key=lambda j: j["created_at"], reverse=True)
        return jobs[: min(max(1, limit), 500)]

    def count_active_exports_for_caller(self, caller_oid: str) -> int:
        jobs = self.list_export_jobs(caller_oid=caller_oid, limit=500)
        return sum(1 for j in jobs if j["status"] in {"queued", "running"})

    def claim_next_export_job(self, worker_id: str) -> dict[str, Any] | None:
        def claim(job_id: str) -> dict[str, Any] | None:
            return self.update_export_job(
                job_id,
                expected_statuses={"queued"},
                status="running",
                started_at=self._utc_iso(),
                worker_id=worker_id,
            )

        while job_id := self.redis.lpop(EXPORT_QUEUE_KEY):
            if job := claim(str(job_id)):
                return job

        # Recover queued jobs after a process stops between LPOP and a claim.
        queued = self.list_export_jobs(status="queued", limit=50)
        for job in reversed(queued):
            if claimed := claim(job["job_id"]):
                return claimed
        return None

    def update_export_job(
        self,
        job_id: str,
        *,
        expected_statuses: set[str] | None = None,
        expected_worker: str | None = None,
        **fields: Any,
    ) -> dict[str, Any] | None:
        allowed_cols = {
            "status",
            "row_count",
            "byte_count",
            "artifact_path",
            "error_code",
            "error_message",
            "started_at",
            "completed_at",
            "expires_at",
            "worker_id",
        }
        updates = {k: v for k, v in fields.items() if k in allowed_cols}
        key = f"{STATE_PREFIX}:export-lock:{job_id}"
        token = self._acquire_redis_lock(key)
        if not token:
            raise HTTPException(status_code=503, detail="Export state is busy. Retry shortly.")
        try:
            existing = self.get_export_job(job_id)
            if not existing:
                return None
            if expected_statuses is not None and existing["status"] not in expected_statuses:
                return None
            if expected_worker is not None and existing["worker_id"] != expected_worker:
                return None
            if not updates:
                return existing
            row = self._export_job_to_row({**existing, **updates})
            self.outbox.write_upsert(
                "export_jobs",
                "job_id",
                row,
                updated_at=self._utc_iso(),
                actor=existing["caller_email"],
                correlation_id=existing["correlation_id"],
                guard=(key, token),
            )
            return self._row_to_export_job(row)
        except WriteGuardExpired:
            raise HTTPException(status_code=503, detail="Export state is busy. Retry shortly.") from None
        finally:
            self._release_redis_lock(key, token)

    def cancel_export_job(self, job_id: str, reason: str = "Cancelled by request") -> dict[str, Any] | None:
        return self.update_export_job(
            job_id,
            expected_statuses={"queued", "running"},
            status="cancelled",
            error_code="cancelled",
            error_message=reason,
            completed_at=self._utc_iso(),
        ) or self.get_export_job(job_id)

    def recover_timed_out_exports(self, timeout_seconds: int) -> list[str]:
        cutoff = self._utc_iso(self._utc_now() - timedelta(seconds=timeout_seconds))
        now = self._utc_iso()
        running = self.list_export_jobs(status="running", limit=500)
        timed_out_ids: list[str] = []
        for job in running:
            started_at = job.get("started_at")
            if started_at and started_at <= cutoff:
                updated = self.update_export_job(
                    job["job_id"],
                    expected_statuses={"running"},
                    expected_worker=job["worker_id"],
                    status="failed",
                    error_code="timeout",
                    error_message="Export job exceeded execution timeout",
                    completed_at=now,
                )
                if updated:
                    timed_out_ids.append(job["job_id"])
        return timed_out_ids

    def cleanup_expired_exports(self, *, export_dir: str | Path | None = None) -> list[dict[str, Any]]:
        now = self._utc_iso()
        completed = self.list_export_jobs(status="completed", limit=500)
        expired: list[dict[str, Any]] = []
        base_dir = Path(export_dir).resolve() if export_dir else None
        for job in completed:
            expires_at = job.get("expires_at")
            if expires_at and expires_at <= now:
                artifact_path = job.get("artifact_path")
                if artifact_path:
                    candidate = Path(artifact_path).resolve()
                    if (base_dir is None or candidate.is_relative_to(base_dir)) and candidate.exists():
                        try:
                            os.remove(candidate)
                        except OSError:
                            pass
                updated = self.update_export_job(
                    job["job_id"],
                    expected_statuses={"completed"},
                    status="expired",
                    artifact_path=None,
                )
                if updated:
                    expired.append(updated)
        return expired

    def get_export_metrics(self, *, now: datetime) -> dict[str, Any]:
        jobs = self._read_durable_table("export_jobs", "job_id")
        queued = [j["created_at"] for j in jobs if j["status"] == "queued"]
        oldest = self._parse_utc(min(queued)) if queued else None
        recent_cutoff = self._utc_iso(now - timedelta(hours=1))
        return {
            "queued_exports": len(queued),
            "running_exports": sum(j["status"] == "running" for j in jobs),
            "oldest_queued_export_age_seconds": max(0, int((now - oldest).total_seconds())) if oldest else None,
            "failed_exports_last_hour": sum(
                j["status"] == "failed" and (j.get("completed_at") or "") >= recent_cutoff for j in jobs
            ),
            "last_export_started_at": max((j["started_at"] for j in jobs if j.get("started_at")), default=None),
        }
