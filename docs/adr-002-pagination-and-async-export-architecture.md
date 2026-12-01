# ADR-002: Pagination and Asynchronous Export Architecture

- **Status**: Accepted
- **Date**: 2026-12-01

## Context
Stateless API replicas behind a load balancer must support deterministic multi-page queries as well as full-result exports without exhausting API request worker memory, blocking HTTP threads, or letting revoked users download previously generated exports.

## Decision
1. **HMAC-SHA256 Signed Opaque Cursors (`src/cursors.py`)**: Cursors serialize `(caller_oid, table_full_name, query_fingerprint, snapshot_id, offset, expires_at)` signed with `CURSOR_SIGNING_SECRET`. Any replica can validate and resume pagination; tampered, expired, mismatched-query, or cross-caller cursors are rejected (`400`/`403`).
2. **Decoupled Export State Machine & Worker (`src/exports.py`, `src/worker.py`)**: `POST /api/v1/exports` supports `Idempotency-Key`, checks quotas and grants upfront, persists a `queued` job in the shared store (`StateStore`), and returns `202 Accepted`. Independent `worker` pods claim jobs, stream chunks within `max_export_rows`/`max_export_bytes`/`export_job_timeout_seconds`, and write short-lived artifacts (`EXPORT_ARTIFACT_TTL_SECONDS`).
3. **Re-Authorization on Poll & Download**: Every `GET /api/v1/exports/{job_id}` and `/download` re-verifies caller ownership (`job.caller_oid == caller.oid`), dataset approval, and live UC `SELECT` grants, returning `403` immediately if access was revoked after job creation.

## Consequences
- Horizontal scaling of `api` and `worker` pods is completely independent.
- Grant revocations take effect immediately even for completed export artifacts.
