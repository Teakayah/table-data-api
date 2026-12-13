"""Shared request helpers for management endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import Request, Response
from platform_core.admin import validate_target_environment
from platform_core.middleware import resolve_request_correlation_id


def _correlation_id(request: Request, response: Response) -> str:
    return resolve_request_correlation_id(request, response)


def _enforce_target_environment(
    request: Request,
    *,
    required: bool,
) -> str:
    settings = request.app.state.settings
    return validate_target_environment(
        request.headers.get("X-Target-Environment"),
        expected_env=settings.environment,
        required=required,
    )


def _run_idempotent(
    request: Request,
    response: Response,
    *,
    actor_oid: str,
    action: str,
    idempotency_key: str | None,
    payload: Any,
    operation: Any,
) -> Any:
    guard = request.app.state.store.idempotency_guard
    executed = False

    def _wrapped() -> tuple[int, Any]:
        nonlocal executed
        executed = True
        return operation()

    result = guard.execute(
        _wrapped,
        actor=actor_oid,
        action=action,
        idempotency_key=idempotency_key,
        payload=payload,
    )
    if idempotency_key and not executed:
        response.status_code = result["status_code"]
        response.headers["X-Idempotency-Replayed"] = "true"
    return result["body"]
