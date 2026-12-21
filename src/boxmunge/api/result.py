# SPDX-License-Identifier: Apache-2.0
"""What an action call returns: ActionResult on success, ActionError otherwise.

ErrorCode and HTTP_STATUS are the error-code table of the plugin contract
(docs/PLUGIN_API.md). Every error carries a code, a message that says what
to do next, and optional details.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any


class ErrorCode(Enum):
    APP_TIMEOUT = "app_timeout"
    APP_UNREACHABLE = "app_unreachable"
    APP_TOO_LARGE = "app_too_large"
    APP_BAD_RESPONSE = "app_bad_response"
    APP_REJECTED = "app_rejected"
    APP_NOT_DECLARED = "app_not_declared"
    INVALID_PARAMS = "invalid_params"
    NOT_FOUND = "not_found"
    FORBIDDEN = "forbidden"
    APPROVAL_REQUIRED = "approval_required"
    APPROVAL_INVALID = "approval_invalid"
    BUSY = "busy"
    CONFLICT = "conflict"
    STALE_APPROVAL = "stale_approval"
    GOVERNED_CHANGE = "governed_change"
    FAILED = "failed"
    UNAVAILABLE = "unavailable"


HTTP_STATUS: dict[ErrorCode, int] = {
    ErrorCode.APP_TIMEOUT: 504,
    ErrorCode.APP_UNREACHABLE: 503,
    ErrorCode.APP_TOO_LARGE: 502,
    ErrorCode.APP_BAD_RESPONSE: 502,
    ErrorCode.APP_REJECTED: 502,
    ErrorCode.APP_NOT_DECLARED: 404,
    ErrorCode.INVALID_PARAMS: 422,
    ErrorCode.NOT_FOUND: 404,
    ErrorCode.FORBIDDEN: 403,
    ErrorCode.APPROVAL_REQUIRED: 401,
    ErrorCode.APPROVAL_INVALID: 401,
    ErrorCode.BUSY: 409,
    ErrorCode.CONFLICT: 409,
    ErrorCode.STALE_APPROVAL: 409,
    ErrorCode.GOVERNED_CHANGE: 403,
    ErrorCode.FAILED: 500,
    ErrorCode.UNAVAILABLE: 503,
}


class ActionError(Exception):
    """An action call that was refused, or ran and failed."""

    def __init__(self, code: ErrorCode, message: str,
                 details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details

    @property
    def http_status(self) -> int:
        return HTTP_STATUS[self.code]

    def to_dict(self) -> dict[str, Any]:
        body: dict[str, Any] = {"code": self.code.value, "message": self.message}
        if self.details is not None:
            body["details"] = self.details
        return body


@dataclass(frozen=True)
class ActionResult:
    """A successful call: the action's name and its typed result. For a job
    action (job=True) data is the queued job record, not the action's result."""

    action: str
    data: dict[str, Any]
    job: bool = False


class AppError(ActionError):
    """A relay failure with enough context for a plugin to display it."""

    def __init__(self, code, project, endpoint, message):
        super().__init__(code, message)
        self.project, self.endpoint = project, endpoint

    def to_dict(self):
        return {**super().to_dict(), "project": self.project, "endpoint": self.endpoint}


def remote_error(error, default):
    """Retain relay context across the private host API boundary."""
    try:
        code = ErrorCode(error.get("code"))
    except ValueError:
        code = ErrorCode.FAILED
    message = error.get("message", default)
    details = error.get("details") if isinstance(error.get("details"), dict) else None
    if all(isinstance(error.get(k), str) for k in ("project", "endpoint")) and (
            code.value.startswith("app_") or code is ErrorCode.CONFLICT):
        relayed = AppError(code, error["project"], error["endpoint"], message)
        relayed.details = details
        return relayed
    return ActionError(code, message)
