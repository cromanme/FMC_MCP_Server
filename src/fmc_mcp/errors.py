"""Structured error types.

Every failure surfaced to an MCP client is an :class:`FMCError` rendered with
:meth:`FMCError.to_dict`. Messages never contain credentials or tokens: the
client builds them from fixed text plus FMC's own error descriptions, and the
logging layer scrubs known secrets as a second line of defence.
"""

from __future__ import annotations

from typing import Any


class FMCError(Exception):
    """Base error with a stable machine-readable ``kind``."""

    kind = "fmc_error"
    retryable = False

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        operation_id: str | None = None,
        details: dict[str, Any] | None = None,
        retryable: bool | None = None,
        outcome_uncertain: bool = False,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.operation_id = operation_id
        self.details = details or {}
        if retryable is not None:
            self.retryable = retryable
        self.outcome_uncertain = outcome_uncertain

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"kind": self.kind, "message": self.message, "retryable": self.retryable}
        if self.status is not None:
            out["http_status"] = self.status
        if self.operation_id:
            out["operation_id"] = self.operation_id
        if self.outcome_uncertain:
            out["outcome_uncertain"] = True
            out["advice"] = (
                "The request may or may not have been applied on the FMC. It was NOT retried. "
                "Read the affected objects to verify state before trying again."
            )
        if self.details:
            out["details"] = self.details
        return {"error": out}


class ConfigError(FMCError):
    kind = "config_error"


class ValidationError(FMCError):
    """The request does not match the API catalog. Nothing was sent."""

    kind = "validation_error"


class OperationNotAllowed(FMCError):
    """Blocked by server policy (read-only mode, deny list, wrong tool)."""

    kind = "operation_not_allowed"


class AuthenticationError(FMCError):
    kind = "authentication_error"


class PermissionDenied(FMCError):
    kind = "permission_denied"


class NotFound(FMCError):
    kind = "not_found"


class Conflict(FMCError):
    kind = "conflict"


class BadRequest(FMCError):
    kind = "bad_request"


class RateLimited(FMCError):
    kind = "rate_limited"
    retryable = True


class ServerError(FMCError):
    kind = "server_error"


class TimeoutError_(FMCError):  # noqa: N801 - avoid shadowing builtin
    kind = "timeout"


class ConnectionFailed(FMCError):
    kind = "connection_error"


class TLSError(FMCError):
    kind = "tls_error"


class ResponseTooLarge(FMCError):
    kind = "response_too_large"


class VersionMismatch(FMCError):
    kind = "version_mismatch"


class UnexpectedResponse(FMCError):
    kind = "unexpected_response"


def fmc_messages(payload: Any) -> list[str]:
    """Extract human-readable descriptions from an FMC ``ErrorResponse`` body."""
    msgs: list[str] = []
    if isinstance(payload, dict):
        err = payload.get("error", payload)
        if isinstance(err, dict):
            for m in err.get("messages") or []:
                if isinstance(m, dict):
                    desc = m.get("description") or m.get("message")
                    if desc:
                        msgs.append(str(desc)[:2000])
    return msgs[:20]


_STATUS_MAP: dict[int, type[FMCError]] = {
    400: BadRequest,
    401: AuthenticationError,
    403: PermissionDenied,
    404: NotFound,
    405: BadRequest,
    406: BadRequest,
    409: Conflict,
    415: BadRequest,
    422: BadRequest,
    429: RateLimited,
}


def error_for_status(
    status: int,
    payload: Any,
    *,
    operation_id: str | None,
    method: str,
) -> FMCError:
    """Map an HTTP error status (and FMC error body) to a structured error."""
    msgs = fmc_messages(payload)
    details: dict[str, Any] = {}
    if msgs:
        details["fmc_messages"] = msgs
    if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
        cat = payload["error"].get("category")
        if cat:
            details["fmc_category"] = cat
    if status >= 500:
        # A 5xx on a mutating request may have been partially applied.
        return ServerError(
            f"FMC returned HTTP {status}",
            status=status,
            operation_id=operation_id,
            details=details,
            retryable=method == "GET",
            outcome_uncertain=method != "GET",
        )
    cls = _STATUS_MAP.get(status, UnexpectedResponse)
    text = msgs[0] if msgs else f"FMC returned HTTP {status}"
    return cls(text, status=status, operation_id=operation_id, details=details)
