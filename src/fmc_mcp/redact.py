"""Secret redaction for logs and any text leaving the process.

Secrets (password, access/refresh tokens) are registered at runtime and replaced
with ``***`` wherever they appear. Log output goes to stderr only: stdout carries
the MCP stdio protocol.
"""

from __future__ import annotations

import logging
import re
import sys
import threading

_lock = threading.Lock()
_secrets: set[str] = set()

# Header-style leaks, in case a library ever logs raw headers.
_HEADER_RE = re.compile(r"(?i)(x-auth-(?:access|refresh)-token|authorization)(\"?\s*[:=]\s*\"?)([^\s\",']+)")


def register_secret(value: str | None) -> None:
    if value and len(value) >= 4:
        with _lock:
            _secrets.add(value)


def forget_secret(value: str | None) -> None:
    if value:
        with _lock:
            _secrets.discard(value)


def redact(text: str) -> str:
    with _lock:
        secrets = sorted(_secrets, key=len, reverse=True)
    for s in secrets:
        if s in text:
            text = text.replace(s, "***")
    return _HEADER_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}***", text)


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:  # pragma: no cover - malformed log call
            return True
        record.msg = redact(msg)
        record.args = None
        return True


def configure_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    handler.addFilter(RedactingFilter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
    # httpx/httpcore log at INFO/DEBUG with request details; keep them quiet.
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
