"""HTTP client for FMC: fixed base URL, TLS verification, rate/concurrency
limits, bounded retries, response-size limits, pagination and error mapping.

Retry policy
------------
* HTTP 401: the token is invalidated and the request repeated once with a fresh
  token (FMC rejected it before processing, so this is safe for writes too).
* HTTP 429: backoff (honouring ``Retry-After``) within a configured attempt count
  and total wait budget, for every method (the request was rejected unprocessed).
* Connection failures, timeouts, dropped connections and 502/503/504 are retried
  only for GET. For writes they are returned as errors; timeouts and dropped
  connections are flagged ``outcome_uncertain`` and never retried.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import ssl
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from .auth import Domain, TokenManager
from .catalog import Catalog, PreparedRequest
from .config import Settings
from .errors import (
    AuthenticationError,
    ConnectionFailed,
    FMCError,
    RateLimited,
    ResponseTooLarge,
    ServerError,
    TimeoutError_,
    TLSError,
    UnexpectedResponse,
    ValidationError,
    VersionMismatch,
    error_for_status,
)
from .ratelimit import TokenBucket, backoff_delay, parse_retry_after

log = logging.getLogger(__name__)

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_TRANSIENT_STATUS = {502, 503, 504}
USER_AGENT = "fmc-mcp-server/0.1"


@dataclass
class APIResult:
    status: int
    data: Any
    content_type: str | None = None


def build_ssl_context(ca_cert: str | None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=ca_cert) if ca_cert else ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


class FMCClient:
    def __init__(
        self,
        settings: Settings,
        catalog: Catalog,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.settings = settings
        self.catalog = catalog
        self._sleep = sleep
        h = settings.http
        kwargs: dict[str, Any] = {}
        if transport is not None:
            kwargs["transport"] = transport
        else:
            kwargs["verify"] = build_ssl_context(settings.fmc.ca_cert)
            kwargs["limits"] = httpx.Limits(max_connections=h.max_concurrency, max_keepalive_connections=h.max_concurrency)
        self._http = httpx.AsyncClient(
            base_url=settings.fmc.base_url,
            timeout=httpx.Timeout(
                connect=h.connect_timeout, read=h.read_timeout, write=h.write_timeout, pool=h.pool_timeout
            ),
            follow_redirects=False,  # the host is fixed; never follow a redirect elsewhere
            trust_env=False,  # ignore proxy/CA environment variables: config is authoritative
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            **kwargs,
        )
        self._semaphore = asyncio.Semaphore(h.max_concurrency)
        self._bucket = TokenBucket(h.requests_per_minute, clock=clock, sleep=sleep)
        self.auth = TokenManager(settings.fmc, settings.auth, self._send_auth, clock=clock)
        self._version_lock = asyncio.Lock()
        self.server_version: str | None = None
        self._version_checked = False
        self.stats = {"requests": 0, "rate_limited": 0, "retries": 0}

    async def aclose(self) -> None:
        await self._http.aclose()

    # ------------------------------------------------------------------ low level
    async def _send_once(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        form: dict[str, str] | None = None,
        files: dict[str, str] | None = None,
        auth: httpx.Auth | None = None,
    ) -> tuple[httpx.Response, bytes]:
        """One HTTP exchange under the concurrency and rate limits, size-capped."""
        limit = self.settings.http.max_response_bytes
        async with self._semaphore:
            await self._bucket.acquire()
            self.stats["requests"] += 1
            opened = []
            try:
                req_kwargs: dict[str, Any] = {"params": params, "headers": headers or {}}
                if json_body is not None:
                    req_kwargs["json"] = json_body
                if files:
                    file_objs = {}
                    for field_name, local in files.items():
                        fh = open(local, "rb")  # noqa: SIM115 - closed in finally
                        opened.append(fh)
                        file_objs[field_name] = (Path(local).name, fh, "application/octet-stream")
                    req_kwargs["files"] = file_objs
                    req_kwargs["data"] = form or {}
                elif form is not None:
                    req_kwargs["files"] = {k: (None, v) for k, v in form.items()}  # multipart without a file
                if auth is not None:
                    req_kwargs["auth"] = auth
                async with self._http.stream(method, path, **req_kwargs) as resp:
                    declared = resp.headers.get("Content-Length")
                    if declared and declared.isdigit() and int(declared) > limit:
                        raise ResponseTooLarge(
                            f"Response of {declared} bytes exceeds http.max_response_bytes ({limit})",
                            status=resp.status_code,
                            details={"hint": "Use a smaller page size or a filter."},
                        )
                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in resp.aiter_bytes():
                        total += len(chunk)
                        if total > limit:
                            raise ResponseTooLarge(
                                f"Response exceeded http.max_response_bytes ({limit})",
                                status=resp.status_code,
                                details={"hint": "Use a smaller page size or a filter."},
                            )
                        chunks.append(chunk)
                    return resp, b"".join(chunks)
            finally:
                for fh in opened:
                    fh.close()

    async def _with_429_backoff(self, send: Callable[[], Awaitable[tuple[httpx.Response, bytes]]], op_id: str | None):
        """Run ``send``; on 429 wait and retry within the configured budget."""
        h = self.settings.http
        waited = 0.0
        attempt = 0
        while True:
            resp, body = await send()
            if resp.status_code != 429:
                return resp, body
            self.stats["rate_limited"] += 1
            retry_after = parse_retry_after(resp.headers.get("Retry-After"))
            if attempt >= h.max_rate_limit_retries:
                raise RateLimited(
                    "FMC rate limit (HTTP 429) persisted after the configured retries",
                    status=429,
                    operation_id=op_id,
                    details={"retry_after_seconds": retry_after, "attempts": attempt + 1},
                )
            delay = backoff_delay(attempt, cap=h.max_backoff_seconds, retry_after=retry_after)
            if retry_after is not None and retry_after > h.max_backoff_seconds:
                raise RateLimited(
                    "FMC asked to wait longer than http.max_backoff_seconds",
                    status=429,
                    operation_id=op_id,
                    details={"retry_after_seconds": retry_after},
                )
            if waited + delay > h.max_total_backoff_seconds:
                raise RateLimited(
                    "Waiting for the FMC rate limit would exceed http.max_total_backoff_seconds",
                    status=429,
                    operation_id=op_id,
                    details={"retry_after_seconds": retry_after, "waited_seconds": round(waited, 1)},
                )
            log.warning("FMC rate limited (429); backing off %.1fs (attempt %d)", delay, attempt + 1)
            await self._sleep(delay)
            waited += delay
            attempt += 1

    async def _send_auth(
        self, method: str, path: str, headers: dict[str, str], auth: httpx.Auth | None
    ) -> httpx.Response:
        async def send():
            return await self._send_once(method, path, headers=headers, auth=auth)

        try:
            resp, body = await self._with_429_backoff(send, None)
        except httpx.TimeoutException:
            raise TimeoutError_("Timed out contacting FMC for authentication", retryable=True) from None
        except httpx.TransportError as e:
            raise _transport_error(e, None) from None
        return httpx.Response(resp.status_code, headers=resp.headers, content=body)

    # ------------------------------------------------------------------ requests
    async def execute(self, prepared: PreparedRequest) -> APIResult:
        """Send a validated request with auth, retries and error mapping."""
        await self.ensure_version()
        return await self._execute(prepared)

    async def _execute(self, prepared: PreparedRequest) -> APIResult:
        op = prepared.operation
        method = prepared.method
        is_read = method == "GET"
        h = self.settings.http
        transient_attempt = 0
        reauthed = False

        while True:
            token = await self.auth.get_token()
            headers = {**prepared.headers, "X-auth-access-token": token}
            if prepared.json_body is not None:
                headers["Content-Type"] = "application/json"

            async def send(headers=headers):
                return await self._send_once(
                    method,
                    prepared.path,
                    params=prepared.query,
                    headers=headers,
                    json_body=prepared.json_body,
                    form=prepared.form_fields,
                    files=prepared.file_fields,
                )

            try:
                resp, body = await self._with_429_backoff(send, op.operation_id)
            except httpx.ConnectError as e:
                err = _transport_error(e, op.operation_id)
                if is_read and not isinstance(err, TLSError) and transient_attempt < h.read_retries:
                    transient_attempt = await self._transient_wait(transient_attempt, "connection error")
                    continue
                raise err from None
            except (httpx.ConnectTimeout, httpx.PoolTimeout):
                # The request was never sent.
                if is_read and transient_attempt < h.read_retries:
                    transient_attempt = await self._transient_wait(transient_attempt, "connect timeout")
                    continue
                raise TimeoutError_(
                    "Timed out connecting to FMC; the request was not sent",
                    operation_id=op.operation_id,
                    retryable=True,
                ) from None
            except (httpx.ReadTimeout, httpx.WriteTimeout):
                if is_read and transient_attempt < h.read_retries:
                    transient_attempt = await self._transient_wait(transient_attempt, "read timeout")
                    continue
                raise TimeoutError_(
                    "Timed out waiting for FMC to respond",
                    operation_id=op.operation_id,
                    retryable=is_read,
                    outcome_uncertain=not is_read,
                ) from None
            except httpx.TransportError as e:  # dropped connection, protocol error, ...
                if is_read and transient_attempt < h.read_retries:
                    transient_attempt = await self._transient_wait(transient_attempt, type(e).__name__)
                    continue
                err = _transport_error(e, op.operation_id)
                if not is_read:
                    err.outcome_uncertain = True
                    err.retryable = False
                raise err from None

            status = resp.status_code
            if status == 401 and not reauthed:
                await self.auth.invalidate(token)
                reauthed = True
                continue
            if status in _TRANSIENT_STATUS and is_read and transient_attempt < h.read_retries:
                transient_attempt = await self._transient_wait(transient_attempt, f"HTTP {status}")
                continue
            return self._interpret(resp, body, prepared)

    async def _transient_wait(self, attempt: int, why: str) -> int:
        delay = backoff_delay(attempt, base=1.0, cap=self.settings.http.max_backoff_seconds)
        log.info("Transient failure on read (%s); retrying in %.1fs", why, delay)
        self.stats["retries"] += 1
        await self._sleep(delay)
        return attempt + 1

    def _interpret(self, resp: httpx.Response, body: bytes, prepared: PreparedRequest) -> APIResult:
        status = resp.status_code
        ctype = (resp.headers.get("Content-Type") or "").split(";")[0].strip().lower() or None
        op_id = prepared.operation.operation_id
        if 300 <= status < 400:
            raise UnexpectedResponse(
                f"FMC answered with a redirect (HTTP {status}); redirects are not followed",
                status=status,
                operation_id=op_id,
            )
        payload: Any = None
        if body:
            if ctype is None or ctype.endswith("json"):
                try:
                    payload = json.loads(body)
                except ValueError:
                    payload = None if status >= 400 else _non_json(body, ctype)
            else:
                payload = self._binary_or_text(body, ctype, op_id) if status < 400 else None
        if status >= 400:
            err = error_for_status(status, payload, operation_id=op_id, method=prepared.method)
            if status == 401:
                err = AuthenticationError(
                    "FMC rejected the request as unauthenticated even after re-authenticating",
                    status=401,
                    operation_id=op_id,
                    details=err.details,
                )
            raise err
        return APIResult(status=status, data=payload, content_type=ctype)

    def _binary_or_text(self, body: bytes, ctype: str | None, op_id: str) -> Any:
        if ctype and (ctype.startswith("text/") or ctype in ("application/xml",)):
            return _non_json(body, ctype)
        out: dict[str, Any] = {"content_type": ctype, "size_bytes": len(body)}
        ddir = self.settings.permissions.download_dir
        if ddir:
            ext = {"application/zip": ".zip", "application/gzip": ".gz", "application/x-gzip": ".gz"}.get(ctype or "", ".bin")
            target = Path(ddir) / f"{op_id}-{time.strftime('%Y%m%d-%H%M%S')}{ext}"
            target.write_bytes(body)
            out["saved_to"] = str(target)
        else:
            out["note"] = "Binary content not returned; set permissions.download_dir to save downloads."
        return out

    # ------------------------------------------------------------------ pagination
    async def execute_paginated(
        self, prepared: PreparedRequest, *, fetch_all: bool, max_items: int | None
    ) -> dict[str, Any]:
        pg = self.settings.pagination
        cap = min(max_items or pg.max_items, pg.max_items)
        try:
            page_size = int(prepared.query.get("limit", pg.default_page_size))
            start = int(prepared.query.get("offset", 0))
        except ValueError:
            raise ValidationError("limit and offset must be integers", operation_id=prepared.operation.operation_id) from None
        if page_size < 1 or start < 0:
            raise ValidationError("limit must be >= 1 and offset >= 0", operation_id=prepared.operation.operation_id)
        page_size = min(page_size, pg.max_page_size, cap)

        items: list[Any] = []
        offset = start
        total: int | None = None
        pages = 0
        complete = False
        while True:
            prepared.query["offset"] = str(offset)
            prepared.query["limit"] = str(min(page_size, cap - len(items)))
            result = await self.execute(prepared)
            pages += 1
            data = result.data if isinstance(result.data, dict) else {}
            page_items = data.get("items") or []
            paging = data.get("paging") or {}
            if isinstance(paging.get("count"), int):
                total = paging["count"]
            items.extend(page_items)
            offset += len(page_items)
            has_next = bool(paging.get("next")) or (total is not None and offset < total)
            if not page_items or not has_next:
                complete = True
                break
            if not fetch_all or len(items) >= cap or pages >= pg.max_pages:
                break
        out: dict[str, Any] = {
            "items": items,
            "paging": {
                "offset": start,
                "returned": len(items),
                "total": total,
                "pages_fetched": pages,
                "complete": complete,
            },
        }
        if not complete:
            out["paging"]["next_offset"] = offset
            if fetch_all:
                out["paging"]["stopped_because"] = (
                    "max_items" if len(items) >= cap else "max_pages"
                )
        return out

    # ------------------------------------------------------------------ domains/version
    def resolve_domain(self, value: str | None) -> str:
        """Map a domain name or UUID to a UUID the authenticated user can access."""
        doms: list[Domain] = self.auth.domains
        wanted = value or self.settings.fmc.domain
        if not wanted:
            if self.auth.default_domain_uuid:
                return self.auth.default_domain_uuid
            raise ValidationError("No domain known; pass domainUUID")
        for d in doms:
            if wanted == d.uuid or wanted.lower() == d.name.lower():
                return d.uuid
        if not doms and _UUID_RE.fullmatch(wanted):
            return wanted
        raise ValidationError(
            "Domain is not one the authenticated user can access",
            details={"available_domains": [{"name": d.name, "uuid": d.uuid} for d in doms]},
        )

    async def ensure_version(self) -> None:
        mode = self.settings.fmc.version_check
        if mode == "off" or self._version_checked:
            return
        async with self._version_lock:  # other callers wait for the check to finish
            if self._version_checked:
                return
            op = self.catalog.get("getAllServerVersion")
            prepared = self.catalog.prepare(op, path_params={}, query_params={}, header_params=None, body=None)
            result = await self._execute(prepared)
            version = _extract_version(result.data)
            self.server_version = version
            expected = self.settings.fmc.expected_version
            if version is None or not (version == expected or version.startswith(expected + ".")):
                msg = (
                    f"FMC reports version {version or 'unknown'}, but this server's API catalog is for "
                    f"7.6.5 (expected prefix {expected})"
                )
                if mode == "enforce":
                    raise VersionMismatch(msg + "; refusing to send requests (fmc.version_check = enforce)")
                log.warning(msg)
            self._version_checked = True


def _extract_version(data: Any) -> str | None:
    items = data.get("items") if isinstance(data, dict) else None
    for item in items or ([data] if isinstance(data, dict) else []):
        if isinstance(item, dict):
            raw = item.get("serverVersion") or item.get("serverversion")
            if raw:
                m = re.match(r"\s*(\d+(?:\.\d+)*)", str(raw))
                if m:
                    return m.group(1)
    return None


def _non_json(body: bytes, ctype: str | None) -> dict[str, Any]:
    text = body.decode("utf-8", errors="replace")
    return {"content_type": ctype, "text": text}


def _transport_error(e: Exception, op_id: str | None) -> FMCError:
    text = str(e)
    if isinstance(e, httpx.ConnectError) and ("CERTIFICATE_VERIFY_FAILED" in text or "SSL" in text.upper()):
        return TLSError(
            "TLS verification of the FMC certificate failed. Set fmc.ca_cert to the CA that issued it.",
            operation_id=op_id,
        )
    if isinstance(e, httpx.ConnectError):
        return ConnectionFailed("Could not connect to FMC; the request was not sent", operation_id=op_id, retryable=True)
    return ConnectionFailed(f"Connection to FMC failed ({type(e).__name__})", operation_id=op_id)


__all__ = ["APIResult", "FMCClient", "ServerError"]
