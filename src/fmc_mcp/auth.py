"""FMC (on-premises) token authentication with serialized refresh.

Flow, per the FMC REST API Quick Start Guide:

* ``POST /api/fmc_platform/v1/auth/generatetoken`` with HTTP Basic credentials
  returns ``X-auth-access-token``, ``X-auth-refresh-token``, ``DOMAIN_UUID`` and
  ``DOMAINS`` headers. The access token is valid for 30 minutes.
* ``POST /api/fmc_platform/v1/auth/refreshtoken`` with both tokens returns a new
  pair. A token may be refreshed at most 3 times; after that a new token must
  be generated.

These two endpoints are not part of the OpenAPI catalog (they are the
authentication mechanism, not API operations) and are not reachable via tools.

Only one renewal runs at a time: concurrent callers wait on a lock and reuse
its result. Credentials and tokens are registered with the redaction layer and
never returned to callers.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import httpx

from .config import AuthSettings, FMCSettings
from .errors import AuthenticationError, FMCError, UnexpectedResponse, error_for_status
from .redact import forget_secret, register_secret

log = logging.getLogger(__name__)

GENERATE_PATH = "/api/fmc_platform/v1/auth/generatetoken"
REFRESH_PATH = "/api/fmc_platform/v1/auth/refreshtoken"

# send(method, path, headers, basic_auth) -> response. Supplied by the client so
# that auth traffic shares rate limiting, concurrency limits and 429 backoff.
Sender = Callable[[str, str, dict[str, str], "httpx.Auth | None"], Awaitable[httpx.Response]]


@dataclass
class _Token:
    access: str = field(repr=False)
    refresh: str = field(repr=False)
    obtained_at: float
    refresh_count: int = 0
    invalid: bool = False


@dataclass(frozen=True)
class Domain:
    name: str
    uuid: str


class TokenManager:
    def __init__(
        self,
        fmc: FMCSettings,
        settings: AuthSettings,
        send: Sender,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._fmc = fmc
        self._settings = settings
        self._send = send
        self._clock = clock
        self._lock = asyncio.Lock()
        self._token: _Token | None = None
        self.domains: list[Domain] = []
        self.default_domain_uuid: str | None = None
        self.generate_count = 0
        self.refresh_count = 0
        register_secret(fmc.password)

    # ------------------------------------------------------------------ public
    @property
    def authenticated(self) -> bool:
        return self._token is not None and not self._token.invalid

    async def get_token(self) -> str:
        tok = self._token
        if tok is not None and not self._needs_renewal(tok):
            return tok.access
        async with self._lock:
            tok = self._token  # another task may have renewed while we waited
            if tok is not None and not self._needs_renewal(tok):
                return tok.access
            await self._renew()
            assert self._token is not None
            return self._token.access

    async def invalidate(self, access_token: str) -> None:
        """Mark a token rejected by FMC (HTTP 401). No-op if already replaced."""
        async with self._lock:
            if self._token is not None and self._token.access == access_token:
                self._token.invalid = True

    # ------------------------------------------------------------------ internals
    def _needs_renewal(self, tok: _Token) -> bool:
        if tok.invalid:
            return True
        age = self._clock() - tok.obtained_at
        return age >= self._settings.token_lifetime_seconds - self._settings.refresh_margin_seconds

    def _expired(self, tok: _Token) -> bool:
        return self._clock() - tok.obtained_at >= self._settings.token_lifetime_seconds

    async def _renew(self) -> None:
        tok = self._token
        if tok is not None and tok.refresh_count < self._settings.max_refreshes and not self._expired(tok):
            try:
                await self._refresh(tok)
                return
            except FMCError as e:
                if e.kind == "rate_limited":
                    raise
                log.info("Token refresh failed (%s); generating a new token", e.kind)
        await self._generate()

    async def _generate(self) -> None:
        resp = await self._send("POST", GENERATE_PATH, {}, httpx.BasicAuth(self._fmc.username, self._fmc.password))
        if resp.status_code == 401:
            # Not retried: repeated failures could lock the account.
            raise AuthenticationError(
                "FMC rejected the configured credentials (HTTP 401). Check fmc.username/fmc.password.",
                status=401,
                retryable=False,
            )
        self._accept(resp, refresh_count=0)
        self.generate_count += 1
        log.info("Authenticated to FMC; %d domain(s) available", len(self.domains))

    async def _refresh(self, tok: _Token) -> None:
        resp = await self._send(
            "POST",
            REFRESH_PATH,
            {"X-auth-access-token": tok.access, "X-auth-refresh-token": tok.refresh},
            None,
        )
        self._accept(resp, refresh_count=tok.refresh_count + 1)
        self.refresh_count += 1
        log.info("Refreshed FMC access token (refresh %d of %d)", tok.refresh_count + 1, self._settings.max_refreshes)

    def _accept(self, resp: httpx.Response, *, refresh_count: int) -> None:
        if resp.status_code not in (200, 204):
            try:
                payload: Any = resp.json()
            except ValueError:
                payload = None
            err = error_for_status(resp.status_code, payload, operation_id=None, method="POST")
            if isinstance(err, AuthenticationError):
                err.message = "FMC rejected the token request"
            raise err
        access = resp.headers.get("X-auth-access-token")
        refresh = resp.headers.get("X-auth-refresh-token")
        if not access or not refresh:
            raise UnexpectedResponse("FMC token response did not include access/refresh tokens")
        old = self._token
        register_secret(access)
        register_secret(refresh)
        self._token = _Token(access=access, refresh=refresh, obtained_at=self._clock(), refresh_count=refresh_count)
        if old is not None:
            forget_secret(old.access)
            forget_secret(old.refresh)
        self.default_domain_uuid = resp.headers.get("DOMAIN_UUID") or self.default_domain_uuid
        raw_domains = resp.headers.get("DOMAINS")
        if raw_domains:
            try:
                parsed = json.loads(raw_domains)
                self.domains = [
                    Domain(name=str(d.get("name")), uuid=str(d.get("uuid")))
                    for d in parsed
                    if isinstance(d, dict) and d.get("uuid")
                ]
            except (ValueError, TypeError):
                log.warning("Could not parse DOMAINS header from FMC")
