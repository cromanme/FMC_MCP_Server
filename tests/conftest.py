"""Shared fixtures: a scripted mock FMC behind ``httpx.MockTransport``.

No test talks to a real FMC. The fake implements the token endpoints, the
server-version endpoint used by the version check, and per-test routes.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from dataclasses import replace
from typing import Any

import httpx
import pytest

from fmc_mcp.catalog import Catalog
from fmc_mcp.client import FMCClient
from fmc_mcp.config import FMCSettings, HTTPSettings, PermissionSettings, Settings
from fmc_mcp.server import FMCTools

USERNAME = "api-user"
PASSWORD = "S3cret-Passw0rd!"
GLOBAL = "e276abec-e0f2-11e3-8169-6d9ed49b625f"
CHILD = "11111111-2222-3333-4444-555555555555"


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


Handler = Callable[[httpx.Request], Any]


class FakeFMC:
    def __init__(self) -> None:
        self.version = "7.6.5 (build 100)"
        self.routes: dict[tuple[str, str], Handler] = {}
        self.requests: list[httpx.Request] = []
        self.generate_calls = 0
        self.refresh_calls = 0
        self.token_seq = 0
        self.valid_tokens: set[str] = set()
        self.refresh_tokens: dict[str, str] = {}
        self.reject_credentials = False
        self.refresh_fails = False
        self.auth_status_override: int | None = None

    # -- helpers --------------------------------------------------------------
    def route(self, method: str, path: str, handler: Handler | dict | list | None = None, status: int = 200):
        if handler is None or not callable(handler):
            payload = handler

            def handler(_req, payload=payload, status=status):
                return httpx.Response(status, json=payload) if payload is not None else httpx.Response(status)

        self.routes[(method.upper(), path)] = handler

    def calls(self, method: str, path: str) -> int:
        return sum(1 for r in self.requests if r.method == method and r.url.path == path)

    def _issue(self) -> httpx.Response:
        self.token_seq += 1
        access = f"access-token-{self.token_seq:04d}-abcdef"
        refresh = f"refresh-token-{self.token_seq:04d}-abcdef"
        self.valid_tokens.add(access)
        self.refresh_tokens[access] = refresh
        domains = [{"name": "Global", "uuid": GLOBAL}, {"name": "Global/Child", "uuid": CHILD}]
        return httpx.Response(
            204,
            headers={
                "X-auth-access-token": access,
                "X-auth-refresh-token": refresh,
                "DOMAIN_UUID": GLOBAL,
                "DOMAINS": json.dumps(domains),
            },
        )

    def revoke_all(self) -> None:
        self.valid_tokens.clear()

    # -- transport ------------------------------------------------------------
    async def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if path == "/api/fmc_platform/v1/auth/generatetoken" and request.method == "POST":
            self.generate_calls += 1
            if self.auth_status_override:
                return httpx.Response(self.auth_status_override, headers={"Retry-After": "1"})
            expected = "Basic " + base64.b64encode(f"{USERNAME}:{PASSWORD}".encode()).decode()
            if self.reject_credentials or request.headers.get("Authorization") != expected:
                return httpx.Response(401, json={"error": {"messages": [{"description": "Unauthorized"}]}})
            return self._issue()
        if path == "/api/fmc_platform/v1/auth/refreshtoken" and request.method == "POST":
            self.refresh_calls += 1
            access = request.headers.get("X-auth-access-token")
            refresh = request.headers.get("X-auth-refresh-token")
            if self.refresh_fails or self.refresh_tokens.get(access or "") != refresh:
                return httpx.Response(400, json={"error": {"messages": [{"description": "Invalid refresh token"}]}})
            self.valid_tokens.discard(access)
            return self._issue()

        if request.headers.get("X-auth-access-token") not in self.valid_tokens:
            return httpx.Response(401, json={"error": {"messages": [{"description": "Access token invalid."}]}})
        if path == "/api/fmc_platform/v1/info/serverversion" and request.method == "GET":
            return httpx.Response(200, json={"items": [{"serverVersion": self.version, "type": "ServerVersion"}]})
        handler = self.routes.get((request.method, path))
        if handler is None:
            return httpx.Response(404, json={"error": {"messages": [{"description": f"No route {path}"}]}})
        result = handler(request)
        if hasattr(result, "__await__"):
            result = await result
        return result


def make_settings(**overrides: Any) -> Settings:
    fmc = FMCSettings(host="fmc.test.invalid", username=USERNAME, password=PASSWORD)
    http = HTTPSettings(requests_per_minute=120, max_concurrency=4)
    perms = PermissionSettings()
    s = Settings(fmc=fmc, http=http, permissions=perms)
    for key, val in overrides.items():
        section, _, field_name = key.partition("__")
        if field_name:
            s = replace(s, **{section: replace(getattr(s, section), **{field_name: val})})
        else:
            s = replace(s, **{section: val})
    return s


@pytest.fixture(scope="session")
def catalog() -> Catalog:
    return Catalog.load_bundled()


@pytest.fixture
def fmc() -> FakeFMC:
    return FakeFMC()


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def make_client(catalog, fmc, clock):
    clients: list[FMCClient] = []

    def _make(settings: Settings | None = None, handler=None) -> FMCClient:
        c = FMCClient(
            settings or make_settings(),
            catalog,
            transport=httpx.MockTransport(handler or fmc.handle),
            sleep=clock.sleep,
            clock=clock,
        )
        clients.append(c)
        return c

    yield _make


@pytest.fixture
def make_tools(catalog, make_client):
    def _make(settings: Settings | None = None, handler=None) -> FMCTools:
        settings = settings or make_settings()
        return FMCTools(settings, catalog, make_client(settings, handler))

    return _make


HOSTS = "/api/fmc_config/v1/domain/{d}/object/hosts"


def hosts_path(domain: str = GLOBAL) -> str:
    return HOSTS.format(d=domain)
