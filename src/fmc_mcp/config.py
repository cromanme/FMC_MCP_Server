"""Configuration: a local TOML file plus environment-variable overrides.

Resolution order for each setting: environment variable > TOML file > default.
The FMC address is fixed here and nowhere else; tools cannot change it.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

from .errors import ConfigError

log = logging.getLogger(__name__)

ENV_CONFIG_PATH = "FMC_MCP_CONFIG"
_HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


@dataclass(frozen=True)
class FMCSettings:
    host: str
    username: str
    password: str = field(repr=False)
    port: int = 443
    ca_cert: str | None = None
    domain: str | None = None
    version_check: str = "enforce"  # enforce | warn | off
    expected_version: str = "7.6"   # major.minor prefix that must match

    @property
    def base_url(self) -> str:
        h = f"[{self.host}]" if ":" in self.host else self.host
        return f"https://{h}" if self.port == 443 else f"https://{h}:{self.port}"


@dataclass(frozen=True)
class HTTPSettings:
    connect_timeout: float = 10.0
    read_timeout: float = 60.0
    write_timeout: float = 60.0
    pool_timeout: float = 10.0
    max_response_bytes: int = 10_000_000
    max_concurrency: int = 4
    requests_per_minute: int = 100
    max_rate_limit_retries: int = 3
    max_backoff_seconds: float = 30.0
    max_total_backoff_seconds: float = 90.0
    read_retries: int = 2


@dataclass(frozen=True)
class AuthSettings:
    token_lifetime_seconds: int = 1800
    refresh_margin_seconds: int = 300
    max_refreshes: int = 3


@dataclass(frozen=True)
class PaginationSettings:
    default_page_size: int = 100
    max_page_size: int = 1000
    max_items: int = 2000
    max_pages: int = 50


@dataclass(frozen=True)
class PermissionSettings:
    allow_writes: bool = False
    allow_deployments: bool = False
    write_allowlist: tuple[str, ...] = ()
    deny_operations: tuple[str, ...] = ()
    upload_dir: str | None = None
    max_upload_bytes: int = 50_000_000
    download_dir: str | None = None


@dataclass(frozen=True)
class Settings:
    fmc: FMCSettings
    http: HTTPSettings = field(default_factory=HTTPSettings)
    auth: AuthSettings = field(default_factory=AuthSettings)
    pagination: PaginationSettings = field(default_factory=PaginationSettings)
    permissions: PermissionSettings = field(default_factory=PermissionSettings)
    max_output_bytes: int = 200_000
    log_level: str = "INFO"


def _parse_host(raw: str) -> tuple[str, int]:
    """Accept ``host``, ``host:port`` or ``https://host[:port]``; reject anything else."""
    raw = raw.strip()
    if raw.lower().startswith("https://"):
        raw = raw[8:]
    elif "://" in raw:
        raise ConfigError("fmc.host must use https (or be a bare hostname)")
    raw = raw.rstrip("/")
    if "/" in raw or "?" in raw or "#" in raw or "@" in raw:
        raise ConfigError("fmc.host must be a hostname or IP address, without path, query or userinfo")
    port = 443
    host = raw
    if raw.startswith("["):
        m = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::(\d+))?", raw)
        if not m:
            raise ConfigError("fmc.host: invalid bracketed IPv6 address")
        host, port = m.group(1), int(m.group(2) or 443)
    elif raw.count(":") == 1:
        host, p = raw.split(":")
        if not p.isdigit():
            raise ConfigError("fmc.host: invalid port")
        port = int(p)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _HOST_RE.fullmatch(host):
            raise ConfigError("fmc.host is not a valid hostname or IP address") from None
    if not 0 < port < 65536:
        raise ConfigError("fmc.host: port out of range")
    return host, port


def _bool(v: Any, name: str) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.strip().lower() in ("1", "true", "yes", "on"):
        return True
    if isinstance(v, str) and v.strip().lower() in ("0", "false", "no", "off", ""):
        return False
    raise ConfigError(f"{name} must be a boolean")


def _num(v: Any, name: str, typ: type, lo: float, hi: float) -> Any:
    try:
        n = typ(v)
    except (TypeError, ValueError):
        raise ConfigError(f"{name} must be a number") from None
    if not lo <= n <= hi:
        raise ConfigError(f"{name} must be between {lo} and {hi}")
    return n


def _check_file_permissions(path: Path) -> None:
    if os.name != "posix":
        return
    mode = path.stat().st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        log.warning("Config file %s is readable by group/others; restrict it with chmod 600", path)


def load_settings(path: str | os.PathLike[str] | None = None, env: dict[str, str] | None = None) -> Settings:
    env = dict(os.environ if env is None else env)
    data: dict[str, Any] = {}
    cfg_path = path or env.get(ENV_CONFIG_PATH)
    if cfg_path:
        p = Path(cfg_path).expanduser()
        if not p.is_file():
            raise ConfigError(f"Config file not found: {p}")
        _check_file_permissions(p)
        with p.open("rb") as fh:
            try:
                data = tomllib.load(fh)
            except tomllib.TOMLDecodeError as e:
                raise ConfigError(f"Invalid TOML in config file: {e}") from None

    fmc = dict(data.get("fmc", {}))
    for key, var in (
        ("host", "FMC_HOST"),
        ("username", "FMC_USERNAME"),
        ("password", "FMC_PASSWORD"),
        ("ca_cert", "FMC_CA_CERT"),
        ("domain", "FMC_DOMAIN"),
    ):
        if env.get(var):
            fmc[key] = env[var]
    for req in ("host", "username", "password"):
        if not fmc.get(req):
            raise ConfigError(f"Missing required setting fmc.{req} (or env FMC_{req.upper()})")
    if "verify_tls" in fmc:
        raise ConfigError("TLS verification cannot be disabled; set fmc.ca_cert to trust a private CA")

    host, port = _parse_host(str(fmc["host"]))
    ca_cert = fmc.get("ca_cert") or None
    if ca_cert:
        ca_path = Path(ca_cert).expanduser()
        if not ca_path.is_file():
            raise ConfigError(f"fmc.ca_cert not found: {ca_path}")
        ca_cert = str(ca_path)
    version_check = str(fmc.get("version_check", "enforce")).lower()
    if version_check not in ("enforce", "warn", "off"):
        raise ConfigError("fmc.version_check must be one of: enforce, warn, off")

    fmc_settings = FMCSettings(
        host=host,
        port=port,
        username=str(fmc["username"]),
        password=str(fmc["password"]),
        ca_cert=ca_cert,
        domain=(str(fmc["domain"]) if fmc.get("domain") else None),
        version_check=version_check,
        expected_version=str(fmc.get("expected_version", "7.6")),
    )

    h = data.get("http", {})
    http = HTTPSettings(
        connect_timeout=_num(h.get("connect_timeout", 10), "http.connect_timeout", float, 1, 120),
        read_timeout=_num(h.get("read_timeout", 60), "http.read_timeout", float, 1, 600),
        write_timeout=_num(h.get("write_timeout", 60), "http.write_timeout", float, 1, 600),
        pool_timeout=_num(h.get("pool_timeout", 10), "http.pool_timeout", float, 1, 120),
        max_response_bytes=_num(h.get("max_response_bytes", 10_000_000), "http.max_response_bytes", int, 1024, 500_000_000),
        max_concurrency=_num(h.get("max_concurrency", 4), "http.max_concurrency", int, 1, 10),
        requests_per_minute=_num(h.get("requests_per_minute", 100), "http.requests_per_minute", int, 1, 120),
        max_rate_limit_retries=_num(h.get("max_rate_limit_retries", 3), "http.max_rate_limit_retries", int, 0, 10),
        max_backoff_seconds=_num(h.get("max_backoff_seconds", 30), "http.max_backoff_seconds", float, 0, 300),
        max_total_backoff_seconds=_num(h.get("max_total_backoff_seconds", 90), "http.max_total_backoff_seconds", float, 0, 900),
        read_retries=_num(h.get("read_retries", 2), "http.read_retries", int, 0, 5),
    )

    a = data.get("auth", {})
    auth = AuthSettings(
        token_lifetime_seconds=_num(a.get("token_lifetime_seconds", 1800), "auth.token_lifetime_seconds", int, 60, 86400),
        refresh_margin_seconds=_num(a.get("refresh_margin_seconds", 300), "auth.refresh_margin_seconds", int, 0, 1800),
        max_refreshes=_num(a.get("max_refreshes", 3), "auth.max_refreshes", int, 0, 3),
    )
    if auth.refresh_margin_seconds >= auth.token_lifetime_seconds:
        raise ConfigError("auth.refresh_margin_seconds must be smaller than auth.token_lifetime_seconds")

    pg = data.get("pagination", {})
    pagination = PaginationSettings(
        default_page_size=_num(pg.get("default_page_size", 100), "pagination.default_page_size", int, 1, 1000),
        max_page_size=_num(pg.get("max_page_size", 1000), "pagination.max_page_size", int, 1, 1000),
        max_items=_num(pg.get("max_items", 2000), "pagination.max_items", int, 1, 100_000),
        max_pages=_num(pg.get("max_pages", 50), "pagination.max_pages", int, 1, 1000),
    )

    pm = data.get("permissions", {})
    env_writes = env.get("FMC_MCP_ALLOW_WRITES")
    env_deploy = env.get("FMC_MCP_ALLOW_DEPLOYMENTS")

    def _dir(v: Any, name: str) -> str | None:
        if not v:
            return None
        d = Path(str(v)).expanduser().resolve()
        if not d.is_dir():
            raise ConfigError(f"{name} is not an existing directory: {d}")
        return str(d)

    def _ids(v: Any, name: str) -> tuple[str, ...]:
        if v is None:
            return ()
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            raise ConfigError(f"{name} must be a list of operation IDs")
        return tuple(v)

    permissions = PermissionSettings(
        allow_writes=_bool(env_writes if env_writes is not None else pm.get("allow_writes", False), "permissions.allow_writes"),
        allow_deployments=_bool(
            env_deploy if env_deploy is not None else pm.get("allow_deployments", False), "permissions.allow_deployments"
        ),
        write_allowlist=_ids(pm.get("write_allowlist"), "permissions.write_allowlist"),
        deny_operations=_ids(pm.get("deny_operations"), "permissions.deny_operations"),
        upload_dir=_dir(pm.get("upload_dir"), "permissions.upload_dir"),
        max_upload_bytes=_num(pm.get("max_upload_bytes", 50_000_000), "permissions.max_upload_bytes", int, 1, 2_000_000_000),
        download_dir=_dir(pm.get("download_dir"), "permissions.download_dir"),
    )

    out = data.get("output", {})
    lg = data.get("logging", {})
    level = str(env.get("FMC_MCP_LOG_LEVEL") or lg.get("level", "INFO")).upper()
    if level not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
        raise ConfigError("logging.level is invalid")
    return Settings(
        fmc=fmc_settings,
        http=http,
        auth=auth,
        pagination=pagination,
        permissions=permissions,
        max_output_bytes=_num(out.get("max_output_bytes", 200_000), "output.max_output_bytes", int, 10_000, 20_000_000),
        log_level=level,
    )
