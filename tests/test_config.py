"""Configuration loading and validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from fmc_mcp.config import load_settings
from fmc_mcp.errors import ConfigError

ROOT = Path(__file__).resolve().parent.parent
ENV = {"FMC_HOST": "fmc.example.internal", "FMC_USERNAME": "u", "FMC_PASSWORD": "Sup3r-Secret!"}


def test_defaults_are_read_only_and_safe():
    s = load_settings(env=ENV)
    assert s.permissions.allow_writes is False and s.permissions.allow_deployments is False
    assert s.fmc.base_url == "https://fmc.example.internal"
    assert s.http.requests_per_minute <= 120 and s.http.max_concurrency <= 10
    assert "Sup3r-Secret!" not in repr(s)


@pytest.mark.parametrize(
    "host,expected",
    [("fmc.example.internal", "https://fmc.example.internal"),
     ("https://fmc.example.internal/", "https://fmc.example.internal"),
     ("10.0.0.5:8443", "https://10.0.0.5:8443"),
     ("[fd00::5]:443", "https://[fd00::5]")],
)
def test_host_forms(host, expected):
    assert load_settings(env={**ENV, "FMC_HOST": host}).fmc.base_url == expected


@pytest.mark.parametrize("host", ["http://fmc", "https://fmc/api", "fmc?x=1", "user@fmc", "fmc:99999", "bad host"])
def test_bad_hosts_rejected(host):
    with pytest.raises(ConfigError):
        load_settings(env={**ENV, "FMC_HOST": host})


def test_missing_credentials_rejected():
    with pytest.raises(ConfigError, match="password"):
        load_settings(env={"FMC_HOST": "fmc", "FMC_USERNAME": "u"})


def test_tls_verification_cannot_be_disabled(tmp_path):
    cfg = tmp_path / "c.toml"
    cfg.write_text('[fmc]\nhost="fmc"\nusername="u"\npassword="p"\nverify_tls=false\n')
    with pytest.raises(ConfigError, match="TLS"):
        load_settings(cfg, env={})


def test_ca_cert_must_exist(tmp_path):
    with pytest.raises(ConfigError, match="ca_cert"):
        load_settings(env={**ENV, "FMC_CA_CERT": str(tmp_path / "missing.pem")})
    pem = tmp_path / "ca.pem"
    pem.write_text("-----BEGIN CERTIFICATE-----\n")
    assert load_settings(env={**ENV, "FMC_CA_CERT": str(pem)}).fmc.ca_cert == str(pem)


def test_env_overrides_file_and_permission_flags(tmp_path):
    cfg = tmp_path / "c.toml"
    cfg.write_text('[fmc]\nhost="file-host"\nusername="u"\npassword="p"\n[permissions]\nallow_writes=true\n')
    s = load_settings(cfg, env={"FMC_HOST": "env-host", "FMC_MCP_ALLOW_WRITES": "false"})
    assert s.fmc.host == "env-host" and s.permissions.allow_writes is False


def test_limits_are_bounded(tmp_path):
    cfg = tmp_path / "c.toml"
    cfg.write_text('[fmc]\nhost="h"\nusername="u"\npassword="p"\n[http]\nrequests_per_minute=500\n')
    with pytest.raises(ConfigError, match="requests_per_minute"):
        load_settings(cfg, env={})


def test_example_config_parses_and_contains_only_placeholders():
    example = ROOT / "config.example.toml"
    text = example.read_text()
    assert "CHANGE_ME" in text or "<" in text
    s = load_settings(example, env={"FMC_USERNAME": "u", "FMC_PASSWORD": "p"})
    assert s.permissions.allow_writes is False and s.permissions.allow_deployments is False
