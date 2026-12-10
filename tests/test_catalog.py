"""Catalog coverage and request validation against the bundled 7.6.5 spec."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from fmc_mcp.catalog import DEPLOY, DEPLOYMENT_OPERATIONS, READ, WRITE, Catalog
from fmc_mcp.errors import ConfigError, ValidationError

from .conftest import GLOBAL


def test_catalog_covers_every_operation_in_the_spec(catalog: Catalog):
    raw_ops = [
        (m.upper(), p, op["operationId"])
        for p, item in catalog.spec["paths"].items()
        for m, op in item.items()
    ]
    assert len(raw_ops) == 1221
    assert len(catalog.operations) == len(raw_ops)
    for method, path, oid in raw_ops:
        op = catalog.operations[oid]
        assert (op.method, op.path) == (method, path)
        assert op.path.startswith("/api/")


def test_every_operation_has_exactly_one_category(catalog: Catalog):
    counts = {READ: 0, WRITE: 0, DEPLOY: 0}
    for op in catalog.operations.values():
        counts[op.category] += 1
        assert (op.category == READ) == (op.method == "GET")
    assert counts == {READ: 616, WRITE: 599, DEPLOY: 6}
    assert DEPLOYMENT_OPERATIONS <= set(catalog.operations)


def test_spec_hash_is_pinned(monkeypatch):
    import fmc_mcp.catalog as cat

    monkeypatch.setattr(cat, "SPEC_SHA256", "0" * 64)
    with pytest.raises(ConfigError):
        Catalog.load_bundled()


def test_unknown_operation_rejected_with_suggestion(catalog):
    with pytest.raises(ValidationError) as ei:
        catalog.get("getAllHostObjec")
    assert "getAllHostObject" in ei.value.details["did_you_mean"]


def _prep(catalog, oid, **kw):
    kw.setdefault("path_params", {"domainUUID": GLOBAL})
    kw.setdefault("query_params", None)
    kw.setdefault("header_params", None)
    kw.setdefault("body", None)
    return catalog.prepare(catalog.get(oid), **kw)


def test_valid_get_is_prepared_with_encoded_path(catalog):
    r = _prep(catalog, "getHostObject", path_params={"domainUUID": GLOBAL, "objectId": "abc-123"})
    assert r.method == "GET"
    assert r.path == f"/api/fmc_config/v1/domain/{GLOBAL}/object/hosts/abc-123"


@pytest.mark.parametrize("bad", ["../x", "..", ".", "a/b", "a\\b", "a?b", "a#b", "%2e%2e", "x\n", ""])
def test_path_parameter_injection_rejected(catalog, bad):
    with pytest.raises(ValidationError):
        _prep(catalog, "getHostObject", path_params={"domainUUID": GLOBAL, "objectId": bad})


def test_unknown_and_missing_parameters_rejected(catalog):
    with pytest.raises(ValidationError) as ei:
        _prep(catalog, "getAllHostObject", query_params={"bogus": 1})
    assert "unknown query parameter 'bogus'" in ei.value.details["problems"]
    with pytest.raises(ValidationError):
        _prep(catalog, "getAllHostObject", path_params={"domainUUID": GLOBAL, "extra": "x"})
    with pytest.raises(ValidationError):
        _prep(catalog, "getHostObject")  # objectId missing


def test_query_types_are_checked_and_coerced(catalog):
    r = _prep(catalog, "getAllHostObject", query_params={"expanded": True, "limit": 5, "filter": "nameOrValue:x"})
    assert r.query == {"expanded": "true", "limit": "5", "filter": "nameOrValue:x"}
    with pytest.raises(ValidationError):
        _prep(catalog, "getAllHostObject", query_params={"expanded": "maybe"})
    with pytest.raises(ValidationError):
        _prep(catalog, "getAllHostObject", query_params={"limit": "ten"})
    with pytest.raises(ValidationError):
        _prep(catalog, "getAllHostObject", query_params={"filter": "a\r\nInjected: 1"})


def test_header_parameter_validation(catalog):
    r = _prep(catalog, "getAllHostObject", header_params={"ticket-id": "0050568a-1111-2222-3333-444444444444"})
    assert r.headers == {"ticket-id": "0050568a-1111-2222-3333-444444444444"}
    with pytest.raises(ValidationError):
        _prep(catalog, "getAllHostObject", header_params={"ticket-id": "x\r\nEvil: 1"})
    with pytest.raises(ValidationError):
        _prep(catalog, "getAllHostObject", header_params={"Authorization": "Basic x"})


def test_body_rules(catalog):
    with pytest.raises(ValidationError):
        _prep(catalog, "getAllHostObject", body={"name": "x"})  # GET takes no body
    with pytest.raises(ValidationError):
        _prep(catalog, "createMultipleHostObject")  # body required
    with pytest.raises(ValidationError):
        _prep(catalog, "createMultipleHostObject", body=[{"name": "a", "type": "Host", "value": "1.1.1.1"}])
    r = _prep(
        catalog,
        "createMultipleHostObject",
        query_params={"bulk": True},
        body=[{"name": "a", "type": "Host", "value": "1.1.1.1"}],
    )
    assert r.json_body[0]["name"] == "a"
    with pytest.raises(ValidationError) as ei:
        _prep(catalog, "createMultipleHostObject", body={"name": {"nested": 1}, "type": "Host", "value": "1.1.1.1"})
    assert any("body.name: expected string" in p for p in ei.value.details["problems"])


def test_unknown_body_fields_are_warnings_not_errors(catalog):
    r = _prep(catalog, "createMultipleHostObject", body={"name": "a", "type": "Host", "value": "1.1.1.1", "zzz": 1})
    assert any("'zzz'" in w for w in r.warnings)


_PLACEHOLDER_OK = re.compile(r"^-?\d+(\.\d+)?$|^(true|false)$", re.I)


def _leaves(x, path=""):
    if isinstance(x, dict):
        for k, v in x.items():
            yield from _leaves(v, f"{path}.{k}")
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield from _leaves(v, f"{path}[{i}]")
    else:
        yield path, x


def test_cisco_request_examples_are_accepted(catalog):
    """Every example body in the spec validates, except Cisco's template placeholders
    such as "true/false" or "1440 (range:- 30-10080)", which are not real values."""
    checked = 0
    for op in catalog.operations.values():
        if not op.body or op.body.content_type != "application/json":
            continue
        content = catalog.spec["paths"][op.path][op.method.lower()]["requestBody"]["content"]["application/json"]
        for ex in (content.get("examples") or {}).values():
            value = ex.get("value")
            q = {"bulk": True} if isinstance(value, list) and "bulk" in op.query_params else {}
            for prm in op.query_params.values():
                if prm.required and prm.name not in q:
                    q[prm.name] = True if prm.type == "boolean" else "x"
            pp = {p.name: "abc-123" for p in op.path_params}
            checked += 1
            try:
                catalog.prepare(op, path_params=pp, query_params=q, header_params=None, body=value)
            except ValidationError as e:
                leaves = {re.sub(r"\[\d+\]", "", k): v for k, v in _leaves(value)}
                for problem in e.details["problems"]:
                    assert "got str" in problem, (op.operation_id, problem)
                    loc = re.sub(r"\[\d+\]", "", problem.split(":")[0]).replace("body", "", 1)
                    val = leaves.get(loc)
                    assert isinstance(val, str) and not _PLACEHOLDER_OK.match(val.strip()), (op.operation_id, problem, val)
    assert checked > 500


def test_repeated_placeholder_operation_is_noted(catalog):
    op = catalog.get("getDeviceTemplateObjectOverrides")
    assert op.notes
    r = catalog.prepare(op, path_params={"domainUUID": GLOBAL, "containerUUID": "c1"}, query_params=None,
                        header_params=None, body=None)
    assert r.path.endswith("/devicetemplates/c1/objectoverrides/c1")


def test_multipart_uploads_confined_to_upload_dir(catalog, tmp_path: Path):
    updir = tmp_path / "uploads"
    updir.mkdir()
    (updir / "list.txt").write_text("1.1.1.1\n")
    (tmp_path / "secret.txt").write_text("nope")
    op = catalog.get("createCustomSIIPList")
    common = dict(path_params={"domainUUID": GLOBAL}, query_params=None, header_params=None,
                  body={"name": "blk"}, upload_dir=str(updir), max_upload_bytes=1000)
    r = catalog.prepare(op, upload_files={"payloadFile": "list.txt"}, **common)
    assert r.form_fields == {"name": "blk"} and r.file_fields["payloadFile"].endswith("list.txt")
    for bad in ("../secret.txt", str(tmp_path / "secret.txt"), "missing.txt", ".."):
        with pytest.raises(ValidationError):
            catalog.prepare(op, upload_files={"payloadFile": bad}, **common)
    with pytest.raises(ValidationError):  # uploads disabled without upload_dir
        catalog.prepare(op, upload_files={"payloadFile": "list.txt"},
                        **{**common, "upload_dir": None})
    with pytest.raises(ValidationError):  # size limit
        catalog.prepare(op, upload_files={"payloadFile": "list.txt"}, **{**common, "max_upload_bytes": 2})


def test_describe_renders_without_error_for_all_bodies(catalog):
    for op in catalog.operations.values():
        if op.body:
            json.dumps(catalog.render_schema(op.body.schema, 2))
