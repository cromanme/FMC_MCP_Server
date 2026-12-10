"""Operation catalog built from the bundled, version-matched FMC OpenAPI spec.

The spec is the single source of truth: every request the server sends is
an operation from this catalog, addressed by ``operationId``, with path, query
and header parameters checked against the operation's declared parameters and
the request body checked against its declared schema. Callers never supply a
URL or a path.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from functools import cached_property
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .errors import ConfigError, ValidationError

SPEC_FILENAME = "fmc_oas3_7.6.5.json"
SPEC_VERSION = "7.6.5"
# SHA-256 of the spec file as supplied. A mismatch means the catalog was edited.
SPEC_SHA256 = "90a170d5c48f8a3822b8c05a3e698b730d07210f1101e3b26a73bcab6773965d"

READ = "read"
WRITE = "write"
DEPLOY = "deploy"

# Mutating operations that push configuration or software to managed devices.
# They are exposed only through the separately-enabled deployment tool.
DEPLOYMENT_OPERATIONS = frozenset(
    {
        "createDeploymentRequest",   # deploy pending configuration to devices
        "createRollbackRequest",     # roll devices back to an earlier deployment
        "createUpgrade",             # start a software upgrade on devices
        "createCancelUpgrade",
        "createRetryUpgrade",
        "createRevertUpgrade",
    }
)

_PATH_VALUE_RE = re.compile(r"^[A-Za-z0-9 _.:@=+~()\-]{1,256}$")
_HEADER_VALUE_RE = re.compile(r"^[A-Za-z0-9_.:\-]{1,128}$")
_TAG_RE = re.compile(r"<[^>]+>")
_MAX_QUERY_STR = 4096
_MAX_BODY_DEPTH = 24


def _clean(text: str | None) -> str:
    if not text:
        return ""
    text = text.replace("<br/>", " ").replace("<br>", " ")
    text = _TAG_RE.sub("", text).replace("**", "")
    return re.sub(r"\s+", " ", text).strip()


@dataclass(frozen=True)
class Param:
    name: str
    location: str  # path | query | header
    required: bool
    type: str  # string | boolean | integer | number
    description: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "in": self.location,
            "required": self.required,
            "type": self.type,
            "description": self.description,
        }


@dataclass(frozen=True)
class Body:
    content_type: str  # application/json | multipart/form-data
    required: bool
    schema: dict[str, Any]
    example: Any = None
    accepts_array: bool = False


@dataclass(frozen=True)
class Operation:
    operation_id: str
    method: str
    path: str
    tags: tuple[str, ...]
    description: str
    deprecated: bool
    path_params: tuple[Param, ...]
    query_params: dict[str, Param]
    header_params: dict[str, Param]
    body: Body | None
    ignored_path_params: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    @property
    def category(self) -> str:
        if self.method == "GET":
            return READ
        if self.operation_id in DEPLOYMENT_OPERATIONS:
            return DEPLOY
        return WRITE

    @property
    def paginated(self) -> bool:
        return "offset" in self.query_params and "limit" in self.query_params

    @property
    def summary(self) -> str:
        s = self.description
        cut = s.find(". ")
        if 0 < cut < 200:
            s = s[: cut + 1]
        return s[:200]


@dataclass
class PreparedRequest:
    operation: Operation
    method: str
    path: str  # already percent-encoded
    query: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    json_body: Any = None
    form_fields: dict[str, str] | None = None
    file_fields: dict[str, str] | None = None  # field -> resolved local path
    warnings: list[str] = field(default_factory=list)

    def describe(self) -> dict[str, Any]:
        """A credential-free description of what would be sent."""
        out: dict[str, Any] = {
            "operation_id": self.operation.operation_id,
            "method": self.method,
            "path": self.path,
            "query": self.query,
        }
        if self.headers:
            out["headers"] = self.headers
        if self.json_body is not None:
            out["json_body"] = self.json_body
        if self.form_fields is not None:
            out["form_fields"] = self.form_fields
        if self.file_fields:
            out["files"] = {k: Path(v).name for k, v in self.file_fields.items()}
        if self.warnings:
            out["schema_warnings"] = self.warnings[:25]
        return out


class Catalog:
    def __init__(self, spec: dict[str, Any]) -> None:
        self.spec = spec
        self.schemas: dict[str, Any] = spec.get("components", {}).get("schemas", {})
        self._shared_params: dict[str, Any] = spec.get("components", {}).get("parameters", {})
        self.operations: dict[str, Operation] = {}
        for path, item in spec.get("paths", {}).items():
            for method, op in item.items():
                if method.lower() not in ("get", "post", "put", "delete", "patch"):
                    continue
                parsed = self._parse_operation(path, method.upper(), op)
                if parsed.operation_id in self.operations:
                    raise ConfigError(f"Duplicate operationId in spec: {parsed.operation_id}")
                self.operations[parsed.operation_id] = parsed

    # ------------------------------------------------------------------ loading
    @classmethod
    def load_bundled(cls, verify_hash: bool = True) -> Catalog:
        raw = resources.files("fmc_mcp").joinpath("spec", SPEC_FILENAME).read_bytes()
        if verify_hash and hashlib.sha256(raw).hexdigest() != SPEC_SHA256:
            raise ConfigError("Bundled OpenAPI spec does not match its pinned SHA-256; refusing to start")
        return cls(json.loads(raw))

    def _resolve_param(self, p: dict[str, Any]) -> dict[str, Any]:
        ref = p.get("$ref")
        if ref:
            return self._shared_params[ref.rsplit("/", 1)[-1]]
        return p

    def _parse_operation(self, path: str, method: str, op: dict[str, Any]) -> Operation:
        oid = op.get("operationId")
        if not oid:
            raise ConfigError(f"Operation without operationId: {method} {path}")
        template = list(dict.fromkeys(re.findall(r"{(\w+)}", path)))
        path_params: list[Param] = []
        query: dict[str, Param] = {}
        headers: dict[str, Param] = {}
        declared_path: dict[str, Param] = {}
        for raw in op.get("parameters", []):
            p = self._resolve_param(raw)
            prm = Param(
                name=p["name"],
                location=p["in"],
                required=bool(p.get("required")),
                type=(p.get("schema") or {}).get("type", "string"),
                description=_clean(p.get("description")),
            )
            if prm.location == "path":
                declared_path[prm.name] = prm
            elif prm.location == "query":
                query[prm.name] = prm
            elif prm.location == "header":
                headers[prm.name.lower()] = prm
        for name in template:
            prm = declared_path.get(name) or Param(name, "path", True, "string", "")
            path_params.append(Param(name, "path", True, prm.type, prm.description))
        # A few spec entries declare path params absent from the path template;
        # they cannot be sent, so they are ignored rather than demanded.
        ignored = tuple(n for n in declared_path if n not in template)
        notes: list[str] = []
        if ignored:
            notes.append(
                f"The spec declares path parameter(s) {list(ignored)} that do not appear in the path template; "
                "they are ignored. The path is used exactly as published."
            )
        if len(re.findall(r"{(\w+)}", path)) != len(template):
            notes.append("The published path repeats a placeholder; the same value is used for every occurrence.")

        body = None
        rb = op.get("requestBody")
        if rb:
            content = rb.get("content", {})
            ct = "application/json" if "application/json" in content else next(iter(content))
            c = content[ct]
            example = None
            array_example = False
            for ex in (c.get("examples") or {}).values():
                if isinstance(ex, dict) and "value" in ex:
                    if example is None:
                        example = ex["value"]
                    if isinstance(ex["value"], list):
                        array_example = True
            schema = c.get("schema") or {}
            accepts_array = "bulk" in query or array_example or schema.get("type") == "array"
            body = Body(ct, bool(rb.get("required", ct == "application/json")), schema, example, accepts_array)

        return Operation(
            operation_id=oid,
            method=method,
            path=path,
            tags=tuple(op.get("tags", [])),
            description=_clean(op.get("description") or op.get("summary")),
            deprecated=bool(op.get("deprecated")),
            path_params=tuple(path_params),
            query_params=query,
            header_params=headers,
            body=body,
            ignored_path_params=ignored,
            notes=tuple(notes),
        )

    # ------------------------------------------------------------------ lookup
    def get(self, operation_id: str) -> Operation:
        if not isinstance(operation_id, str) or operation_id not in self.operations:
            hint = self.suggest(operation_id) if isinstance(operation_id, str) else []
            raise ValidationError(
                "Unknown operation_id; it is not in the FMC 7.6.5 API catalog",
                operation_id=str(operation_id)[:200],
                details={"did_you_mean": hint} if hint else None,
            )
        return self.operations[operation_id]

    def suggest(self, text: str, n: int = 5) -> list[str]:
        t = text.lower()
        hits = [oid for oid in self.operations if t and (t in oid.lower() or oid.lower() in t)]
        return sorted(hits, key=len)[:n]

    @cached_property
    def tag_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for op in self.operations.values():
            for t in op.tags:
                counts[t] = counts.get(t, 0) + 1
        return dict(sorted(counts.items()))

    def search(
        self,
        *,
        tag: str | None = None,
        text: str | None = None,
        category: str | None = None,
        method: str | None = None,
    ) -> list[Operation]:
        words = [w for w in (text or "").lower().split() if w]
        out = []
        for op in self.operations.values():
            if tag and tag.lower() not in (t.lower() for t in op.tags):
                continue
            if category and op.category != category:
                continue
            if method and op.method != method.upper():
                continue
            if words:
                hay = f"{op.operation_id} {op.path} {op.description}".lower()
                if not all(w in hay for w in words):
                    continue
            out.append(op)
        return out

    # ------------------------------------------------------------------ schemas
    def schema_name(self, schema: dict[str, Any]) -> str | None:
        ref = schema.get("$ref") if isinstance(schema, dict) else None
        return ref.rsplit("/", 1)[-1] if ref else None

    def _deref(self, schema: dict[str, Any]) -> dict[str, Any]:
        """Resolve one level of ``$ref`` (Cisco's spec puts ``type`` beside ``$ref``)."""
        seen = 0
        while isinstance(schema, dict) and "$ref" in schema and seen < 10:
            if schema.get("type") == "array" and "items" not in schema:
                return {"type": "array", "items": {"$ref": schema["$ref"]}}
            name = schema["$ref"].rsplit("/", 1)[-1]
            target = self.schemas.get(name)
            if target is None:
                return {}
            schema = target
            seen += 1
        return schema if isinstance(schema, dict) else {}

    def render_schema(self, schema: dict[str, Any], depth: int = 2, _seen: tuple[str, ...] = ()) -> Any:
        """A compact, depth-limited view of a schema for describing operations."""
        name = self.schema_name(schema)
        if name and (depth <= 0 or name in _seen):
            kind = "array of " if schema.get("type") == "array" else ""
            return {"$schema_ref": name, "note": f"{kind}{name}; use fmc_describe_schema to expand"}
        s = self._deref(schema)
        seen = _seen + ((name,) if name else ())
        t = s.get("type")
        if t == "array":
            return {"type": "array", "items": self.render_schema(s.get("items") or {}, depth - (1 if name else 0), seen)}
        if "properties" in s:
            props = {}
            for k, v in s["properties"].items():
                if "$ref" in v or v.get("type") in ("object", "array"):
                    entry = self.render_schema(v, depth - 1, seen)
                else:
                    entry = {"type": v.get("type", "any")}
                    if v.get("enum"):
                        entry["enum"] = v["enum"]
                if isinstance(entry, dict) and v.get("description"):
                    entry = {**entry, "description": _clean(v["description"])[:300]}
                props[k] = entry
            out: dict[str, Any] = {"type": "object", "properties": props}
            if name:
                out = {"schema": name, **out}
            if s.get("required"):
                out["required"] = s["required"]
            return out
        out = {"type": t or "any"}
        if s.get("enum"):
            out["enum"] = s["enum"]
        return out

    def validate_body_value(self, value: Any, schema: dict[str, Any]) -> tuple[list[str], list[str]]:
        """Return ``(errors, warnings)`` for a body value against a schema.

        Errors are type mismatches FMC cannot coerce. Fields absent from the
        schema are warnings only: Cisco's own request examples use fields the
        published schemas omit, so rejecting them would block valid requests.
        """
        errors: list[str] = []
        warnings: list[str] = []
        self._check(value, schema, "body", errors, warnings, 0)
        return errors[:25], warnings[:25]

    def _check(
        self, value: Any, schema: dict[str, Any], where: str, errors: list[str], warnings: list[str], depth: int
    ) -> None:
        if depth > _MAX_BODY_DEPTH or len(errors) >= 25:
            return
        s = self._deref(schema)
        if not s or value is None:  # FMC accepts explicit nulls for optional fields
            return
        t = s.get("type")
        got = type(value).__name__
        if t == "string":
            if isinstance(value, (dict, list)):
                errors.append(f"{where}: expected string, got {got}")
        elif t == "boolean":
            if not (isinstance(value, bool) or (isinstance(value, str) and value.lower() in ("true", "false"))):
                errors.append(f"{where}: expected boolean, got {got}")
        elif t in ("integer", "number"):
            ok = (isinstance(value, int) and not isinstance(value, bool)) or (
                t == "number" and isinstance(value, float)
            )
            if isinstance(value, str):
                ok = bool(re.fullmatch(r"-?\d+" + (r"(\.\d+)?" if t == "number" else ""), value.strip()))
            if not ok:
                errors.append(f"{where}: expected {t}, got {got}")
        elif t == "array":
            items = s.get("items") or {}
            if not isinstance(value, list):
                # Several Cisco examples send a single object where the schema says array.
                if isinstance(value, dict):
                    warnings.append(f"{where}: schema expects an array; a single object was given")
                    self._check(value, items, where, errors, warnings, depth + 1)
                else:
                    errors.append(f"{where}: expected array, got {got}")
                return
            for i, v in enumerate(value[:1000]):
                self._check(v, items, f"{where}[{i}]", errors, warnings, depth + 1)
        elif t == "object" or "properties" in s:
            if not isinstance(value, dict):
                if isinstance(value, list):
                    warnings.append(f"{where}: schema expects an object; an array was given")
                    for i, v in enumerate(value[:1000]):
                        self._check(v, schema, f"{where}[{i}]", errors, warnings, depth + 1)
                else:
                    errors.append(f"{where}: expected object, got {got}")
                return
            props = s.get("properties")
            if props is None:
                return
            extra = s.get("additionalProperties")
            for k, v in value.items():
                if k == "metadata" and depth == 0:
                    continue  # server-managed, read-only; FMC ignores it on input
                if k in props:
                    self._check(v, props[k], f"{where}.{k}", errors, warnings, depth + 1)
                elif not extra:
                    name = self.schema_name(schema)
                    warnings.append(f"{where}: field '{k}' is not in the published schema" + (f" {name}" if name else ""))

    # ------------------------------------------------------------------ validation
    def prepare(
        self,
        op: Operation,
        *,
        path_params: dict[str, Any] | None,
        query_params: dict[str, Any] | None,
        header_params: dict[str, Any] | None,
        body: Any,
        upload_files: dict[str, str] | None = None,
        upload_dir: str | None = None,
        max_upload_bytes: int = 0,
    ) -> PreparedRequest:
        """Validate every input against the catalog and build the request."""
        problems: list[str] = []
        path_params = dict(path_params or {})
        query_params = dict(query_params or {})
        header_params = {str(k).lower(): v for k, v in (header_params or {}).items()}

        # Path parameters: exactly those in the template, each a safe single segment.
        path = op.path
        for prm in op.path_params:
            if prm.name not in path_params or path_params[prm.name] in (None, ""):
                problems.append(f"missing required path parameter '{prm.name}'")
                continue
            val = path_params.pop(prm.name)
            if isinstance(val, bool) or not isinstance(val, (str, int)):
                problems.append(f"path parameter '{prm.name}' must be a string")
                continue
            sval = str(val)
            if sval in (".", "..") or not _PATH_VALUE_RE.fullmatch(sval):
                problems.append(f"path parameter '{prm.name}' contains characters that are not allowed")
                continue
            path = path.replace("{" + prm.name + "}", quote(sval, safe=""))  # all occurrences
        for name in op.ignored_path_params:
            path_params.pop(name, None)
        if path_params:
            problems.append(f"unknown path parameter(s): {sorted(path_params)}")

        # Query parameters: declared names only, typed.
        query: dict[str, str] = {}
        for name, val in query_params.items():
            prm = op.query_params.get(name)
            if prm is None:
                problems.append(f"unknown query parameter '{name}'")
                continue
            if val is None:
                continue
            conv = _coerce(prm, val)
            if conv is None:
                problems.append(f"query parameter '{name}' must be of type {prm.type}")
            else:
                query[name] = conv
        for prm in op.query_params.values():
            if prm.required and prm.name not in query:
                problems.append(f"missing required query parameter '{prm.name}'")

        # Header parameters: declared names only, conservative charset.
        headers: dict[str, str] = {}
        for name, val in header_params.items():
            prm = op.header_params.get(name)
            if prm is None:
                problems.append(f"unknown header parameter '{name}'")
                continue
            if val is None:
                continue
            if not isinstance(val, str) or not _HEADER_VALUE_RE.fullmatch(val):
                problems.append(f"header parameter '{name}' has an invalid value")
                continue
            headers[prm.name] = val
        for prm in op.header_params.values():
            if prm.required and prm.name not in headers:
                problems.append(f"missing required header parameter '{prm.name}'")

        prepared = PreparedRequest(op, op.method, path, query, headers)

        # Body.
        if op.body is None:
            if body is not None:
                problems.append("this operation does not take a request body")
            if upload_files:
                problems.append("this operation does not take file uploads")
        elif op.body.content_type == "multipart/form-data":
            self._prepare_multipart(op, body, upload_files, upload_dir, max_upload_bytes, prepared, problems)
        else:
            if upload_files:
                problems.append("this operation takes a JSON body, not file uploads")
            if body is None:
                if op.body.required:
                    problems.append("a request body is required")
            elif isinstance(body, list):
                if not op.body.accepts_array:
                    problems.append("this operation does not accept an array body")
                elif "bulk" in op.query_params and query.get("bulk") != "true":
                    problems.append("an array body requires query parameter bulk=true")
                else:
                    item_schema = op.body.schema
                    if op.body.schema.get("type") == "array":
                        item_schema = self._deref(op.body.schema).get("items", {})
                    for i, item in enumerate(body):
                        errs, warns = self.validate_body_value(item, item_schema)
                        problems.extend(e.replace("body", f"body[{i}]", 1) for e in errs)
                        prepared.warnings.extend(w.replace("body", f"body[{i}]", 1) for w in warns)
            elif isinstance(body, dict):
                errs, warns = self.validate_body_value(body, op.body.schema)
                problems.extend(errs)
                prepared.warnings.extend(warns)
            else:
                problems.append("request body must be a JSON object or array")
            prepared.json_body = body

        if problems:
            raise ValidationError(
                "Request does not match the API catalog; nothing was sent",
                operation_id=op.operation_id,
                details={"problems": problems[:40]},
            )
        return prepared

    def _prepare_multipart(
        self,
        op: Operation,
        body: Any,
        upload_files: dict[str, str] | None,
        upload_dir: str | None,
        max_upload_bytes: int,
        prepared: PreparedRequest,
        problems: list[str],
    ) -> None:
        assert op.body is not None
        props = self._deref(op.body.schema).get("properties", {})
        file_fields = {k for k, v in props.items() if v.get("format") == "binary"}
        form: dict[str, str] = {}
        if body is not None and not isinstance(body, dict):
            problems.append("multipart form fields must be given as a JSON object")
            body = {}
        for k, v in (body or {}).items():
            if k in file_fields:
                problems.append(f"'{k}' is a file field; pass it in upload_files")
            elif k not in props:
                problems.append(f"unknown form field '{k}'")
            else:
                t = props[k].get("type", "string")
                if t == "boolean" and isinstance(v, bool):
                    form[k] = "true" if v else "false"
                elif t == "string" and isinstance(v, str):
                    form[k] = v
                else:
                    problems.append(f"form field '{k}' must be of type {t}")
        files: dict[str, str] = {}
        for k, name in (upload_files or {}).items():
            if k not in file_fields:
                problems.append(f"'{k}' is not a file field of this operation (expected one of {sorted(file_fields)})")
                continue
            if not upload_dir:
                problems.append("file uploads are disabled: set permissions.upload_dir in the configuration")
                continue
            if not isinstance(name, str) or not name or "/" in name or "\\" in name or name in (".", ".."):
                problems.append(f"upload_files['{k}'] must be a plain file name inside the configured upload directory")
                continue
            base = Path(upload_dir).resolve()
            target = (base / name).resolve()
            if target.parent != base or not target.is_file():
                problems.append(f"upload file '{name}' not found in the upload directory")
                continue
            if target.stat().st_size > max_upload_bytes:
                problems.append(f"upload file '{name}' exceeds permissions.max_upload_bytes")
                continue
            files[k] = str(target)
        prepared.form_fields = form
        prepared.file_fields = files


def _coerce(prm: Param, val: Any) -> str | None:
    if prm.type == "boolean":
        if isinstance(val, bool):
            return "true" if val else "false"
        if isinstance(val, str) and val.lower() in ("true", "false"):
            return val.lower()
        return None
    if prm.type in ("integer", "number"):
        if isinstance(val, bool):
            return None
        if isinstance(val, int):
            return str(val)
        if isinstance(val, float) and prm.type == "number":
            return str(int(val)) if val.is_integer() else repr(val)
        if isinstance(val, str) and re.fullmatch(r"-?\d+(\.\d+)?", val) and (prm.type == "number" or "." not in val):
            return val
        return None
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    if isinstance(val, str) and len(val) <= _MAX_QUERY_STR and not any(ord(c) < 32 for c in val):
        return val
    return None
