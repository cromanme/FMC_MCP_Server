"""MCP tools for FMC, dispatched by operationId from the bundled API catalog.

Tools
-----
fmc_server_info         Connection, mode and catalog summary (no secrets).
fmc_list_operations     Search the 1,221-operation catalog.
fmc_describe_operation  Parameters, body schema and example for one operation.
fmc_describe_schema     Expand a named request/response schema.
fmc_execute_read        Run a GET operation (always available).
fmc_execute_write       Run a create/update/delete operation (only if permissions.allow_writes).
fmc_execute_deployment  Run a deployment/upgrade/rollback operation (only if permissions.allow_deployments).

Write and deployment tools are not registered at all unless enabled, and the
policy is re-checked on every call.
"""

from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations

from . import __version__
from .catalog import DEPLOY, DEPLOYMENT_OPERATIONS, READ, SPEC_VERSION, WRITE, Catalog, Operation
from .client import FMCClient
from .config import Settings
from .errors import FMCError, OperationNotAllowed, ValidationError
from .redact import redact

log = logging.getLogger(__name__)

INSTRUCTIONS = f"""\
Tools for a Cisco Secure Firewall Management Center (FMC) {SPEC_VERSION}. Every request is an
operation from the FMC {SPEC_VERSION} OpenAPI catalog, addressed by operation_id; URLs are never accepted.
Workflow: fmc_list_operations (search) -> fmc_describe_operation (parameters/body) -> fmc_execute_read.
domainUUID may be omitted (the configured or default domain is used) or given as a domain name.
List operations are paginated: use query_params limit/offset or fetch_all=true.
Writes and deployments are disabled unless the operator enabled them. Before any write or deployment,
show the user exactly what will change (use dry_run=true) and get their explicit approval.
"""


def _fail(err: FMCError) -> ToolError:
    return ToolError(redact(json.dumps(err.to_dict(), default=str)))


def _op_summary(op: Operation, enabled: bool) -> dict[str, Any]:
    return {
        "operation_id": op.operation_id,
        "method": op.method,
        "path": op.path,
        "category": op.category,
        "enabled": enabled,
        "summary": op.summary,
        **({"deprecated": True} if op.deprecated else {}),
    }


class Policy:
    """Decides which operations each tool may run."""

    def __init__(self, settings: Settings, catalog: Catalog) -> None:
        self.p = settings.permissions
        unknown = [o for o in (*self.p.write_allowlist, *self.p.deny_operations) if o not in catalog.operations]
        if unknown:
            raise ValidationError(
                "permissions lists contain operation IDs that are not in the catalog",
                details={"unknown": unknown[:20]},
            )
        bad = [o for o in self.p.write_allowlist if catalog.operations[o].category != WRITE]
        if bad:
            raise ValidationError(
                "permissions.write_allowlist may only contain write operations (not GET or deployment)",
                details={"invalid": bad[:20]},
            )

    def enabled(self, op: Operation) -> bool:
        if op.operation_id in self.p.deny_operations:
            return False
        if op.category == READ:
            return True
        if op.category == DEPLOY:
            return self.p.allow_deployments
        return self.p.allow_writes and (not self.p.write_allowlist or op.operation_id in self.p.write_allowlist)

    def check(self, op: Operation, tool_category: str) -> None:
        if op.category != tool_category:
            tool = {READ: "fmc_execute_read", WRITE: "fmc_execute_write", DEPLOY: "fmc_execute_deployment"}[op.category]
            raise OperationNotAllowed(
                f"{op.operation_id} is a {op.category} operation ({op.method}); use {tool}",
                operation_id=op.operation_id,
            )
        if op.operation_id in self.p.deny_operations:
            raise OperationNotAllowed("Operation is in permissions.deny_operations", operation_id=op.operation_id)
        if op.category == WRITE and not self.p.allow_writes:
            raise OperationNotAllowed(
                "Server is in read-only mode (permissions.allow_writes = false)", operation_id=op.operation_id
            )
        if op.category == WRITE and self.p.write_allowlist and op.operation_id not in self.p.write_allowlist:
            raise OperationNotAllowed("Operation is not in permissions.write_allowlist", operation_id=op.operation_id)
        if op.category == DEPLOY and not self.p.allow_deployments:
            raise OperationNotAllowed(
                "Deployment operations are disabled (permissions.allow_deployments = false)",
                operation_id=op.operation_id,
            )


class FMCTools:
    """Tool implementations, independent of the MCP transport (unit-testable)."""

    def __init__(self, settings: Settings, catalog: Catalog, client: FMCClient) -> None:
        self.settings = settings
        self.catalog = catalog
        self.client = client
        self.policy = Policy(settings, catalog)

    # ------------------------------------------------------------------ helpers
    async def _prepare(
        self,
        op: Operation,
        path_params: dict[str, Any] | None,
        query_params: dict[str, Any] | None,
        header_params: dict[str, Any] | None,
        body: Any,
        upload_files: dict[str, str] | None = None,
    ):
        path_params = dict(path_params or {})
        if any(p.name == "domainUUID" for p in op.path_params):
            await self.client.auth.get_token()  # learn the user's domains
            path_params["domainUUID"] = self.client.resolve_domain(path_params.get("domainUUID"))
        perms = self.settings.permissions
        return self.catalog.prepare(
            op,
            path_params=path_params,
            query_params=query_params,
            header_params=header_params,
            body=body,
            upload_files=upload_files,
            upload_dir=perms.upload_dir,
            max_upload_bytes=perms.max_upload_bytes,
        )

    def _limit_output(self, result: dict[str, Any]) -> dict[str, Any]:
        limit = self.settings.max_output_bytes
        size = len(json.dumps(result, default=str))
        if size <= limit:
            return result
        data = result.get("data")
        if isinstance(data, dict) and isinstance(data.get("items"), list):
            items = data["items"]
            keep = max(0, int(len(items) * 0.9 * limit / size))
            while keep > 0 and len(json.dumps(items[:keep], default=str)) + 2000 > limit:
                keep = max(0, keep - max(1, keep // 10))
            data = {**data, "items": items[:keep]}
            paging = dict(data.get("paging") or {})
            paging["truncated_to_fit_output"] = True
            paging["returned"] = keep
            start = paging.get("offset")
            if isinstance(start, int):
                paging["next_offset"] = start + keep
            data["paging"] = paging
            return {**result, "data": data, "note": f"Output trimmed to output.max_output_bytes ({limit})."}
        text = json.dumps(data, default=str)
        return {
            **{k: v for k, v in result.items() if k != "data"},
            "data_truncated": True,
            "data_preview": text[: max(0, limit - 1000)],
            "note": f"Response exceeds output.max_output_bytes ({limit}); use filters or a narrower query.",
        }

    async def _run(
        self,
        tool_category: str,
        operation_id: str,
        path_params: dict[str, Any] | None,
        query_params: dict[str, Any] | None,
        header_params: dict[str, Any] | None,
        body: Any = None,
        upload_files: dict[str, str] | None = None,
        *,
        fetch_all: bool = False,
        max_items: int | None = None,
        dry_run: bool = False,
        confirm: bool = False,
    ) -> dict[str, Any]:
        op = self.catalog.get(operation_id)
        self.policy.check(op, tool_category)
        prepared = await self._prepare(op, path_params, query_params, header_params, body, upload_files)
        if tool_category != READ:
            if dry_run:
                return {"dry_run": True, "would_send": prepared.describe(), "sent": False}
            if not confirm:
                raise ValidationError(
                    "confirm=true is required to execute a change; run with dry_run=true first and get user approval",
                    operation_id=op.operation_id,
                )
            log.info("Executing %s operation %s %s", tool_category, op.operation_id, prepared.path)
        if op.method == "GET" and op.paginated:
            data = await self.client.execute_paginated(prepared, fetch_all=fetch_all, max_items=max_items)
            status = 200
        else:
            if fetch_all:
                raise ValidationError("fetch_all applies only to paginated list operations", operation_id=op.operation_id)
            result = await self.client.execute(prepared)
            data, status = result.data, result.status
        out: dict[str, Any] = {"operation_id": op.operation_id, "http_status": status, "data": data}
        if prepared.warnings:
            out["schema_warnings"] = prepared.warnings[:25]
        return self._limit_output(out)

    # ------------------------------------------------------------------ tools
    async def server_info(self, check_connection: bool = False) -> dict[str, Any]:
        s = self.settings
        cats: dict[str, int] = {}
        enabled = 0
        for op in self.catalog.operations.values():
            cats[op.category] = cats.get(op.category, 0) + 1
            enabled += self.policy.enabled(op)
        info: dict[str, Any] = {
            "server": f"fmc-mcp-server {__version__}",
            "fmc_host": s.fmc.base_url,
            "api_catalog": {
                "version": SPEC_VERSION,
                "operations": len(self.catalog.operations),
                "by_category": cats,
                "enabled_operations": enabled,
                "tags": self.catalog.tag_counts,
            },
            "mode": {
                "writes_enabled": s.permissions.allow_writes,
                "deployments_enabled": s.permissions.allow_deployments,
                "write_allowlist": list(s.permissions.write_allowlist) or None,
                "denied_operations": list(s.permissions.deny_operations) or None,
                "uploads_enabled": bool(s.permissions.upload_dir),
            },
            "limits": {
                "requests_per_minute": s.http.requests_per_minute,
                "max_concurrency": s.http.max_concurrency,
                "max_response_bytes": s.http.max_response_bytes,
                "max_output_bytes": s.max_output_bytes,
                "max_items": s.pagination.max_items,
            },
        }
        if check_connection:
            await self.client.auth.get_token()
            await self.client.ensure_version()
        if self.client.auth.authenticated:
            info["fmc_version"] = self.client.server_version
            info["domains"] = [{"name": d.name, "uuid": d.uuid} for d in self.client.auth.domains]
            try:
                info["default_domain_uuid"] = self.client.resolve_domain(None)
            except ValidationError:
                info["default_domain_uuid"] = None
                info["domain_warning"] = "Configured fmc.domain is not accessible to this user"
        return info

    def list_operations(
        self,
        search: str | None = None,
        tag: str | None = None,
        category: str | None = None,
        method: str | None = None,
        offset: int = 0,
        limit: int = 50,
    ) -> dict[str, Any]:
        if category and category not in (READ, WRITE, DEPLOY):
            raise ValidationError("category must be read, write or deploy")
        if method and method.upper() not in ("GET", "POST", "PUT", "DELETE"):
            raise ValidationError("method must be GET, POST, PUT or DELETE")
        if tag and tag.lower() not in (t.lower() for t in self.catalog.tag_counts):
            raise ValidationError("Unknown tag", details={"tags": list(self.catalog.tag_counts)})
        offset = max(0, int(offset))
        limit = max(1, min(200, int(limit)))
        ops = self.catalog.search(tag=tag, text=search, category=category, method=method)
        page = ops[offset : offset + limit]
        return {
            "total": len(ops),
            "offset": offset,
            "returned": len(page),
            "operations": [_op_summary(o, self.policy.enabled(o)) for o in page],
            **({"next_offset": offset + limit} if offset + limit < len(ops) else {}),
        }

    def describe_operation(self, operation_id: str, schema_depth: int = 2) -> dict[str, Any]:
        op = self.catalog.get(operation_id)
        depth = max(0, min(5, int(schema_depth)))
        tool = {READ: "fmc_execute_read", WRITE: "fmc_execute_write", DEPLOY: "fmc_execute_deployment"}[op.category]
        out: dict[str, Any] = {
            **_op_summary(op, self.policy.enabled(op)),
            "tags": list(op.tags),
            "description": op.description,
            "tool": tool,
            "path_params": [p.to_dict() for p in op.path_params],
            "query_params": [p.to_dict() for p in op.query_params.values()],
            "header_params": [p.to_dict() for p in op.header_params.values()],
            "paginated": op.paginated,
        }
        if any(p.name == "domainUUID" for p in op.path_params):
            out["domain_note"] = "domainUUID is optional: the configured/default domain is used, and names are accepted."
        if op.notes:
            out["catalog_notes"] = list(op.notes)
        if op.body:
            body: dict[str, Any] = {
                "content_type": op.body.content_type,
                "required": op.body.required,
                "accepts_array": op.body.accepts_array,
                "schema": self.catalog.render_schema(op.body.schema, depth),
            }
            if op.body.example is not None:
                ex = json.dumps(op.body.example, default=str)
                body["example"] = op.body.example if len(ex) <= 6000 else {"truncated_example": ex[:6000]}
            if op.body.content_type == "multipart/form-data":
                body["upload_note"] = (
                    "Pass non-file fields in body and file fields in upload_files as file names "
                    "inside the configured permissions.upload_dir."
                )
            out["request_body"] = body
        return out

    def describe_schema(self, schema_name: str, depth: int = 2) -> dict[str, Any]:
        if schema_name not in self.catalog.schemas:
            raise ValidationError("Unknown schema name", details={"did_you_mean": [
                n for n in self.catalog.schemas if schema_name.lower() in n.lower()][:10]})
        return {"schema": schema_name, "definition": self.catalog.render_schema(
            {"$ref": f"#/components/schemas/{schema_name}"}, max(1, min(5, int(depth))))}

    async def execute_read(self, operation_id, path_params=None, query_params=None, header_params=None,
                           fetch_all=False, max_items=None):
        return await self._run(READ, operation_id, path_params, query_params, header_params,
                               fetch_all=fetch_all, max_items=max_items)

    async def execute_write(self, operation_id, path_params=None, query_params=None, header_params=None,
                            body=None, upload_files=None, dry_run=False, confirm=False):
        return await self._run(WRITE, operation_id, path_params, query_params, header_params, body,
                               upload_files, dry_run=dry_run, confirm=confirm)

    async def execute_deployment(self, operation_id, path_params=None, query_params=None, header_params=None,
                                 body=None, dry_run=False, confirm=False):
        return await self._run(DEPLOY, operation_id, path_params, query_params, header_params, body,
                               dry_run=dry_run, confirm=confirm)


async def _guard(coro):
    try:
        return await coro
    except FMCError as e:
        raise _fail(e) from None
    except ToolError:
        raise
    except Exception:  # never leak internals or secrets
        log.exception("Unexpected error in tool call")
        raise ToolError(json.dumps({"error": {"kind": "internal_error", "message": "Unexpected server error; see server log"}})) from None


def build_server(settings: Settings, catalog: Catalog | None = None, client: FMCClient | None = None) -> FastMCP:
    catalog = catalog or Catalog.load_bundled()
    client = client or FMCClient(settings, catalog)
    tools = FMCTools(settings, catalog, client)

    @asynccontextmanager
    async def lifespan(_server: FastMCP) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await client.aclose()

    mcp = FastMCP("fmc", instructions=INSTRUCTIONS, lifespan=lifespan, log_level=settings.log_level)
    mcp._fmc_tools = tools  # type: ignore[attr-defined]  # exposed for tests

    ro = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)

    @mcp.tool(name="fmc_server_info", title="FMC server info", annotations=ro)
    async def fmc_server_info(check_connection: bool = False) -> dict[str, Any]:
        """Show the configured FMC host, enabled modes, limits, API catalog summary (operation counts per tag)
        and, once authenticated, the FMC version and accessible domains. Never returns credentials or tokens.
        Set check_connection=true to authenticate and verify the FMC version now."""
        return await _guard(tools.server_info(check_connection))

    @mcp.tool(name="fmc_list_operations", title="Search FMC API operations", annotations=ro)
    async def fmc_list_operations(
        search: str | None = None,
        tag: str | None = None,
        category: str | None = None,
        method: str | None = None,
        offset: int = 0,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Search the FMC 7.6.5 API catalog. `search` matches words in the operation ID, path and description
        (e.g. "network objects", "access rules", "deployable devices"). Filter by `tag` (e.g. Object, Policy,
        Devices, Deployment), `category` (read | write | deploy) or HTTP `method`. Returns operation IDs for
        fmc_describe_operation and the execute tools; `enabled` says whether the current configuration allows it."""
        return await _guard(_sync(tools.list_operations, search, tag, category, method, offset, limit))

    @mcp.tool(name="fmc_describe_operation", title="Describe an FMC API operation", annotations=ro)
    async def fmc_describe_operation(operation_id: str, schema_depth: int = 2) -> dict[str, Any]:
        """Show one operation's method, path, path/query/header parameters (with types and whether required),
        pagination support, request-body schema (expanded to `schema_depth`, 0-5) and Cisco's example body,
        plus which execute tool runs it."""
        return await _guard(_sync(tools.describe_operation, operation_id, schema_depth))

    @mcp.tool(name="fmc_describe_schema", title="Describe an FMC API schema", annotations=ro)
    async def fmc_describe_schema(schema_name: str, depth: int = 2) -> dict[str, Any]:
        """Expand a named schema from the catalog (as referenced by `$schema_ref` in fmc_describe_operation)."""
        return await _guard(_sync(tools.describe_schema, schema_name, depth))

    @mcp.tool(
        name="fmc_execute_read",
        title="Run a read-only FMC API operation (GET)",
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
    )
    async def fmc_execute_read(
        operation_id: str,
        path_params: dict[str, str] | None = None,
        query_params: dict[str, Any] | None = None,
        header_params: dict[str, str] | None = None,
        fetch_all: bool = False,
        max_items: int | None = None,
    ) -> dict[str, Any]:
        """Run a GET operation from the catalog. Only parameters the operation declares are accepted.
        path_params: e.g. {"objectId": "..."}; domainUUID is optional (default domain) and may be a domain name.
        query_params: e.g. {"filter": "nameOrValue:web", "expanded": true, "limit": 100, "offset": 0}.
        For list operations, set fetch_all=true to follow pages up to max_items (capped by server config);
        the result's `paging` shows total, whether it is complete, and next_offset to continue."""
        return await _guard(
            tools.execute_read(operation_id, path_params, query_params, header_params, fetch_all, max_items)
        )

    if settings.permissions.allow_writes:

        @mcp.tool(
            name="fmc_execute_write",
            title="Create, update or delete FMC configuration",
            annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True),
        )
        async def fmc_execute_write(
            operation_id: str,
            path_params: dict[str, str] | None = None,
            query_params: dict[str, Any] | None = None,
            header_params: dict[str, str] | None = None,
            body: dict[str, Any] | list[dict[str, Any]] | None = None,
            upload_files: dict[str, str] | None = None,
            dry_run: bool = False,
            confirm: bool = False,
        ) -> dict[str, Any]:
            """CHANGES FMC CONFIGURATION. Run a POST/PUT/DELETE operation from the catalog (not deployments).
            Changes are staged on the FMC and reach devices only when deployed. First call with dry_run=true to
            validate and show the exact request; then, only after the user explicitly approves that change,
            call again with confirm=true. Bodies are checked against the catalog schema; fields missing from the
            published schema are reported as schema_warnings. An array body requires query_params bulk=true.
            Multipart uploads take file names from the configured upload directory via upload_files.
            Timeouts on writes are NOT retried: on outcome_uncertain, read the object to check its state."""
            return await _guard(
                tools.execute_write(
                    operation_id, path_params, query_params, header_params, body, upload_files, dry_run, confirm
                )
            )

    if settings.permissions.allow_deployments:
        ids = ", ".join(sorted(DEPLOYMENT_OPERATIONS))

        @mcp.tool(
            name="fmc_execute_deployment",
            title="Deploy configuration or software to managed devices",
            annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True),
            description=(
                "PUSHES CHANGES TO PRODUCTION DEVICES. Runs one of: " + ids + ". "
                "These deploy pending policy, roll devices back, or start/cancel/retry/revert software upgrades, "
                "and can interrupt traffic. First call with dry_run=true and show the user the target devices; "
                "call with confirm=true only after explicit approval. Use fmc_execute_read with "
                "getDeployableDevice, getDeploymentDetail and the job-history operations to review and track."
            ),
        )
        async def fmc_execute_deployment(
            operation_id: str,
            path_params: dict[str, str] | None = None,
            query_params: dict[str, Any] | None = None,
            header_params: dict[str, str] | None = None,
            body: dict[str, Any] | list[dict[str, Any]] | None = None,
            dry_run: bool = False,
            confirm: bool = False,
        ) -> dict[str, Any]:
            return await _guard(
                tools.execute_deployment(operation_id, path_params, query_params, header_params, body, dry_run, confirm)
            )

    return mcp


async def _sync(fn, *args):
    return fn(*args)
