# FMC MCP Server

An [MCP](https://modelcontextprotocol.io) server that lets Claude work with **Cisco Secure Firewall
Management Center (FMC) 7.6.5** through its REST API. It is built with the official Python MCP SDK
and runs locally over **stdio**, so it works when the FMC is reachable only from your private network.

The server covers **all 1,221 operations** in the version-matched Cisco OpenAPI catalog
(`src/fmc_mcp/spec/fmc_oas3_7.6.5.json`) through an operation-ID dispatcher. It does not accept URLs
or paths from callers. Every request is a catalog operation, and its parameters and body are checked
against the catalog before anything is sent.

> **Start read-only.** Writes and deployments are off by default. Each is enabled separately and
> adds its own tool.

---

## Contents

- [Safety model](#safety-model)
- [Requirements](#requirements)
- [Install](#install)
- [Configure](#configure)
- [Verify the connection](#verify-the-connection)
- [Connect Claude](#connect-claude)
- [Tools](#tools)
- [Enabling writes and deployments](#enabling-writes-and-deployments)
- [Limits, retries and errors](#limits-retries-and-errors)
- [Testing](#testing)
- [Live verification on a non-production FMC](#live-verification-on-a-non-production-fmc)
- [Notes on the API catalog](#notes-on-the-api-catalog)
- [Project layout](#project-layout)
- [Troubleshooting](#troubleshooting)

---

## Safety model

| Control | Behaviour |
|---|---|
| Fixed host | The FMC address comes only from local configuration. It must use HTTPS and has no path. Redirects are never followed, and proxy/CA environment variables are ignored. |
| Catalog-only requests | Tools take an `operation_id` from the bundled 7.6.5 spec. The spec's SHA-256 is pinned, and the server refuses to start if the file was changed. |
| Parameter validation | Only declared path, query and header parameters are accepted, each with type checks. Path values are limited to safe characters and percent-encoded, so `..`, `/`, `?`, `#` and control characters are rejected. Required parameters are enforced. |
| Body validation | Bodies are checked against the operation's schema. Type mismatches are rejected. Fields that are missing from Cisco's published schema are returned as `schema_warnings` (see [notes](#notes-on-the-api-catalog)). |
| Read-only default | Only GET operations run unless `allow_writes` or `allow_deployments` is set. Mutating tools are **not registered at all** when disabled, and the policy is checked again on every call. |
| Separate deployment switch | Deploy, rollback and upgrade operations need `allow_deployments`. `allow_writes` alone doesn't enable them. |
| Two-step writes | Mutating tools need `confirm=true`. `dry_run=true` shows the exact request without sending it. |
| Allow/deny lists | `write_allowlist` restricts writes to named operations. `deny_operations` blocks any operation, including reads. |
| Secrets | Credentials and tokens are never returned by tools. Logs go to stderr with secrets redacted, and tool error text is redacted too. |
| TLS | Certificates are always verified, against the system trust store or a configured CA bundle. Verification can't be disabled. |
| Version check | Before the first request, the FMC version is checked against the catalog (7.6). By default a mismatch blocks all requests. |
| Uploads/downloads | Multipart uploads read only plain file names inside a configured `upload_dir`. Binary downloads are written only to a configured `download_dir`. |

---

## Requirements

- Python 3.10 or later. [uv](https://docs.astral.sh/uv/) is recommended; pip works too.
- Network access from the machine running Claude to the FMC's HTTPS port.
- An FMC user for the API. Use a **dedicated** account with the least privilege you need, such as a
  read-only role for read-only use. FMC allows one REST session per user, and logging in elsewhere
  with the same account invalidates the server's token.
- This server supports **on-premises FMC** token authentication. Cloud-delivered FMC (cdFMC) uses a
  different authentication scheme and isn't supported.

## Install

```bash
git clone <this repository> FMC_MCP_Server
cd FMC_MCP_Server
uv sync                      # creates .venv and installs the package and dev dependencies
```

With pip:

```bash
python -m venv .venv
.venv\Scripts\activate       # Windows  (macOS/Linux: source .venv/bin/activate)
pip install -e .
```

## Configure

1. Copy [`config.example.toml`](config.example.toml) to a private location **outside the repository**,
   for example `%APPDATA%\fmc-mcp\config.toml` on Windows or `~/.config/fmc-mcp/config.toml` on
   macOS/Linux. Restrict it to your user (`chmod 600` on macOS/Linux).
2. Set `fmc.host`, plus `fmc.ca_cert` if the FMC certificate comes from a private CA or is self-signed.
   To trust a self-signed certificate, export it as PEM and point `ca_cert` at it.
3. Provide the credentials in one of these ways:
   - in the config file (`fmc.username`, `fmc.password`), or
   - as environment variables `FMC_USERNAME` and `FMC_PASSWORD`. These override the file.

Every `[fmc]` setting can come from the environment: `FMC_HOST`, `FMC_USERNAME`, `FMC_PASSWORD`,
`FMC_CA_CERT`, `FMC_DOMAIN`. Other environment variables: `FMC_MCP_CONFIG` (config path),
`FMC_MCP_ALLOW_WRITES`, `FMC_MCP_ALLOW_DEPLOYMENTS`, `FMC_MCP_LOG_LEVEL`.

All settings and their defaults are documented in `config.example.toml`.

## Verify the connection

```bash
uv run fmc-mcp-server --config <path-to-config.toml> --check
```

This authenticates, checks the FMC version, and prints a summary to stderr: host, mode, domains and
version. No credentials or tokens are printed. The command exits with 0 on success, 1 on an FMC or
connection error, and 2 on a configuration error.

## Connect Claude

### Claude Desktop

Edit `claude_desktop_config.json`:
- Windows: `%APPDATA%\Claude\claude_desktop_config.json`
- macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`

Then add the server, adjusting the paths. A copy is in
[`claude_desktop_config.example.json`](claude_desktop_config.example.json).

```json
{
  "mcpServers": {
    "fmc": {
      "command": "uv",
      "args": [
        "--directory", "C:\\path\\to\\FMC_MCP_Server",
        "run", "fmc-mcp-server",
        "--config", "C:\\Users\\<you>\\AppData\\Roaming\\fmc-mcp\\config.toml"
      ]
    }
  }
}
```

If `uv` isn't on Claude Desktop's PATH, use the full path to `uv.exe`, or run the installed script
directly: `"command": "C:\\path\\to\\FMC_MCP_Server\\.venv\\Scripts\\fmc-mcp-server.exe"` with
`"args": ["--config", "..."]`. On macOS/Linux the script is `.venv/bin/fmc-mcp-server`.

Restart Claude Desktop. The `fmc` tools then appear in the tools menu.

> You can put credentials in an `"env": {...}` block in `claude_desktop_config.json`, but that file is
> plain text. A permission-restricted config file, or user-level environment variables, is preferable.

### Claude Code

```bash
claude mcp add fmc -- uv --directory /path/to/FMC_MCP_Server run fmc-mcp-server --config /path/to/config.toml
```

## Tools

| Tool | Available | Purpose |
|---|---|---|
| `fmc_server_info` | always | Host, mode, limits, catalog counts by tag, and the FMC version and domains once authenticated. `check_connection=true` authenticates now. |
| `fmc_list_operations` | always | Search the catalog by words (`search`), `tag`, `category` (`read`/`write`/`deploy`) or `method`. Shows whether each operation is enabled. |
| `fmc_describe_operation` | always | Parameters, pagination, body schema (depth 0–5), Cisco's example body, and which tool runs the operation. |
| `fmc_describe_schema` | always | Expands a named schema referenced by an operation. |
| `fmc_execute_read` | always | Runs a **GET** operation. `fetch_all=true` pages through lists up to `max_items`. |
| `fmc_execute_write` | `allow_writes` | Runs a POST/PUT/DELETE operation, excluding deployments. Supports `dry_run` and requires `confirm`. |
| `fmc_execute_deployment` | `allow_deployments` | Runs `createDeploymentRequest`, `createRollbackRequest`, `createUpgrade`, `createCancelUpgrade`, `createRetryUpgrade` or `createRevertUpgrade`. Supports `dry_run` and requires `confirm`. |

Common arguments:

- `path_params`, for example `{"objectId": "..."}`. You can omit **`domainUUID`**: the configured
  `fmc.domain` or the user's default domain is used. You can also give a domain **name**
  (`"Global/Child"`); it must be a domain the user can access.
- `query_params`: only parameters the operation declares, for example
  `{"filter": "nameOrValue:web", "expanded": true, "limit": 100}`.
- `header_params`: only `ticket-id`, for change-management tickets.
- `body`: a JSON object, or an array with `query_params: {"bulk": true}` for bulk operations.
- `upload_files` (multipart operations): `{"payloadFile": "list.txt"}`, a plain file name inside
  `permissions.upload_dir`.

Example prompts:

- *"Which FTD devices does the FMC manage, and what version is each running?"*
- *"Find network objects whose name or value contains 10.20."*
- *"Show the access rules in policy 'Branch-ACP' with their actions."*
- *"Which devices have pending changes waiting to be deployed?"*

## Enabling writes and deployments

```toml
[permissions]
allow_writes = true                                  # registers fmc_execute_write
write_allowlist = ["createMultipleHostObject",       # optional: only these writes
                   "updateHostObject"]
allow_deployments = false                            # registers fmc_execute_deployment when true
deny_operations = ["deleteDevice"]                   # optional: always refused
```

The server checks the operation IDs in these lists against the catalog when it starts. The write
allowlist can't contain read or deployment operations.

Write flow: Claude calls the tool with `dry_run=true`, which returns `would_send` (method, path,
query and body) along with any `schema_warnings`. Claude shows that to you, and only after you
approve does it call again with `confirm=true`. Your MCP client's own per-tool approval prompt is an
extra layer on top of this.

Changes made with `fmc_execute_write` are staged on the FMC. They reach devices only through a
deployment, which needs `allow_deployments` or the FMC UI.

## Limits, retries and errors

| Situation | GET | POST / PUT / DELETE |
|---|---|---|
| HTTP 401 | Re-authenticate once, retry once | Same; FMC rejected the request before processing it |
| HTTP 429 | Back off (honours `Retry-After`) and retry | Same; the request wasn't processed |
| Connect failure / connect timeout | Retry up to `read_retries` | **Not retried**; error `connection_error` (request not sent) |
| Read/write timeout, dropped connection | Retry up to `read_retries` | **Not retried**; `outcome_uncertain: true` |
| HTTP 502/503/504 | Retry up to `read_retries` | **Not retried**; `outcome_uncertain: true` |
| TLS verification failure | Not retried; `tls_error` | Same |

- **429 backoff** is bounded by `max_rate_limit_retries`, by `max_backoff_seconds` per wait (a longer
  `Retry-After` fails immediately), and by `max_total_backoff_seconds` per request.
- **Client-side pacing** uses a token bucket (`requests_per_minute`, default 100, below FMC's 120)
  and a concurrency cap (`max_concurrency`, default 4, below FMC's 10 per IP). Token requests go
  through the same limits.
- **Timeouts**: separate connect, read, write and pool timeouts.
- **Response size**: each HTTP response is streamed and aborted beyond `max_response_bytes`. Tool
  output is capped at `max_output_bytes`. List results are trimmed with a `next_offset` to continue
  from.
- **Pagination**: list operations return `paging` with `total`, `complete` and `next_offset`.
  `fetch_all` follows pages by offset; server-provided `next` URLs are never followed. It stops at
  `max_items` or `max_pages`.
- **Token lifecycle**: the token is refreshed 5 minutes before its 30-minute expiry, at most 3 times,
  then a new token is generated. Refreshes are serialized, so concurrent calls share one renewal.
  Invalid credentials fail at once without retries, to avoid account lockout.

Errors are MCP tool errors (`isError`) whose text is JSON:

```json
{"error": {"kind": "conflict", "message": "Object with name 'web' already exists", "retryable": false,
           "http_status": 409, "operation_id": "createMultipleHostObject",
           "details": {"fmc_messages": ["Object with name 'web' already exists"], "fmc_category": "VALIDATION"}}}
```

Error kinds: `validation_error` (nothing sent), `operation_not_allowed`, `authentication_error`,
`permission_denied`, `not_found`, `conflict`, `bad_request`, `rate_limited`, `server_error`,
`timeout`, `connection_error`, `tls_error`, `response_too_large`, `version_mismatch`,
`unexpected_response`, `config_error`, `internal_error`.

## Testing

All tests run against a mock FMC (`httpx.MockTransport`) with a fake clock. No network is used.

```bash
uv run pytest
```

| File | Covers |
|---|---|
| `tests/test_auth.py` | token generation, domain discovery, serialized concurrent generation and refresh, refresh cap, fallback to regenerate, 401 re-auth (single and concurrent), bad credentials not retried, secrets absent from results and logs |
| `tests/test_pagination.py` | single page, `fetch_all`, `max_items`, `max_pages`, server-side caps, offsets, output trimming, refusing to follow foreign `next` links |
| `tests/test_ratelimit.py` | `Retry-After` (seconds and dates), exponential backoff caps, retry count and total budget, 429 on writes, token-bucket pacing, concurrency cap |
| `tests/test_timeouts_errors.py` | GET retries, no retries for ambiguous writes, 5xx on writes, TLS failures, response-size limits, error mapping for each status, redirects, binary downloads, domain resolution, version check |
| `tests/test_write_restrictions.py` | read-only tool list over MCP, separate write/deploy switches, cross-tool refusal, dry-run/confirm, allow and deny lists, policy validation, structured MCP errors |
| `tests/test_catalog.py` | all 1,221 operations present and categorised, pinned spec hash, parameter and path-injection validation, bodies, Cisco's own examples accepted, upload directory confinement |
| `tests/test_config.py` | host validation, TLS can't be disabled, env overrides, bounds, the example config |
| `tests/test_stdio.py` | the real server process over stdio with the SDK client |

## Live verification on a non-production FMC

Run live checks against a **lab or staging FMC only**.

1. Create a dedicated API user on the lab FMC, with a read-only role first.
2. Run `fmc-mcp-server --config lab.toml --check` and confirm the version is 7.6.x and the domains
   are listed.
3. Connect Claude Desktop and run read-only prompts: list devices, list network objects with
   `fetch_all`, and get one object by ID.
4. Check paging: list an object type that has more items than `limit`, and check `next_offset` and
   `complete`.
5. To test writes, give the user a write-capable role. Set `allow_writes = true` with a
   `write_allowlist` covering, for example, `createMultipleHostObject`, `updateHostObject` and
   `deleteHostObject`. Create, update and delete a test host object. Try `dry_run` first.
6. To test deployments, set `allow_deployments = true` on the lab only. Deploy to a lab device and
   track progress with `getDeploymentDetail` and the job-history reads.
7. To exercise rate limiting, lower `requests_per_minute` and run a broad `fetch_all`, then watch
   stderr for pacing and backoff messages.

## Notes on the API catalog

- **Source of truth**: `src/fmc_mcp/spec/fmc_oas3_7.6.5.json`, as supplied, with SHA-256
  `90a170d5…73965d`, pinned in `catalog.py`. It has 1,221 operations: 616 read, 599 write and
  6 deployment.
- **Authentication endpoints** (`/api/fmc_platform/v1/auth/generatetoken` and `refreshtoken`) aren't
  in the OpenAPI catalog. The server uses them only for authentication, as the FMC REST API Quick
  Start Guide documents, and no tool can call them.
- **Body schemas are incomplete.** Several Cisco request examples use fields their published schemas
  omit, such as `newComments` on access rules. Unknown fields are therefore reported as
  `schema_warnings`, not rejected. Values that FMC coerces, such as `"true"` or `"10"` given as
  strings, are accepted. Every request example in the spec passes validation, except 38 that contain
  template placeholders such as `"true/false"` or `"1440 (range:- 30-10080)"`.
- **Spec defects kept as published**: `getDeviceTemplateObjectOverrides` and
  `updateDeviceTemplateObjectOverrides` repeat `{containerUUID}` in their path and declare an unused
  `objectId`. The server uses the path exactly as published, with the same value in both places, and
  flags this in `fmc_describe_operation` (`catalog_notes`). These two operations may not work as
  Cisco intended.
- **Classification**: GET is read; the six operations listed under
  [Tools](#tools) are deploy; every other POST/PUT/DELETE is write. Some POSTs only query data, such
  as `createPendingChangesRequest` or packet-tracer runs. They are still treated as writes, to stay
  conservative.

## Project layout

```
pyproject.toml                    dependencies, entry point, pytest config
config.example.toml               documented example configuration (placeholders only)
claude_desktop_config.example.json
src/fmc_mcp/
  __main__.py                     CLI: stdio server, --check
  server.py                       MCP tools, permission policy, output limits
  catalog.py                      spec loading, classification, parameter/body validation
  client.py                       HTTP: TLS, limits, retries, pagination, size caps, version check
  auth.py                         token generate/refresh, serialized renewal, domains
  ratelimit.py                    token bucket, Retry-After parsing, backoff
  config.py                       TOML + env loading and validation
  errors.py                       structured error types and HTTP status mapping
  redact.py                       secret redaction and stderr logging
  spec/fmc_oas3_7.6.5.json        the Cisco API catalog
tests/                            mock-FMC test suite
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `tls_error` | Set `fmc.ca_cert` to the PEM of the CA that issued the FMC certificate. The certificate name must match `fmc.host`. |
| `authentication_error` at startup | Check the credentials, and make sure no one else is using the same FMC account. |
| Token keeps being invalidated | Another session is logging in with the same user. Use a dedicated API user. |
| `version_mismatch` | The FMC isn't 7.6.x, so this catalog doesn't match it. Use a catalog for your version, or set `version_check = "warn"` only if you accept the risk. |
| `rate_limited` | Lower `requests_per_minute` or `max_concurrency`, or narrow queries with filters. |
| `response_too_large` | Use a smaller `limit` or a `filter`, or raise `http.max_response_bytes`. |
| Tools missing in Claude Desktop | Check the `command` path, then the MCP logs (Claude Desktop → Settings → Developer). The server logs to stderr. |
