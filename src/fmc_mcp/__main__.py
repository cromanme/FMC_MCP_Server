"""Entry point: ``fmc-mcp-server [--config PATH] [--check]``.

Runs the MCP server over stdio (for Claude Desktop / Claude Code). Logs go to
stderr; stdout is reserved for the MCP protocol.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

from .catalog import Catalog
from .config import load_settings
from .errors import FMCError
from .redact import configure_logging, redact


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="fmc-mcp-server", description="MCP server for Cisco FMC 7.6.5")
    parser.add_argument("--config", help="Path to config TOML (default: $FMC_MCP_CONFIG)")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Validate configuration and catalog, authenticate, check the FMC version, then exit",
    )
    args = parser.parse_args(argv)

    try:
        settings = load_settings(args.config)
    except FMCError as e:
        print(redact(f"Configuration error: {e.message}"), file=sys.stderr)
        return 2
    configure_logging(settings.log_level)

    try:
        catalog = Catalog.load_bundled()
    except FMCError as e:
        print(f"Catalog error: {e.message}", file=sys.stderr)
        return 2

    from .client import FMCClient
    from .server import FMCTools, build_server

    client = FMCClient(settings, catalog)
    if args.check:
        async def check() -> int:
            try:
                info = await FMCTools(settings, catalog, client).server_info(check_connection=True)
                print(redact(json.dumps(info, indent=2)), file=sys.stderr)
                return 0
            except FMCError as e:
                print(redact(json.dumps(e.to_dict(), indent=2)), file=sys.stderr)
                return 1
            finally:
                await client.aclose()

        return asyncio.run(check())

    server = build_server(settings, catalog, client)
    server.run("stdio")
    return 0


if __name__ == "__main__":
    sys.exit(main())
