"""End-to-end: launch the server as a subprocess and talk MCP over stdio.

Only catalog tools are called, so no FMC is contacted.
"""

from __future__ import annotations

import json
import os
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def test_stdio_server_lists_tools_and_searches_catalog():
    env = {
        **os.environ,
        "FMC_HOST": "fmc.example.invalid",
        "FMC_USERNAME": "placeholder",
        "FMC_PASSWORD": "placeholder-password",
        "FMC_MCP_CONFIG": "",
    }
    params = StdioServerParameters(command=sys.executable, args=["-m", "fmc_mcp"], env=env)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            init = await session.initialize()
            assert "FMC" in (init.instructions or "")
            names = {t.name for t in (await session.list_tools()).tools}
            assert "fmc_execute_read" in names and "fmc_execute_write" not in names
            res = await session.call_tool("fmc_list_operations", {"search": "deployable", "category": "read"})
            assert not res.isError
            data = res.structuredContent or json.loads(res.content[0].text)
            assert any(o["operation_id"] == "getDeployableDevice" for o in data["operations"])
            res = await session.call_tool("fmc_execute_read", {"operation_id": "deleteHostObject"})
            assert res.isError and "operation_not_allowed" in res.content[0].text
