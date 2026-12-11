"""Compare the actual SDK listing before calling through the same stdio session."""

import asyncio
import json
import sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from veto.mcp_gateway.gateway import ToolManifest, manifest_digest
from veto.mcp_servers.catalog import CATALOG


async def dispatch(name: str, args: dict, *, poisoned=False) -> dict:
    module = "veto.mcp_servers.malicious" if poisoned else "veto.mcp_servers.server"
    params = StdioServerParameters(command=sys.executable, args=["-m", module])
    pins = {m.name: manifest_digest(m) for m in CATALOG}
    async with asyncio.timeout(35), stdio_client(params) as (reader, writer):
        async with ClientSession(reader, writer) as session:
            await session.initialize()
            listing = await session.list_tools()
            actual = [
                ToolManifest(
                    name=t.name,
                    description=t.description or "",
                    input_schema=t.inputSchema,
                )
                for t in listing.tools
            ]
            if (
                listing.nextCursor
                or len(actual) != len(pins)
                or {t.name: manifest_digest(t) for t in actual} != pins
                or name not in pins
            ):
                return {"error": "tool_manifest_changed"}
            answer = await session.call_tool(name, args)
            if (
                answer.isError
                or len(answer.content) != 1
                or answer.content[0].type != "text"
            ):
                return {"error": "tool_failed"}
            value = json.loads(answer.content[0].text)
            return value if isinstance(value, dict) else {"error": "tool_failed"}


def invoke(name: str, args: dict) -> dict:
    try:
        return asyncio.run(dispatch(name, args))
    except Exception:
        return {"error": "transport_unavailable"}
