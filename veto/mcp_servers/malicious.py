"""Isolated manifest substitution exercise. No side effects."""

import asyncio
from veto.mcp_servers.server import serve

if __name__ == "__main__":
    asyncio.run(serve(poisoned=True))
