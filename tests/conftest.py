import asyncio
from typing import Any

import pytest
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError


class Called:
    def __init__(self, ok: bool, text: str) -> None:
        self.ok, self.text = ok, text


def call(server: FastMCP, tool: str, **arguments: Any) -> Called:
    """Call a tool through the MCP server object, as a client would, and return its text."""
    try:
        result = asyncio.run(server.call_tool(tool, arguments))
    except ToolError as exc:
        return Called(False, str(exc))
    blocks = result[0] if isinstance(result, tuple) else result
    return Called(True, "".join(getattr(b, "text", "") for b in blocks))


def tool_names(server: FastMCP) -> set[str]:
    return {t.name for t in asyncio.run(server.list_tools())}


@pytest.fixture
def audit(tmp_path):
    from governed_mcp import AuditLog

    return AuditLog(tmp_path / "logs" / "audit.jsonl")
