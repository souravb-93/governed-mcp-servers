"""Talks to a real server process over stdio with the MCP client, the way a desktop app would."""

import asyncio
import os
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SRC = str(Path(__file__).parent.parent / "src")


async def session_run(root: Path, audit: Path, approvals: Path):
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "governed_mcp.cli",
            "fs",
            str(root),
            "--audit",
            str(audit),
            "--approvals",
            str(approvals),
        ],  # fmt: skip
        env={**os.environ, "PYTHONPATH": SRC},
    )
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        tools = {t.name for t in (await session.list_tools()).tools}
        got = await session.call_tool("read_file", {"path": "hello.txt"})
        bad = await session.call_tool("read_file", {"path": "../secret.txt"})
        return tools, got, bad


def test_a_real_server_process_serves_reads_and_refuses_escapes(tmp_path: Path) -> None:
    root = tmp_path / "served"
    root.mkdir()
    (root / "hello.txt").write_text("hi there", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("nope", encoding="utf-8")
    audit, approvals = tmp_path / "logs" / "audit.jsonl", tmp_path / "approvals"
    tools, got, bad = asyncio.run(session_run(root, audit, approvals))
    assert tools == {"list_directory", "read_file", "search_files"}  # read-only by default
    assert got.content[0].text == "hi there" and not got.isError
    assert bad.isError and "outside" in bad.content[0].text
    from governed_mcp import verify

    ok, message = verify(audit)
    assert ok and "3 entries" in message  # server_started plus the two calls
