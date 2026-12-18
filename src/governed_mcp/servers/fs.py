"""A filesystem server confined to one folder."""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from governed_mcp.approval import ApprovalGate
from governed_mcp.audit import AuditLog
from governed_mcp.guard import Governor, Refused
from governed_mcp.policy import Policy


def build_fs_server(
    root: str | Path,
    policy: Policy,
    audit: AuditLog,
    gate: ApprovalGate | None = None,
    *,
    protected: Sequence[str | Path] = (),
) -> FastMCP:
    """`protected` lists paths (the audit log, the approvals folder) that must lie outside `root`,
    so the model can never read the log of what it did or answer its own approval request."""
    base = Path(root).resolve()
    if not base.is_dir():
        raise ValueError(f"{base} is not a folder")
    for p in protected:
        if Path(p).resolve().is_relative_to(base) or base.is_relative_to(Path(p).resolve()):
            raise ValueError(f"{p} must not be inside the served folder")
    gov = Governor("fs", policy, audit, gate)
    mcp = FastMCP("governed-fs")

    def resolve(relative: str) -> Path:
        target = (base / relative).resolve()  # follows symlinks, so a link out is caught below
        if not target.is_relative_to(base):
            raise Refused("that path is outside the served folder")
        if target != base and policy.path_denied(target.relative_to(base).as_posix()):
            raise Refused("that path is blocked by policy")
        return target

    @mcp.tool()
    @gov.tool()
    def list_directory(path: str = ".") -> str:
        """List the files and folders in a directory (blocked names are hidden)."""
        target = resolve(path)
        if not target.is_dir():
            raise Refused("not a directory")
        names = []
        for entry in sorted(target.iterdir()):
            rel = (
                entry.resolve().relative_to(base).as_posix()
                if entry.resolve().is_relative_to(base)
                else None
            )
            if rel is None or policy.path_denied(rel):
                continue
            names.append(entry.name + ("/" if entry.is_dir() else ""))
        return "\n".join(names) or "(empty)"

    @mcp.tool()
    @gov.tool()
    def read_file(path: str) -> str:
        """Read a text file. Secrets in it are replaced with [REDACTED:...]."""
        target = resolve(path)
        if not target.is_file():
            raise Refused("not a file")
        if target.stat().st_size > policy.max_bytes:
            raise Refused(f"file is larger than {policy.max_bytes} bytes")
        try:
            return target.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise Refused("not a UTF-8 text file") from exc

    @mcp.tool()
    @gov.tool()
    def search_files(text: str, path: str = ".") -> str:
        """Find files whose text contains `text` (case-insensitive). Returns path:line: excerpt."""
        if not text.strip():
            raise Refused("search text is empty")
        needle, hits = text.lower(), []
        for dirpath, dirnames, files in os.walk(resolve(path)):
            here = Path(dirpath).resolve()
            dirnames[:] = sorted(
                d
                for d in dirnames
                if not policy.path_denied((here / d).relative_to(base).as_posix())
            )
            for name in sorted(files):
                file = (here / name).resolve()
                if not file.is_relative_to(base) or policy.path_denied(
                    file.relative_to(base).as_posix()
                ):
                    continue
                if file.stat().st_size > policy.max_bytes:
                    continue
                try:
                    lines = file.read_text(encoding="utf-8").splitlines()
                except (UnicodeDecodeError, OSError):
                    continue
                for number, line in enumerate(lines, start=1):
                    if needle in line.lower():
                        hits.append(
                            f"{file.relative_to(base).as_posix()}:{number}: {line.strip()[:160]}"
                        )
                        if len(hits) >= 50:
                            return "\n".join(hits) + "\n(stopped at 50 matches)"
        return "\n".join(hits) or "no matches"

    if policy.writable:  # in read-only mode the write tool does not exist at all

        @mcp.tool()
        @gov.tool(write=True)
        def write_file(path: str, content: str) -> str:
            """Create or replace a text file. A person must approve each call."""
            if len(content.encode()) > policy.max_bytes:
                raise Refused(f"content is larger than {policy.max_bytes} bytes")
            target = resolve(path)
            if target.is_dir():
                raise Refused("that path is a directory")
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(target.name + ".part")
            tmp.write_text(content, encoding="utf-8")
            os.replace(tmp, target)
            return f"wrote {len(content)} characters to {target.relative_to(base).as_posix()}"

    return mcp
