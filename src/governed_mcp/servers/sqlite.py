"""A SQLite server. Queries run on a read-only connection with an authorizer, a row cap and a
time limit; the one write tool exists only in readwrite mode and needs approval."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from governed_mcp.approval import ApprovalGate
from governed_mcp.audit import AuditLog
from governed_mcp.guard import Governor, Refused
from governed_mcp.policy import Policy

_READ = {
    sqlite3.SQLITE_SELECT,
    sqlite3.SQLITE_READ,
    sqlite3.SQLITE_FUNCTION,
    sqlite3.SQLITE_RECURSIVE,
}
_WRITE = {sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE}
_SYSTEM_TABLES = {"sqlite_master", "sqlite_schema", "sqlite_temp_master"}


def build_sqlite_server(
    db: str | Path,
    policy: Policy,
    audit: AuditLog,
    gate: ApprovalGate | None = None,
    *,
    timeout_seconds: float = 2.0,
) -> FastMCP:
    path = Path(db).resolve()
    if not path.is_file():
        raise ValueError(f"{path} is not a file")
    gov = Governor("sqlite", policy, audit, gate)
    mcp = FastMCP("governed-sqlite")
    allowed = {t.lower() for t in policy.allowed_tables}

    def authorizer(allow_actions: set[int]):  # type: ignore[no-untyped-def]
        def check(action, arg1, arg2, dbname, source):  # type: ignore[no-untyped-def]
            if action not in allow_actions:
                return sqlite3.SQLITE_DENY
            if action == sqlite3.SQLITE_READ and allowed:
                if (arg1 or "").lower() not in allowed:
                    return sqlite3.SQLITE_DENY
            if action in _WRITE and allowed and (arg1 or "").lower() not in allowed:
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        return check

    def connect(write: bool) -> sqlite3.Connection:
        uri = f"file:{path.as_posix()}?mode={'rw' if write else 'ro'}"
        conn = sqlite3.connect(uri, uri=True, timeout=timeout_seconds)
        if not write:
            conn.execute("PRAGMA query_only = ON")
        deadline = time.monotonic() + timeout_seconds

        def stop() -> int:
            return 1 if time.monotonic() > deadline else 0

        conn.set_progress_handler(stop, 10_000)
        return conn

    def visible_tables() -> list[str]:
        with connect(False) as conn:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
                "ORDER BY name"
            ).fetchall()
        return [r[0] for r in rows if not allowed or r[0].lower() in allowed]

    @mcp.tool()
    @gov.tool()
    def list_tables() -> str:
        """Names of the tables you may query."""
        return "\n".join(visible_tables()) or "(none)"

    @mcp.tool()
    @gov.tool()
    def describe_table(table: str) -> str:
        """Columns and types of one table."""
        if table not in visible_tables():  # exact match against real names: no injection possible
            raise Refused("unknown table")
        with connect(False) as conn:
            cols = conn.execute(f'PRAGMA table_info("{table}")').fetchall()
        return json.dumps([{"name": c[1], "type": c[2], "primary_key": bool(c[5])} for c in cols])

    @mcp.tool()
    @gov.tool()
    def query(sql: str) -> str:
        """Run ONE read-only SELECT. Returns JSON {columns, rows, truncated}."""
        with connect(False) as conn:
            conn.set_authorizer(authorizer(_READ))
            try:
                cur = conn.execute(sql)
                rows = cur.fetchmany(policy.max_rows + 1)
            except sqlite3.Warning as exc:  # more than one statement
                raise Refused("send exactly one statement") from exc
            except sqlite3.DatabaseError as exc:
                raise Refused(f"the query was refused or failed: {str(exc)[:120]}") from exc
            columns = [d[0] for d in cur.description or []]
        truncated = len(rows) > policy.max_rows
        return json.dumps(
            {
                "columns": columns,
                "rows": [list(r) for r in rows[: policy.max_rows]],
                "truncated": truncated,
            },
            default=str,
        )

    if policy.writable:

        @mcp.tool()
        @gov.tool(write=True)
        def execute(sql: str) -> str:
            """Run ONE INSERT, UPDATE or DELETE. A person must approve each call."""
            conn = connect(True)
            try:
                # SQLITE_TRANSACTION: Python opens one implicitly before an INSERT/UPDATE/DELETE
                conn.set_authorizer(authorizer(_READ | _WRITE | {sqlite3.SQLITE_TRANSACTION}))
                try:
                    cur = conn.execute(sql)
                except sqlite3.Warning as exc:
                    raise Refused("send exactly one statement") from exc
                except sqlite3.DatabaseError as exc:
                    raise Refused(f"the statement was refused or failed: {str(exc)[:120]}") from exc
                conn.commit()
                return f"{cur.rowcount} row(s) changed"
            finally:
                conn.close()

    return mcp
