"""governed-mcp fs ./project --policy policy.toml        run a server over stdio
governed-mcp sqlite ./data.db
governed-mcp http --policy policy.toml
governed-mcp approvals list|approve|deny ID --by NAME  answer a pending request (a person does this)
governed-mcp audit verify audit.jsonl
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from governed_mcp.approval import FileApprovalGate
from governed_mcp.audit import AuditLog, verify
from governed_mcp.policy import load_policy


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="governed-mcp")
    sub = p.add_subparsers(dest="command", required=True)

    def server_args(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--policy", help="TOML policy; without it the server is read-only")
        sp.add_argument("--audit", default="audit.jsonl")
        sp.add_argument("--approvals", default="approvals")
        sp.add_argument("--approval-timeout", type=float, default=300.0)

    fs = sub.add_parser("fs")
    fs.add_argument("root")
    server_args(fs)
    sq = sub.add_parser("sqlite")
    sq.add_argument("db")
    server_args(sq)
    ht = sub.add_parser("http")
    server_args(ht)

    ap = sub.add_parser("approvals")
    ap.add_argument("action", choices=["list", "approve", "deny"])
    ap.add_argument("id", nargs="?")
    ap.add_argument("--by", help="your name, recorded with the decision")
    ap.add_argument("--reason", default="")
    ap.add_argument("--dir", default="approvals")
    au = sub.add_parser("audit")
    au.add_argument("action", choices=["verify"])
    au.add_argument("path")
    args = p.parse_args(argv)

    if args.command == "audit":
        ok, message = verify(args.path)
        print(("OK: " if ok else "BROKEN: ") + message)
        return 0 if ok else 1
    if args.command == "approvals":
        gate = FileApprovalGate(args.dir)
        if args.action == "list":
            for item in gate.list_pending():
                print(f"{item['id']}  {item['tool']}  {item['summary']}")
            return 0
        if not args.id or not args.by:
            print("give the request id and --by NAME", file=sys.stderr)
            return 2
        gate.decide(args.id, args.action == "approve", args.by, args.reason)
        print(f"{args.action}d {args.id}")
        return 0

    policy = load_policy(args.policy)
    audit = AuditLog(args.audit)
    gate = FileApprovalGate(args.approvals, timeout_seconds=args.approval_timeout)
    protected = [Path(args.audit), Path(args.approvals)]
    if args.command == "fs":
        from governed_mcp.servers.fs import build_fs_server

        server = build_fs_server(args.root, policy, audit, gate, protected=protected)
    elif args.command == "sqlite":
        from governed_mcp.servers.sqlite import build_sqlite_server

        server = build_sqlite_server(args.db, policy, audit, gate)
    else:
        from governed_mcp.servers.http import build_http_server

        server = build_http_server(policy, audit, gate)
    audit.record("server_started", command=args.command, mode=policy.mode)
    server.run()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
