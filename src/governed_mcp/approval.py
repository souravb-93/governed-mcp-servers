"""Approval for risky tool calls, decided by a person outside the model's reach.

The model can ask for an action; it cannot approve one. Requests go to a folder, a human answers
with `governed-mcp approvals approve <id>` in a terminal, and the server reads the answer. There
is deliberately no MCP tool that approves anything.

An approval is bound to the exact tool and arguments (by hash), is used once, and expires.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

_ID = re.compile(r"^[0-9a-f]{32}$")


def request_hash(tool: str, args: dict[str, Any]) -> str:
    body = json.dumps({"tool": tool, "args": args}, sort_keys=True, default=str)
    return hashlib.sha256(body.encode()).hexdigest()


@dataclass(frozen=True)
class Decision:
    approved: bool
    reason: str = ""
    approver: str = ""


class ApprovalGate(Protocol):
    def ask(self, tool: str, args: dict[str, Any], summary: str) -> Decision: ...


class DenyAll:
    """The default: nothing risky runs unless a gate that can say yes is configured."""

    def ask(self, tool: str, args: dict[str, Any], summary: str) -> Decision:
        return Decision(False, "no approval gate is configured")


class StaticGate:
    """Always the same answer. For tests only."""

    def __init__(self, approved: bool) -> None:
        self.approved, self.asked = approved, []  # type: ignore[var-annotated]

    def ask(self, tool: str, args: dict[str, Any], summary: str) -> Decision:
        self.asked.append((tool, args))
        return Decision(self.approved, "static", "test")


class FileApprovalGate:
    def __init__(
        self,
        directory: str | Path,
        *,
        timeout_seconds: float = 300.0,
        poll_seconds: float = 0.5,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.dir = Path(directory)
        self.pending = self.dir / "pending"
        self.decided = self.dir / "decided"
        for d in (self.pending, self.decided):
            d.mkdir(parents=True, exist_ok=True)
        self.timeout, self.poll, self._clock, self._sleep = (
            timeout_seconds,
            poll_seconds,
            clock,
            sleep,
        )

    def ask(self, tool: str, args: dict[str, Any], summary: str) -> Decision:
        rid = uuid.uuid4().hex
        record = {
            "id": rid,
            "tool": tool,
            "summary": summary[:500],
            "hash": request_hash(tool, args),
        }
        tmp = self.pending / f"{rid}.part"
        tmp.write_text(json.dumps(record), encoding="utf-8")
        os.replace(tmp, self.pending / f"{rid}.json")
        deadline = self._clock() + self.timeout
        answer = self.decided / f"{rid}.json"
        while self._clock() < deadline:
            if answer.exists():
                data = json.loads(answer.read_text(encoding="utf-8"))
                answer.unlink()  # single use
                (self.pending / f"{rid}.json").unlink(missing_ok=True)
                if data.get("hash") != record["hash"]:
                    return Decision(False, "the approval does not match this request")
                return Decision(
                    bool(data.get("approved")), data.get("reason", ""), data.get("approver", "")
                )
            self._sleep(self.poll)
        (self.pending / f"{rid}.json").unlink(missing_ok=True)
        return Decision(False, "no decision before the timeout")

    # The calls below are what the human's terminal uses.
    def list_pending(self) -> list[dict[str, Any]]:
        return [
            json.loads(p.read_text(encoding="utf-8")) for p in sorted(self.pending.glob("*.json"))
        ]

    def decide(self, rid: str, approved: bool, approver: str, reason: str = "") -> None:
        if not _ID.match(rid):
            raise ValueError("not a request id")
        pending = self.pending / f"{rid}.json"
        if not pending.exists():
            raise FileNotFoundError("no such pending request (it may have timed out)")
        record = json.loads(pending.read_text(encoding="utf-8"))
        if not approver.strip():
            raise ValueError("name the approver")
        payload = {
            "approved": approved,
            "approver": approver,
            "reason": reason,
            "hash": record["hash"],
        }
        tmp = self.decided / f"{rid}.part"
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(tmp, self.decided / f"{rid}.json")
