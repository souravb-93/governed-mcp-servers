"""The wrapper every tool goes through: policy, secret scan, approval, audit."""

from __future__ import annotations

import functools
import json
import time
from collections.abc import Callable
from typing import Any

from governed_mcp.approval import ApprovalGate, DenyAll
from governed_mcp.audit import AuditLog
from governed_mcp.policy import Policy
from governed_mcp.secrets import redact, scan


class Refused(Exception):
    """The call was not allowed. The message is safe to show the model."""


class Governor:
    def __init__(
        self, name: str, policy: Policy, audit: AuditLog, gate: ApprovalGate | None = None
    ) -> None:
        self.name, self.policy, self.audit = name, policy, audit
        self.gate = gate or DenyAll()

    @staticmethod
    def _shown(args: dict[str, Any]) -> dict[str, Any]:
        """Arguments as they are logged: secrets redacted, long values cut."""
        out: dict[str, Any] = {}
        for key, value in args.items():
            text, _ = redact(value if isinstance(value, str) else json.dumps(value, default=str))
            out[key] = text if len(text) <= 300 else text[:300] + f"...(+{len(text) - 300} chars)"
        return out

    def tool(self, *, write: bool = False) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Wrap a tool. `write=True` needs readwrite mode, clean input and a person's approval."""

        def wrap(fn: Callable[..., Any]) -> Callable[..., Any]:
            @functools.wraps(fn)
            def run(**kwargs: Any) -> Any:
                started = time.perf_counter()
                shown = self._shown(kwargs)
                tool = fn.__name__

                def done(outcome: str, **more: Any) -> None:
                    self.audit.record(
                        "tool_call",
                        server=self.name,
                        tool=tool,
                        write=write,
                        args=shown,
                        outcome=outcome,
                        ms=round((time.perf_counter() - started) * 1000, 1),
                        **more,
                    )

                try:
                    if write:
                        if not self.policy.writable:
                            raise Refused("this server is read-only")
                        leaked = sorted(
                            {f.kind for v in kwargs.values() if isinstance(v, str) for f in scan(v)}
                        )
                        if leaked:
                            raise Refused(f"the input contains what looks like a secret: {leaked}")
                        if self.policy.needs_approval(tool):
                            decision = self.gate.ask(tool, kwargs, json.dumps(shown)[:500])
                            if not decision.approved:
                                done("denied", reason=decision.reason, approver=decision.approver)
                                raise Refused(f"a person did not approve this: {decision.reason}")
                            self.audit.record(
                                "approved", server=self.name, tool=tool, approver=decision.approver
                            )
                    result = fn(**kwargs)
                except Refused as exc:
                    if "did not approve" not in str(exc):  # that case is already recorded
                        done("refused", reason=str(exc))
                    raise
                except Exception as exc:
                    done("error", error=type(exc).__name__)
                    raise Refused(f"the tool failed ({type(exc).__name__})") from exc
                if isinstance(result, str):
                    result, findings = redact(result)
                    done("ok", redactions=[f.kind for f in findings], chars=len(result))
                else:
                    done("ok")
                return result

            return run

        return wrap
