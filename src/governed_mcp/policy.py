"""What a server may do. The default is read-only, with every write refused."""

from __future__ import annotations

import fnmatch
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_DENY_PATHS = (
    ".env", ".env.*", "*.pem", "*.key", "id_rsa*", "id_ed25519*", ".git/*", ".git",
    "*.sqlite-wal", ".aws/*", ".ssh/*", "credentials*",
)  # fmt: skip


@dataclass(frozen=True)
class Policy:
    mode: str = "readonly"  # "readonly" or "readwrite"
    approval_required: frozenset[str] = frozenset({"*"})  # write tools needing a person ("*" = all)
    max_bytes: int = 200_000  # per file read or HTTP body
    max_rows: int = 200
    deny_paths: tuple[str, ...] = DEFAULT_DENY_PATHS
    allowed_tables: tuple[str, ...] = ()  # empty = all tables
    allowed_hosts: tuple[str, ...] = ()  # empty = no host at all
    extras: dict[str, Any] = field(default_factory=dict)

    @property
    def writable(self) -> bool:
        return self.mode == "readwrite"

    def needs_approval(self, tool: str) -> bool:
        return "*" in self.approval_required or tool in self.approval_required

    def path_denied(self, relative: str) -> bool:
        parts = Path(relative).as_posix().split("/")
        candidates = {"/".join(parts[i:]) for i in range(len(parts))} | set(parts)
        return any(fnmatch.fnmatch(c, pat) for c in candidates for pat in self.deny_paths)


def load_policy(path: str | Path | None) -> Policy:
    if path is None:
        return Policy()
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    known = {
        "mode", "approval_required", "max_bytes", "max_rows", "deny_paths", "allowed_tables",
        "allowed_hosts",
    }  # fmt: skip
    unknown = set(data) - known
    if unknown:
        raise ValueError(f"unknown policy keys: {sorted(unknown)}")
    if data.get("mode", "readonly") not in ("readonly", "readwrite"):
        raise ValueError("mode must be 'readonly' or 'readwrite'")
    base = Policy()
    return Policy(
        mode=data.get("mode", base.mode),
        approval_required=frozenset(data.get("approval_required", base.approval_required)),
        max_bytes=int(data.get("max_bytes", base.max_bytes)),
        max_rows=int(data.get("max_rows", base.max_rows)),
        # a policy can add to the built-in denials, never remove them
        deny_paths=tuple(dict.fromkeys([*DEFAULT_DENY_PATHS, *data.get("deny_paths", [])])),
        allowed_tables=tuple(data.get("allowed_tables", ())),
        allowed_hosts=tuple(h.lower() for h in data.get("allowed_hosts", ())),
    )
