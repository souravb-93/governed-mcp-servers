"""A tamper-evident audit log: JSON lines, each carrying the hash of the line before it.

Editing, deleting or reordering an entry breaks every hash after it, and `verify` says where.
Cutting entries off the *end* cannot be detected from the file alone; keep the latest hash
somewhere else (a ticket, a metric) if that matters.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _digest(prev: str, entry: dict[str, Any]) -> str:
    body = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256((prev + body).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path, *, clock: Any = None) -> None:
        self.path = Path(path)
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._last = self._tail_hash()

    def _tail_hash(self) -> str:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return GENESIS
        last = self.path.read_text(encoding="utf-8").splitlines()[-1]
        return str(json.loads(last)["hash"])

    def record(self, event: str, **fields: Any) -> str:
        """Append one entry and return its hash. Written and flushed before returning."""
        with self._lock:
            entry = {"at": self._clock().isoformat(timespec="milliseconds"), "event": event}
            entry.update(fields)
            line = {"prev": self._last, **entry}
            line["hash"] = _digest(self._last, entry)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(line, sort_keys=True, ensure_ascii=True) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            self._last = line["hash"]
            return str(line["hash"])


def verify(path: str | Path) -> tuple[bool, str]:
    """(True, summary) if the chain is intact, else (False, where it breaks)."""
    prev = GENESIS
    count = 0
    for number, raw in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), start=1):
        try:
            line = json.loads(raw)
            claimed, link = line.pop("hash"), line.pop("prev")
        except (ValueError, KeyError, AttributeError):
            return False, f"line {number} is not a valid entry"
        if link != prev:
            return False, f"line {number} does not follow the previous entry"
        if _digest(prev, line) != claimed:
            return False, f"line {number} was altered"
        prev, count = claimed, count + 1
    return True, f"{count} entries, chain intact, last hash {prev[:16]}"
