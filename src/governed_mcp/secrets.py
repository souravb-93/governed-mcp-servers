"""Finds credentials in text, so they are never sent to a model and never written by one."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("github_fine_grained", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{50,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("openai_style_key", re.compile(r"\bsk-[A-Za-z0-9]{32,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe_key", re.compile(r"\b[sr]k_(?:live|test)_[0-9A-Za-z]{20,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    (
        "url_credentials",
        re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]{3,}@[^\s/]+", re.IGNORECASE),
    ),
    (
        "assigned_secret",
        re.compile(
            r"(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)"
            r"\s*[:=]\s*['\"]?([^\s'\"]{8,})"
        ),
    ),
)


@dataclass(frozen=True)
class Finding:
    kind: str
    start: int
    end: int


def _entropy(s: str) -> float:
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def _looks_like_placeholder(value: str) -> bool:
    low = value.lower()
    return (
        low.startswith(("<", "${", "{{", "%("))
        or low in {"changeme", "password", "example", "xxxxxxxx", "********"}
        or len(set(low)) <= 3
    )


def scan(text: str) -> list[Finding]:
    """Every credential-looking span, sorted and non-overlapping."""
    found: list[Finding] = []
    for kind, pattern in _PATTERNS:
        for m in pattern.finditer(text):
            if kind == "assigned_secret":
                value = m.group(1)
                if _looks_like_placeholder(value):
                    continue
                found.append(Finding(kind, m.start(1), m.end(1)))
            else:
                found.append(Finding(kind, m.start(), m.end()))
    for m in re.finditer(r"\b[A-Za-z0-9+/_-]{32,}={0,2}\b", text):  # long random-looking tokens
        token = m.group(0)
        if _entropy(token) >= 4.2 and not any(f.start <= m.start() < f.end for f in found):
            found.append(Finding("high_entropy_token", m.start(), m.end()))
    found.sort(key=lambda f: (f.start, -f.end))
    merged: list[Finding] = []
    for f in found:
        if merged and f.start < merged[-1].end:
            continue
        merged.append(f)
    return merged


def redact(text: str) -> tuple[str, list[Finding]]:
    """Replace every finding with [REDACTED:kind]. Returns the new text and what was found."""
    findings = scan(text)
    out, last = [], 0
    for f in findings:
        out.append(text[last : f.start])
        out.append(f"[REDACTED:{f.kind}]")
        last = f.end
    out.append(text[last:])
    return "".join(out), findings
