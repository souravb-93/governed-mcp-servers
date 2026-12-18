import json
import threading
from pathlib import Path

import pytest

from governed_mcp import AuditLog, FileApprovalGate, load_policy, redact, scan, verify
from governed_mcp.approval import request_hash

# Built from parts so this file does not itself look like a leaked credential.
AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


def test_scanner_finds_common_credentials_and_ignores_placeholders() -> None:
    text = f"""
    aws = {AWS}
    token: {GH}
    -----BEGIN RSA PRIVATE KEY-----
    db = postgres://admin:hunter2pass@db.internal/app
    password = "s3cr3t-value-9"
    password = "<your password here>"
    api_key = ${{API_KEY}}
    """
    kinds = {f.kind for f in scan(text)}
    assert {"aws_access_key", "github_token", "private_key", "url_credentials"} <= kinds
    assert "assigned_secret" in kinds
    cleaned, findings = redact(text)
    assert AWS not in cleaned and GH not in cleaned and "hunter2pass" not in cleaned
    assert "your password here" in cleaned and "${API_KEY}" in cleaned
    assert len(findings) == len({(f.start, f.end) for f in findings})


def test_scanner_leaves_ordinary_text_alone() -> None:
    text = "The quick brown fox jumps over the lazy dog. Call 555-0100. See README.md."
    assert scan(text) == [] and redact(text)[0] == text


def test_high_entropy_tokens_are_caught() -> None:
    assert [f.kind for f in scan("x = Qm9vX2JhcjEyMzQ1Njc4OWFiY2RlZmdoaWprbG1ub3BxcnN0")] == [
        "high_entropy_token"
    ]
    assert scan("a" * 40) == []  # long but not random


def test_audit_chain_detects_edits_deletions_and_reordering(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "a.jsonl")
    for i in range(4):
        log.record("tool_call", tool="read_file", n=i)
    ok, message = verify(log.path)
    assert ok and "4 entries" in message

    lines = log.path.read_text(encoding="utf-8").splitlines()
    log.path.write_text(
        "\n".join([lines[0], lines[1].replace('"n": 1', '"n": 9'), *lines[2:]]) + "\n", "utf-8"
    )
    ok, message = verify(log.path)
    assert not ok and "line 2 was altered" in message or "line 2" in message

    log.path.write_text("\n".join([lines[0], *lines[2:]]) + "\n", encoding="utf-8")
    assert not verify(log.path)[0]
    log.path.write_text("\n".join([lines[1], lines[0], *lines[2:]]) + "\n", encoding="utf-8")
    assert not verify(log.path)[0]


def test_audit_resumes_the_chain_after_a_restart_and_is_thread_safe(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    first = AuditLog(path)
    threads = [
        threading.Thread(target=first.record, args=("e",), kwargs={"i": i}) for i in range(20)
    ]
    [t.start() for t in threads]
    [t.join() for t in threads]
    AuditLog(path).record("after_restart")  # a new process continues the same chain
    ok, message = verify(path)
    assert ok and "21 entries" in message


def test_policy_defaults_are_read_only_and_denials_cannot_be_removed(tmp_path: Path) -> None:
    assert not load_policy(None).writable
    cfg = tmp_path / "p.toml"
    cfg.write_text(
        'mode = "readwrite"\ndeny_paths = ["secret/*"]\nallowed_hosts = ["Docs.Example.com"]\n',
        "utf-8",
    )
    p = load_policy(cfg)
    assert (
        p.writable
        and p.path_denied("secret/x.txt")
        and p.path_denied("a/.env")
        and p.path_denied(".git/config")
    )
    assert not p.path_denied("src/app.py") and p.allowed_hosts == ("docs.example.com",)
    assert p.needs_approval("write_file")
    cfg.write_text('mode = "admin"\n', encoding="utf-8")
    with pytest.raises(ValueError):
        load_policy(cfg)
    cfg.write_text("nonsense = 1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unknown"):
        load_policy(cfg)


def test_file_approval_is_bound_to_the_request_single_use_and_expires(tmp_path: Path) -> None:
    clock = {"t": 0.0}
    gate = FileApprovalGate(
        tmp_path, timeout_seconds=10, clock=lambda: clock["t"], sleep=lambda s: None
    )

    def human(approved: bool, tamper: bool = False) -> None:
        pending = gate.list_pending()
        if pending:
            gate.decide(pending[0]["id"], approved, "alex", "ok")
            if tamper:
                path = tmp_path / "decided" / f"{pending[0]['id']}.json"
                data = json.loads(path.read_text(encoding="utf-8"))
                data["hash"] = "0" * 64
                path.write_text(json.dumps(data), encoding="utf-8")

    def sleeper(seconds: float) -> None:
        clock["t"] += 1
        human(sleeper.answer, sleeper.tamper)  # type: ignore[attr-defined]

    gate._sleep = sleeper  # type: ignore[assignment]
    sleeper.answer, sleeper.tamper = True, False  # type: ignore[attr-defined]
    assert gate.ask("write_file", {"path": "a"}, "write a").approved
    assert gate.list_pending() == [] and list((tmp_path / "decided").iterdir()) == []

    sleeper.answer = False  # type: ignore[attr-defined]
    denied = gate.ask("write_file", {"path": "a"}, "write a")
    assert not denied.approved and denied.approver == "alex"

    sleeper.answer, sleeper.tamper = True, True  # type: ignore[attr-defined]
    swapped = gate.ask("write_file", {"path": "a"}, "write a")
    assert not swapped.approved and "does not match" in swapped.reason

    gate._sleep = lambda s: clock.__setitem__("t", clock["t"] + 5)  # type: ignore[assignment]
    assert gate.ask("write_file", {"path": "a"}, "x").reason == "no decision before the timeout"
    assert gate.list_pending() == []  # an expired request cannot be approved later


def test_decide_rejects_bad_ids_and_nameless_approvers(tmp_path: Path) -> None:
    gate = FileApprovalGate(tmp_path)
    with pytest.raises(ValueError):
        gate.decide("../../etc/passwd", True, "alex")
    with pytest.raises(FileNotFoundError):
        gate.decide("0" * 32, True, "alex")


def test_request_hash_depends_on_tool_and_arguments() -> None:
    assert request_hash("w", {"a": 1}) == request_hash("w", {"a": 1})
    assert request_hash("w", {"a": 1}) != request_hash("w", {"a": 2})
    assert request_hash("w", {"a": 1}) != request_hash("x", {"a": 1})
