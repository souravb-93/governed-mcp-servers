import os
from pathlib import Path

import pytest

from governed_mcp import Policy, verify
from governed_mcp.approval import StaticGate
from governed_mcp.servers.fs import build_fs_server

from .conftest import call, tool_names

GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "served"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("print('hello')\n# TODO: fix\n", encoding="utf-8")
    (root / "notes.txt").write_text(f"deploy with token {GH}\n", encoding="utf-8")
    (root / ".env").write_text("SECRET=abc\n", encoding="utf-8")
    (tmp_path / "outside.txt").write_text("not yours", encoding="utf-8")
    return root


def test_read_only_by_default_the_write_tool_does_not_exist(tree: Path, audit) -> None:
    server = build_fs_server(tree, Policy(), audit)
    assert tool_names(server) == {"list_directory", "read_file", "search_files"}


def test_reads_work_secrets_are_redacted_and_blocked_names_are_hidden(tree: Path, audit) -> None:
    server = build_fs_server(tree, Policy(), audit)
    assert "notes.txt" in call(server, "list_directory").text
    assert ".env" not in call(server, "list_directory").text
    out = call(server, "read_file", path="notes.txt")
    assert out.ok and GH not in out.text and "[REDACTED:github_token]" in out.text
    assert "TODO" in call(server, "search_files", text="todo").text
    assert not call(server, "read_file", path=".env").ok


@pytest.mark.parametrize(
    "path", ["../outside.txt", "src/../../outside.txt", "/etc/passwd", "C:/Windows/win.ini"]
)
def test_paths_outside_the_folder_are_refused(tree: Path, audit, path: str) -> None:
    result = call(build_fs_server(tree, Policy(), audit), "read_file", path=path)
    assert not result.ok and "outside" in result.text or "not a file" in result.text


def test_a_symlink_out_of_the_folder_is_refused(tree: Path, audit, tmp_path: Path) -> None:
    link = tree / "link.txt"
    try:
        os.symlink(tmp_path / "outside.txt", link)
    except (OSError, NotImplementedError):
        pytest.skip("this machine cannot create symlinks")
    result = call(build_fs_server(tree, Policy(), audit), "read_file", path="link.txt")
    assert not result.ok and "outside" in result.text
    assert "link.txt" not in call(build_fs_server(tree, Policy(), audit), "list_directory").text


def test_big_and_binary_files_are_refused(tree: Path, audit) -> None:
    (tree / "big.txt").write_text("x" * 500, encoding="utf-8")
    (tree / "bin.dat").write_bytes(b"\xff\xfe\x00\x01")
    server = build_fs_server(tree, Policy(max_bytes=100), audit)
    assert "larger than" in call(server, "read_file", path="big.txt").text
    assert "UTF-8" in call(build_fs_server(tree, Policy(), audit), "read_file", path="bin.dat").text


def test_writing_needs_readwrite_mode_clean_content_and_a_person(tree: Path, audit) -> None:
    policy = Policy(mode="readwrite")
    denied = StaticGate(False)
    server = build_fs_server(tree, policy, audit, denied)
    assert "write_file" in tool_names(server)
    refusal = call(server, "write_file", path="new.txt", content="hi")
    assert not refusal.ok and "did not approve" in refusal.text and not (tree / "new.txt").exists()

    leak = call(server, "write_file", path="new.txt", content=f"token {GH}")
    assert not leak.ok and "secret" in leak.text and len(denied.asked) == 1  # never even asked

    allowed = StaticGate(True)
    server = build_fs_server(tree, policy, audit, allowed)
    assert call(server, "write_file", path="docs/new.txt", content="hi").ok
    assert (tree / "docs" / "new.txt").read_text(encoding="utf-8") == "hi"
    assert not call(server, "write_file", path=".env", content="x").ok
    assert not call(server, "write_file", path="../escape.txt", content="x").ok


def test_the_default_gate_denies_every_write(tree: Path, audit) -> None:
    server = build_fs_server(tree, Policy(mode="readwrite"), audit)  # no gate configured
    assert not call(server, "write_file", path="a.txt", content="hi").ok
    assert not (tree / "a.txt").exists()


def test_every_call_is_audited_without_leaking_secrets_and_the_chain_verifies(
    tree: Path, audit
) -> None:
    server = build_fs_server(tree, Policy(mode="readwrite"), audit, StaticGate(False))
    call(server, "read_file", path="notes.txt")
    call(server, "read_file", path="../outside.txt")
    call(server, "write_file", path="x.txt", content=f"{GH}")
    text = audit.path.read_text(encoding="utf-8")
    assert GH not in text
    assert '"outcome": "ok"' in text and '"outcome": "refused"' in text
    assert '"redactions": ["github_token"]' in text
    assert verify(audit.path)[0]


def test_the_audit_log_and_approvals_must_live_outside_the_served_folder(tree: Path, audit) -> None:
    with pytest.raises(ValueError, match="must not be inside"):
        build_fs_server(tree, Policy(), audit, protected=[tree / "approvals"])
    with pytest.raises(ValueError, match="must not be inside"):
        build_fs_server(tree.parent, Policy(), audit, protected=[audit.path])
