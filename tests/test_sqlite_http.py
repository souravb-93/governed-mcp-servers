import json
import sqlite3
from pathlib import Path

import httpx
import pytest

from governed_mcp import Policy
from governed_mcp.approval import StaticGate
from governed_mcp.servers.http import build_http_server, host_allowed
from governed_mcp.servers.sqlite import build_sqlite_server

from .conftest import call, tool_names


@pytest.fixture
def db(tmp_path: Path) -> Path:
    path = tmp_path / "app.db"
    conn = sqlite3.connect(path)
    conn.executescript(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, token TEXT);"
        "CREATE TABLE audit_secrets (id INTEGER, payload TEXT);"
        "INSERT INTO users VALUES (1,'ann','ghp_"
        + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8'),(2,'bob',NULL),(3,'cy',NULL);"
        "INSERT INTO audit_secrets VALUES (1,'private');"
    )
    conn.commit()
    conn.close()
    return path


def test_sqlite_is_read_only_by_default(db: Path, audit) -> None:
    server = build_sqlite_server(db, Policy(), audit)
    assert tool_names(server) == {"list_tables", "describe_table", "query"}
    out = call(server, "query", sql="SELECT id, name FROM users ORDER BY id")
    assert json.loads(out.text)["rows"] == [[1, "ann"], [2, "bob"], [3, "cy"]]
    assert json.loads(call(server, "describe_table", table="users").text)[0]["name"] == "id"


@pytest.mark.parametrize(
    "sql",
    [
        "DELETE FROM users",
        "DROP TABLE users",
        "INSERT INTO users VALUES (9,'x',NULL)",
        "UPDATE users SET name='x'",
        "ATTACH DATABASE 'other.db' AS o",
        "PRAGMA writable_schema = 1",
        "SELECT 1; DELETE FROM users",
        "CREATE TABLE t (a)",
    ],
)
def test_every_kind_of_write_is_refused(db: Path, audit, sql: str) -> None:
    server = build_sqlite_server(db, Policy(), audit)
    assert not call(server, "query", sql=sql).ok
    assert json.loads(call(server, "query", sql="SELECT count(*) FROM users").text)["rows"] == [[3]]


def test_secrets_in_results_are_redacted_and_rows_are_capped(db: Path, audit) -> None:
    server = build_sqlite_server(db, Policy(max_rows=2), audit)
    out = call(server, "query", sql="SELECT * FROM users ORDER BY id").text
    data = json.loads(out)
    assert data["truncated"] is True and len(data["rows"]) == 2
    assert "ghp_" not in out and "REDACTED" in out


def test_table_allowlist_hides_other_tables_and_the_schema(db: Path, audit) -> None:
    server = build_sqlite_server(db, Policy(allowed_tables=("users",)), audit)
    assert call(server, "list_tables").text == "users"
    assert not call(server, "query", sql="SELECT * FROM audit_secrets").ok
    assert not call(server, "query", sql="SELECT * FROM sqlite_master").ok
    assert not call(server, "describe_table", table="audit_secrets").ok
    assert not call(server, "describe_table", table='users"); DROP TABLE users;--').ok


def test_sqlite_write_tool_needs_readwrite_and_approval(db: Path, audit) -> None:
    ro = build_sqlite_server(db, Policy(), audit)
    assert "execute" not in tool_names(ro)
    denied = build_sqlite_server(db, Policy(mode="readwrite"), audit, StaticGate(False))
    assert not call(denied, "execute", sql="DELETE FROM users").ok
    allowed = build_sqlite_server(db, Policy(mode="readwrite"), audit, StaticGate(True))
    assert (
        call(allowed, "execute", sql="UPDATE users SET name='zed' WHERE id=2").text
        == "1 row(s) changed"
    )
    assert not call(allowed, "execute", sql="DROP TABLE users").ok
    assert not call(allowed, "execute", sql="DELETE FROM users; DELETE FROM audit_secrets").ok


def test_a_runaway_query_is_stopped(db: Path, audit) -> None:
    server = build_sqlite_server(db, Policy(), audit, timeout_seconds=0.2)
    slow = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT count(*) FROM c"
    assert not call(server, "query", sql=slow).ok


# ----------------------------------------------------------------------------------- HTTP

POLICY = Policy(allowed_hosts=("docs.example.com", "*.cdn.example.com"))
PUBLIC = {"docs.example.com": ["93.184.216.34"], "a.cdn.example.com": ["93.184.216.35"]}


def make_server(audit, handler, resolve=None):
    client = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)
    resolver = resolve or (lambda h: PUBLIC.get(h, ["10.0.0.5"]))
    return build_http_server(POLICY, audit, client=client, resolver=resolver)


def page(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text="hello <b>world</b>", headers={"content-type": "text/html"})


def test_fetch_returns_text_framed_as_untrusted(audit) -> None:
    out = call(make_server(audit, page), "fetch_url", url="https://docs.example.com/a")
    assert out.ok and out.text.startswith("[untrusted content from docs.example.com")
    assert "hello" in out.text


@pytest.mark.parametrize(
    "url",
    [
        "http://docs.example.com/a",  # not https
        "https://evil.example.org/a",  # not on the allowlist
        "https://user:pw@docs.example.com/a",  # credentials in the URL
        "https://docs.example.com.evil.org/a",  # look-alike host
        "https://cdn.example.com/a",  # the wildcard needs a subdomain
        "https://127.0.0.1/a",
    ],
)
def test_bad_urls_are_refused_before_any_request(audit, url: str) -> None:
    sent = []
    server = make_server(audit, lambda r: sent.append(r) or page(r))
    assert not call(server, "fetch_url", url=url).ok and sent == []


def test_private_addresses_are_refused_even_for_an_allowed_host(audit) -> None:
    for address in ("169.254.169.254", "10.1.2.3", "127.0.0.1", "::1", "192.168.0.9"):
        server = make_server(audit, page, resolve=lambda h, a=address: [a])
        result = call(server, "fetch_url", url="https://docs.example.com/")
        assert not result.ok and "non-public" in result.text


def test_a_redirect_to_a_forbidden_place_is_stopped(audit) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "docs.example.com":
            return httpx.Response(
                302, headers={"location": "https://169.254.169.254/latest/meta-data"}
            )
        return page(request)

    result = call(make_server(audit, handler), "fetch_url", url="https://docs.example.com/")
    assert not result.ok and "allowlist" in result.text

    def hop(request: httpx.Request) -> httpx.Response:
        if request.url.host == "docs.example.com":
            return httpx.Response(301, headers={"location": "https://a.cdn.example.com/x"})
        return page(request)

    assert call(make_server(audit, hop), "fetch_url", url="https://docs.example.com/").ok


def test_redirect_loops_big_and_non_text_responses_are_refused(audit) -> None:
    loop = lambda r: httpx.Response(302, headers={"location": "https://docs.example.com/again"})  # noqa: E731
    assert (
        "redirects"
        in call(make_server(audit, loop), "fetch_url", url="https://docs.example.com/").text
    )
    big = lambda r: httpx.Response(
        200, content=b"x" * 300_000, headers={"content-type": "text/plain"}
    )  # noqa: E731
    assert (
        "larger than"
        in call(make_server(audit, big), "fetch_url", url="https://docs.example.com/").text
    )
    img = lambda r: httpx.Response(200, content=b"\x89PNG", headers={"content-type": "image/png"})  # noqa: E731
    assert (
        "not text"
        in call(make_server(audit, img), "fetch_url", url="https://docs.example.com/").text
    )


def test_fetched_secrets_are_redacted_and_an_empty_allowlist_blocks_everything(audit) -> None:
    leak = lambda r: httpx.Response(
        200, text="key AKIA" + "ABCDEFGHIJKLMNOP", headers={"content-type": "text/plain"}
    )  # noqa: E731
    out = call(make_server(audit, leak), "fetch_url", url="https://docs.example.com/").text
    assert "AKIA" not in out and "REDACTED" in out
    nothing = build_http_server(
        Policy(), audit, client=httpx.Client(transport=httpx.MockTransport(page))
    )
    assert not call(nothing, "fetch_url", url="https://docs.example.com/").ok


def test_host_matching() -> None:
    assert host_allowed("a.b.example.com", ("*.example.com",))
    assert not host_allowed("example.com", ("*.example.com",))
    assert host_allowed("Docs.Example.com.", ("docs.example.com",))
