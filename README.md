# governed-mcp-servers

Three [MCP](https://modelcontextprotocol.io) servers (filesystem, SQLite, web fetch) built so that
the model gets **less power by default**, and anything risky goes through a person.

| Control | What it does |
| --- | --- |
| **Read-only by default** | In the default mode the write tools are not registered at all, so they do not appear in the tool list. |
| **Approval gate** | A write needs a person, who answers **outside** the model's reach (a terminal command). There is no MCP tool that approves anything. An approval is bound to the exact tool and arguments by hash, used once, and expires. |
| **Audit log** | Every call is a JSON line with the hash of the line before it. Edit, delete or reorder an entry and `governed-mcp audit verify` shows where the chain breaks. Secrets are redacted before they are logged. |
| **Secret scanning** | Output is scanned and credentials become `[REDACTED:aws_access_key]` before the model sees them. Input to a write tool is scanned too: content that contains a secret is refused, so the model cannot be talked into writing a key to disk. |

## The servers
- **`fs`**: confined to one folder. Symlinks that leave it are refused; `.env`, keys, `.git` and
  similar names are hidden and unreadable (a policy can add names, never remove them). Reads are
  size-capped. The only write tool is `write_file`.
- **`sqlite`**: queries run on a read-only connection behind an authorizer that allows only SELECT,
  with a row cap, a time limit and an optional table allowlist. Exactly one statement per call. The
  only write tool is `execute` (INSERT, UPDATE, DELETE only: no DDL, no ATTACH, no PRAGMA).
- **`http`**: GET only, https only, hosts from an allowlist, and any host that resolves to a private,
  loopback or link-local address (cloud metadata included) is refused, on every redirect hop.
  Responses are size-capped, text-only, and prefixed as untrusted content.

## Run
```
pip install -e .
governed-mcp fs ./project --audit ../logs/audit.jsonl --approvals ../approvals
```
Add it to an MCP client (for example Claude Desktop):
```json
{ "mcpServers": { "project-files": {
    "command": "governed-mcp",
    "args": ["fs", "/work/project", "--audit", "/work/logs/audit.jsonl", "--approvals", "/work/approvals"]
} } }
```
The audit log and the approvals folder must be **outside** the served folder; `fs` refuses to start
otherwise, so the model cannot read its own log or answer its own request.

Allowing writes is a policy file, and each write still waits for you:
```toml
# policy.toml
mode = "readwrite"
approval_required = ["*"]       # or a list of tool names
deny_paths = ["private/*"]      # added to the built-in denials
allowed_hosts = ["docs.example.com", "*.cdn.example.com"]
allowed_tables = ["orders", "products"]
```
```
governed-mcp approvals list --dir approvals
governed-mcp approvals approve <id> --by alex --dir approvals
governed-mcp audit verify ../logs/audit.jsonl
```

## Status: what is and is not verified
- Verified (47 tests; the symlink test is skipped on the Windows machine it was written on and
  runs on Linux in CI): secret scanning, the audit
  chain (tamper, delete, reorder, resume after restart, concurrent writers), the approval gate
  (bound to arguments, single use, expiry, forged answer), path escape and blocked names, every
  kind of SQL write, the table allowlist, SSRF cases (private addresses, redirects, look-alike
  hosts), and **a real server process spoken to over stdio with the MCP client**.
- Verified on GitHub Actions: all 47 tests pass on Ubuntu and Windows with Python 3.11, 3.12 and
  3.13, including the symlink-escape test on Linux.
- **Not verified:** use inside a real MCP desktop client. The secret scanner is a set of patterns
  plus an entropy check: it will miss some credentials and flag some non-credentials. It is a
  safety net, not a guarantee.
- **Known limits:**
  - The HTTP server checks what a name resolves to, then connects. A hostile DNS server could
    answer differently the second time (DNS rebinding). For hostile networks, run it behind an
    egress proxy that enforces the same rule.
  - The audit chain cannot show that entries were cut off the *end* of the file. Store the last
    hash somewhere else if that matters.
  - Approval is a local folder, so it fits one machine or one shared volume. For a team, put the
    same interface (`ApprovalGate`) in front of a ticket or chat approval.
  - Only the stdio transport is wired up. There is no network authentication, so do not expose it.
  - It limits what a *tool* can do. It does not stop a model from being persuaded by text it was
    legitimately allowed to read; the "untrusted content" marker only helps clients that respect it.

MIT licensed.
