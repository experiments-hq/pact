# Pact v0.1

**Policy and trust control plane for AI agents.**

Pact sits between an MCP client (e.g. Claude Code) and an MCP server as a
transparent stdio proxy. Every tool call is evaluated against a YAML policy
before it reaches the target server — filesystem, egress, and action-level
rules are enforced in milliseconds, with every decision written to an
append-only, hash-chained audit log.

A local web dashboard visualises loaded policies, live enforcement events,
session history, and chain-integrity verification.

---

## Quick start

```bash
# Install
pip install -e .

# Validate a policy file
pact validate policies/coding-assistant.yaml

# Run a simulated demo (no real MCP server required)
pact demo --policy policies/coding-assistant.yaml

# Start the control-plane dashboard
python serve.py          # → http://127.0.0.1:7000/dashboard/
```

---

## CLI reference

### `pact validate <policy.yaml>`
Parse and lint a policy file. Prints a summary of rule counts, filesystem
globs, egress domains, and the policy content hash.

### `pact demo --policy <policy.yaml> [--no-prompt]`
Simulate 10 representative agent tool calls against the policy and display
the enforcement decision for each. Interactive approval prompts are shown
for `require_approval` rules; pass `--no-prompt` to auto-deny.

### `pact run --policy <policy.yaml> -- <target-command>`
Launch the MCP stdio proxy.
All traffic between the MCP client and the target server passes through Pact.
`tools/call` messages are intercepted and evaluated; blocked calls receive a
JSON-RPC error response without reaching the target.

```bash
pact run --policy policies/coding-assistant.yaml -- python -m myserver
```

### `pact audit [--log <file>] [--session <id>] [--verify]`
Pretty-print today's audit log (or a specific `.jsonl` file).
`--verify` checks the hash-chain integrity of every record.

### `pact --version`

---

## Policy file format

Policies are YAML files with the following top-level sections:

```yaml
name: my-policy
version: "1.0"
description: Optional description

identity:
  agent_id: my-agent
  allowed_models: [claude-opus-4-6]
  max_budget_usd: 10.0

filesystem:
  sandbox_root: ~/projects          # hard boundary — nothing outside is writable
  allow_read:  ["~/projects/**"]
  deny_read:   ["~/.ssh/**", "**/.env"]
  allow_write: ["~/projects/**"]
  deny_write:  ["**/.env"]
  default_read: deny                # deny | allow
  default_write: deny

egress:
  allow_domains: ["docs.python.org", "github.com"]
  deny_domains:  ["*.ru", "malicious-domain.com"]
  allow_all: false

actions:
  default: deny
  always_deny:  [ssh, eval_code]
  always_allow: [read_file, list_dir]
  rules:
    - tool: run_bash
      effect: allow                 # allow | deny | require_approval
      when:
        command_matches: ["pytest *", "go test *"]
      reason: Automated test runner

    - tool: run_bash
      effect: require_approval
      when:
        command_matches: ["pip install *"]
      reason: Package install requires approval

audit:
  enabled: true
  log_dir: ~/.pact/logs             # defaults to ~/.pact/logs/
  log_args: true
```

### Evaluation order

1. `actions.always_deny` — unconditional block (fnmatch glob)
2. `actions.always_allow` — unconditional pass-through
3. **Filesystem policy** — if the tool has a `path` / `file_path` argument
4. **Egress policy** — if the tool has a `url` argument
5. **Action rules** — first matching rule wins (in list order)
6. **Default** — `allow` or `deny`

### Condition matching (`when:`)

| Field | Matches against |
|---|---|
| `command_matches` | `args.command` / `args.cmd` (fnmatch) |
| `command_not_matches` | same, negated |
| `domain_in` | hostname extracted from `args.url` |
| `domain_not_in` | same, negated |
| `path_matches` | `args.path` / `args.file_path` |
| `path_not_matches` | same, negated |
| `args_contain` | substring match across all arg values |

---

## Bundled policies

| Policy | Use-case |
|---|---|
| `policies/coding-assistant.yaml` | Full dev assistant with `~/projects` sandbox |
| `policies/read-only-analyst.yaml` | Strict read-only data analyst |
| `policies/restricted-researcher.yaml` | Research agent with approved web access |

---

## Audit log

Audit records are written to `~/.pact/logs/YYYY-MM-DD.jsonl` (one JSON
object per line).  Each record contains:

```json
{
  "timestamp":   "2026-03-29T12:00:00+00:00",
  "session_id":  "a1b2c3d4",
  "policy_name": "coding-assistant",
  "policy_hash": "sha256hex...",
  "tool":        "run_bash",
  "args":        {"command": "pytest tests/"},
  "decision":    "allow",
  "reason":      "Automated test runner",
  "outcome":     "executed",
  "prev_hash":   "...",
  "record_hash": "..."
}
```

The `record_hash` is `SHA-256(prev_hash + JSON(record))`, forming a chain
that makes any past modification detectable.

---

## Web dashboard

```bash
python serve.py [--port 7000]
```

Opens at `http://127.0.0.1:7000/dashboard/`.

| Tab | Contents |
|---|---|
| **Policies** | Registered policies with rule counts, sandbox, egress summary |
| **Audit Log** | Filterable enforcement event table |
| **Sessions** | Per-session stats with allow/deny/approval breakdown |
| **Chain Integrity** | Hash-chain verification for any log date |

Use the **Seed Demo Data** button to load the 3 bundled policies and generate
36 synthetic audit events across 4 simulated sessions.

---

## Project structure

```
pact/
├── pyproject.toml
├── serve.py                    # Dashboard server launcher
├── policies/
│   ├── coding-assistant.yaml
│   ├── read-only-analyst.yaml
│   └── restricted-researcher.yaml
├── dashboard/
│   └── index.html              # Single-file web dashboard
└── pact/
    ├── __init__.py
    ├── main.py                 # Typer CLI entry point
    ├── policy/
    │   ├── schema.py           # Pydantic models for policy YAML
    │   ├── parser.py           # YAML → PolicySpec + hash
    │   └── compiler.py        # PolicySpec → CompiledPolicy (evaluator)
    ├── enforcement/
    │   └── filesystem.py       # Standalone filesystem path checker
    ├── intercept/
    │   └── runtime.py          # Async MCP stdio proxy
    ├── audit/
    │   └── logger.py           # Hash-chained JSONL audit logger
    ├── cli/
    │   ├── validate.py
    │   ├── run.py
    │   ├── audit_cmd.py
    │   └── demo.py
    └── api/
        ├── database.py         # aiosqlite schema + helpers
        ├── models.py           # Pydantic API response models
        └── main.py             # FastAPI app (policies, audit, sessions, stats)
```
