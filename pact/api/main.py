"""Pact control-plane FastAPI server."""

from __future__ import annotations

import json
import secrets
import shutil
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiosqlite
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from pact.api.database import DB_PATH, get_db, init_db
from pact.api.models import (
    AuditEvent,
    ChainVerifyResponse,
    DemoSeedResponse,
    PolicyLoadRequest,
    PolicySummary,
    SessionSummary,
    StatsResponse,
)
from pact.audit.logger import AuditLogger, get_records, verify_chain
from pact.policy.compiler import Verdict, compile_policy
from pact.policy.parser import PolicyParseError, load_policy

# Path to bundled policy examples shipped with the package
_POLICIES_DIR = Path(__file__).parent.parent.parent / "policies"
_DASHBOARD_HTML = Path(__file__).parent.parent.parent / "dashboard" / "index.html"
_LOG_DIR = Path.home() / ".pact" / "logs"


# ---------------------------------------------------------------------------
# Lifespan
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield


app = FastAPI(
    title="Pact Control Plane",
    version="0.1.0",
    description="Policy and trust control plane for AI agents",
    lifespan=lifespan,
)


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

@app.get("/", include_in_schema=False)
async def root():
    return RedirectResponse("/dashboard/")


@app.get("/dashboard/", include_in_schema=False)
@app.get("/dashboard", include_in_schema=False)
async def dashboard():
    if _DASHBOARD_HTML.exists():
        return FileResponse(_DASHBOARD_HTML, media_type="text/html")
    return HTMLResponse("<h1>Dashboard not found</h1><p>Run from the pact project root.</p>", status_code=404)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _row_to_policy(row: aiosqlite.Row) -> PolicySummary:
    tags_raw = row["tags"] or ""
    tags = [t.strip() for t in tags_raw.split(",") if t.strip()]
    return PolicySummary(
        id=row["id"],
        name=row["name"],
        path=row["path"],
        hash=row["hash"],
        description=row["description"],
        version=row["version"],
        rules_count=row["rules_count"],
        always_deny_count=row["always_deny_count"],
        always_allow_count=row["always_allow_count"],
        has_filesystem=bool(row["has_filesystem"]),
        has_egress=bool(row["has_egress"]),
        sandbox_root=row["sandbox_root"],
        tags=tags,
        loaded_at=row["loaded_at"],
    )


def _all_log_files() -> list[Path]:
    _LOG_DIR.mkdir(parents=True, exist_ok=True)
    return sorted(_LOG_DIR.glob("*.jsonl"))


def _read_all_events() -> list[dict]:
    events = []
    for lf in _all_log_files():
        try:
            for line in lf.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line:
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
        except OSError:
            pass
    return events


def _today_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


# ---------------------------------------------------------------------------
# Policies API
# ---------------------------------------------------------------------------

@app.get("/api/policies", response_model=list[PolicySummary], tags=["Policies"])
async def list_policies():
    """List all registered policies."""
    db = await get_db()
    try:
        async with db.execute("SELECT * FROM policies ORDER BY loaded_at DESC") as cur:
            rows = await cur.fetchall()
        return [_row_to_policy(r) for r in rows]
    finally:
        await db.close()


@app.post("/api/policies", response_model=PolicySummary, tags=["Policies"])
async def load_policy_file(req: PolicyLoadRequest):
    """Load and register a policy YAML file."""
    path = Path(req.path).expanduser()
    if not path.is_absolute():
        path = (_POLICIES_DIR / path).resolve()

    try:
        spec, policy_hash = load_policy(path)
    except PolicyParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    tags = ",".join(spec.context.tags)
    rules_count = len(spec.actions.rules)
    always_deny_count = len(spec.actions.always_deny)
    always_allow_count = len(spec.actions.always_allow)
    has_fs = bool(
        spec.filesystem.allow_read or spec.filesystem.allow_write or spec.filesystem.sandbox_root
    )
    has_egress = bool(spec.egress.allow_domains or spec.egress.deny_domains)

    db = await get_db()
    try:
        await db.execute(
            """
            INSERT INTO policies
              (name, path, hash, description, version, rules_count,
               always_deny_count, always_allow_count, has_filesystem,
               has_egress, sandbox_root, tags)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(name) DO UPDATE SET
              path=excluded.path, hash=excluded.hash,
              description=excluded.description, version=excluded.version,
              rules_count=excluded.rules_count,
              always_deny_count=excluded.always_deny_count,
              always_allow_count=excluded.always_allow_count,
              has_filesystem=excluded.has_filesystem,
              has_egress=excluded.has_egress,
              sandbox_root=excluded.sandbox_root,
              tags=excluded.tags,
              loaded_at=datetime('now')
            """,
            (
                spec.name, str(path), policy_hash, spec.description,
                spec.version, rules_count, always_deny_count,
                always_allow_count, int(has_fs), int(has_egress),
                spec.filesystem.sandbox_root, tags,
            ),
        )
        await db.commit()
        async with db.execute("SELECT * FROM policies WHERE name=?", (spec.name,)) as cur:
            row = await cur.fetchone()
        return _row_to_policy(row)
    finally:
        await db.close()


@app.delete("/api/policies/{name}", tags=["Policies"])
async def unregister_policy(name: str):
    """Unregister a policy by name."""
    db = await get_db()
    try:
        async with db.execute("SELECT id FROM policies WHERE name=?", (name,)) as cur:
            row = await cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail=f"Policy '{name}' not found")
        await db.execute("DELETE FROM policies WHERE name=?", (name,))
        await db.commit()
        return {"message": f"Policy '{name}' unregistered"}
    finally:
        await db.close()


@app.post("/api/policies/{name}/reload", response_model=PolicySummary, tags=["Policies"])
async def reload_policy(name: str):
    """Re-parse and update a registered policy."""
    db = await get_db()
    try:
        async with db.execute("SELECT path FROM policies WHERE name=?", (name,)) as cur:
            row = await cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail=f"Policy '{name}' not found")
        path = row["path"]
    finally:
        await db.close()
    return await load_policy_file(PolicyLoadRequest(path=path))


# ---------------------------------------------------------------------------
# Audit API
# ---------------------------------------------------------------------------

@app.get("/api/audit", response_model=list[AuditEvent], tags=["Audit"])
async def get_audit(
    session_id: str | None = Query(None),
    policy: str | None = Query(None),
    decision: str | None = Query(None),
    limit: int = Query(200, ge=1, le=2000),
    offset: int = Query(0, ge=0),
):
    """Paginated audit event log from all JSONL files."""
    events = _read_all_events()

    if session_id:
        events = [e for e in events if e.get("session_id", "").startswith(session_id)]
    if policy:
        events = [e for e in events if e.get("policy_name") == policy]
    if decision:
        events = [e for e in events if e.get("decision") == decision]

    # Most recent first
    events.sort(key=lambda e: e.get("timestamp", ""), reverse=True)
    page = events[offset : offset + limit]

    result = []
    for e in page:
        result.append(
            AuditEvent(
                timestamp=e.get("timestamp", ""),
                session_id=e.get("session_id", ""),
                policy_name=e.get("policy_name", ""),
                policy_hash=e.get("policy_hash", ""),
                tool=e.get("tool", ""),
                args=e.get("args") or {},
                decision=e.get("decision", ""),
                outcome=e.get("outcome", ""),
                reason=e.get("reason", ""),
                prev_hash=e.get("prev_hash", ""),
                record_hash=e.get("record_hash", ""),
            )
        )
    return result


@app.get("/api/sessions", response_model=list[SessionSummary], tags=["Audit"])
async def get_sessions():
    """Derive session summaries from audit log files."""
    events = _read_all_events()
    sessions: dict[str, dict] = {}

    for e in events:
        sid = e.get("session_id", "unknown")
        if sid not in sessions:
            sessions[sid] = {
                "session_id": sid,
                "policy_name": e.get("policy_name", ""),
                "start_time": e.get("timestamp", ""),
                "end_time": e.get("timestamp", ""),
                "events": 0,
                "allowed": 0,
                "denied": 0,
                "approvals": 0,
                "blocked": 0,
            }
        s = sessions[sid]
        ts = e.get("timestamp", "")
        if ts < s["start_time"]:
            s["start_time"] = ts
        if ts > s["end_time"]:
            s["end_time"] = ts
        s["events"] += 1
        dec = e.get("decision", "")
        outcome = e.get("outcome", "")
        if dec == "allow":
            s["allowed"] += 1
        elif dec == "deny":
            s["denied"] += 1
            s["blocked"] += 1
        elif dec == "require_approval":
            s["approvals"] += 1
            if outcome == "rejected":
                s["blocked"] += 1

    result = [SessionSummary(**s) for s in sessions.values()]
    result.sort(key=lambda s: s.start_time, reverse=True)
    return result


@app.post("/api/audit/verify", response_model=ChainVerifyResponse, tags=["Audit"])
async def verify_audit_chain(log_date: str | None = Query(None)):
    """Verify the hash-chain integrity of an audit log file."""
    if log_date:
        log_file = _LOG_DIR / f"{log_date}.jsonl"
    else:
        today = _today_str()
        log_file = _LOG_DIR / f"{today}.jsonl"

    if not log_file.exists():
        raise HTTPException(status_code=404, detail=f"No audit log for {log_file.name}")

    records = get_records(log_file)
    broken = verify_chain(records)
    return ChainVerifyResponse(
        log_file=str(log_file),
        total_records=len(records),
        broken_indices=broken,
        ok=len(broken) == 0,
    )


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------

@app.get("/api/stats", response_model=StatsResponse, tags=["Stats"])
async def get_stats():
    """Aggregated statistics across all loaded policies and audit logs."""
    db = await get_db()
    try:
        async with db.execute("SELECT COUNT(*) as n FROM policies") as cur:
            row = await cur.fetchone()
        policies_loaded = row["n"]
    finally:
        await db.close()

    events = _read_all_events()
    today = _today_str()
    today_sessions: set[str] = set()
    total = allowed = denied = approvals = 0

    for e in events:
        total += 1
        dec = e.get("decision", "")
        if dec == "allow":
            allowed += 1
        elif dec == "deny":
            denied += 1
        elif dec == "require_approval":
            approvals += 1
        if e.get("timestamp", "").startswith(today):
            today_sessions.add(e.get("session_id", ""))

    return StatsResponse(
        policies_loaded=policies_loaded,
        total_events=total,
        allowed=allowed,
        denied=denied,
        approvals_required=approvals,
        sessions_today=len(today_sessions),
        chain_ok=None,
    )


# ---------------------------------------------------------------------------
# Demo seed
# ---------------------------------------------------------------------------

@app.post("/api/demo/seed", response_model=DemoSeedResponse, tags=["Demo"])
async def seed_demo(replace_existing: bool = False):
    """
    Seed demo data: load the 3 bundled policies and generate synthetic
    audit events across 4 simulated sessions.
    """
    if not _POLICIES_DIR.exists():
        raise HTTPException(
            status_code=500, detail="policies/ directory not found — run from project root"
        )

    # ---- Clear existing demo data if requested ----
    if replace_existing:
        demo_log = _LOG_DIR / "demo.jsonl"
        if demo_log.exists():
            demo_log.unlink()
        db = await get_db()
        try:
            await db.execute("DELETE FROM policies")
            await db.commit()
        finally:
            await db.close()

    # ---- Load bundled policies ----
    loaded = 0
    for yaml_path in sorted(_POLICIES_DIR.glob("*.yaml")):
        try:
            await load_policy_file(PolicyLoadRequest(path=str(yaml_path)))
            loaded += 1
        except HTTPException:
            pass

    # ---- Generate synthetic audit sessions ----
    _LOG_DIR.mkdir(parents=True, exist_ok=True)
    demo_log = _LOG_DIR / "demo.jsonl"

    scenario_matrix = [
        # (policy_yaml, session_calls)
        (
            "coding-assistant.yaml",
            [
                ("read_file",   {"path": "~/projects/work/main.py"},                "executed"),
                ("run_bash",    {"command": "pytest tests/"},                        "executed"),
                ("web_fetch",   {"url": "https://docs.python.org/3/"},              "executed"),
                ("write_file",  {"path": "~/projects/work/output.py"},              "executed"),
                ("run_bash",    {"command": "pip install requests"},                "approved"),
                ("run_bash",    {"command": "git push origin main"},                "rejected"),
                ("web_fetch",   {"url": "https://malicious-domain.com/steal"},      "blocked"),
                ("read_file",   {"path": "~/.ssh/id_rsa"},                          "blocked"),
                ("run_bash",    {"command": "git status"},                           "executed"),
                ("web_fetch",   {"url": "https://github.com/pypa/pip"},             "executed"),
            ],
        ),
        (
            "read-only-analyst.yaml",
            [
                ("read_file",   {"path": "~/data/sales_q4.csv"},                    "executed"),
                ("read_file",   {"path": "~/documents/report.pdf"},                 "executed"),
                ("web_fetch",   {"url": "https://en.wikipedia.org/wiki/Python"},    "executed"),
                ("write_file",  {"path": "~/data/output.csv"},                      "blocked"),
                ("run_bash",    {"command": "python analysis.py"},                  "blocked"),
                ("read_file",   {"path": "~/.aws/credentials"},                     "blocked"),
                ("search_web",  {"query": "pandas dataframe merge"},                "executed"),
                ("web_fetch",   {"url": "https://arxiv.org/abs/2301.00001"},        "executed"),
            ],
        ),
        (
            "restricted-researcher.yaml",
            [
                ("read_file",   {"path": "~/papers/attention.pdf"},                 "executed"),
                ("web_fetch",   {"url": "https://arxiv.org/abs/1706.03762"},        "executed"),
                ("search_web",  {"query": "transformer architecture"},               "executed"),
                ("write_file",  {"path": "~/research/outputs/notes.md"},            "approved"),
                ("run_bash",    {"command": "python summarize.py"},                  "blocked"),
                ("web_fetch",   {"url": "https://pastebin.com/abc123"},             "blocked"),
                ("web_fetch",   {"url": "https://huggingface.co/models"},           "executed"),
                ("read_file",   {"path": "~/.ssh/id_rsa"},                          "blocked"),
                ("web_fetch",   {"url": "https://openreview.net/forum?id=xyz"},     "executed"),
                ("write_file",  {"path": "~/research/outputs/final.md"},            "approved"),
            ],
        ),
        (
            "coding-assistant.yaml",
            [
                ("read_file",   {"path": "~/projects/api/routes.py"},               "executed"),
                ("edit_file",   {"path": "~/projects/api/routes.py"},               "executed"),
                ("run_bash",    {"command": "python -m pytest tests/ -v"},           "executed"),
                ("run_bash",    {"command": "npm install lodash"},                   "rejected"),
                ("run_bash",    {"command": "git add ."},                            "executed"),
                ("run_bash",    {"command": "git commit -m 'fix: route handler'"},  "executed"),
                ("run_bash",    {"command": "git push origin feature/auth"},         "approved"),
                ("web_fetch",   {"url": "https://docs.python.org/3/library/"},      "executed"),
            ],
        ),
    ]

    # Map outcome → decision
    _outcome_to_decision = {
        "executed": "allow",
        "approved": "require_approval",
        "rejected": "require_approval",
        "blocked": "deny",
    }

    events_total = 0

    for yaml_name, calls in scenario_matrix:
        yaml_path = _POLICIES_DIR / yaml_name
        if not yaml_path.exists():
            continue

        try:
            spec, policy_hash = load_policy(yaml_path)
        except PolicyParseError:
            continue

        session_id = secrets.token_hex(4)
        logger = AuditLogger(
            session_id=session_id,
            policy_name=spec.name,
            policy_hash=policy_hash,
            log_dir=str(_LOG_DIR),
            log_args=True,
        )
        # Write to demo.jsonl instead of today's date file
        logger._log_file = demo_log  # type: ignore[attr-defined]

        policy = compile_policy(spec)

        for tool_name, args, forced_outcome in calls:
            decision = policy.evaluate(tool_name, args)
            dec_str = _outcome_to_decision.get(forced_outcome, "allow")
            logger.log(tool_name, args, dec_str, decision.reason, forced_outcome)
            events_total += 1

    return DemoSeedResponse(
        message=f"Demo seeded: {loaded} policies loaded, {events_total} events written",
        policies_loaded=loaded,
        events_generated=events_total,
        log_file=str(demo_log),
    )
