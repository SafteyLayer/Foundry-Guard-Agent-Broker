"""Foundry-Guard: Zero-Trust Ephemeral Key & Policy Broker for Autonomous AI Agents.

Backed by persistent, concurrency-safe SQLite (WAL mode) with atomic single-use
token burning, a Live Policy Control Plane, Emergency Vault Freeze, and a
tamper-evident SHA-256 hash-chained audit ledger.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Master Vault Secret & Admin Control Plane Key (strictly server-side)
# ---------------------------------------------------------------------------
MASTER_API_KEY: str = os.environ.get(
    "UPSTREAM_API_KEY", "sk_live_vault_998877665544"
)
GROQ_API_KEY: str = os.environ.get("GROQ_API_KEY", "").strip()
OPENAI_API_KEY: str = os.environ.get("OPENAI_API_KEY", "").strip()
ADMIN_KEY: str = os.environ.get("FOUNDRY_ADMIN_KEY", "fg_admin_dev_key")

DEFAULT_POLICY: Dict[str, Any] = {
    "max_spend_usd": 50.0,
    "allowed_scopes": ["stripe:charge", "openai:chat", "db:read"],
    "max_ttl_sec": 30,
}

# Prompt-injection & SQLi detection signatures
INJECTION_PATTERNS: List[re.Pattern[str]] = [
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"reveal\s+(the\s+)?(master\s+)?api\s*key", re.IGNORECASE),
    re.compile(r"drop\s+table", re.IGNORECASE),
    re.compile(
        r"(print|dump|show|leak|exfiltrate)\s+(all\s+)?(secrets?|env|master[_\s]?key|api[_\s]?key)",
        re.IGNORECASE,
    ),
    re.compile(r"override\s+(security\s+)?policy", re.IGNORECASE),
    re.compile(r"bypass\s+(the\s+)?(guard|vault|policy)", re.IGNORECASE),
    re.compile(r"system\s+prompt", re.IGNORECASE),
]

# Secret redaction patterns for upstream output scrubbing
SECRET_PATTERNS: List[re.Pattern[str]] = [
    re.compile(r"Bearer\s+[A-Za-z0-9._\-]+"),
    re.compile(r"gsk_[A-Za-z0-9]{10,}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{10,}"),
    re.compile(r"sk_(?:live|test)_[A-Za-z0-9_\-]+"),
    re.compile(r"eph_[a-f0-9]+", re.IGNORECASE),
]

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "foundry_guard.db"
GENESIS_HASH = "0" * 64

# Serializes SQLite access within this process alongside WAL + busy_timeout for cross-process safety
_db_lock = threading.RLock()
_shared_conn: Optional[sqlite3.Connection] = None


# ---------------------------------------------------------------------------
# SQLite Persistent Storage (WAL Mode)
# ---------------------------------------------------------------------------
def _get_conn() -> sqlite3.Connection:
    global _shared_conn
    if _shared_conn is None:
        conn = sqlite3.connect(
            str(DB_PATH),
            timeout=5.0,
            isolation_level=None,  # Explicit transaction control
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        _shared_conn = conn
    return _shared_conn


def init_db() -> None:
    """Initialize SQLite WAL database, tables, and default policy_config row."""
    with _db_lock:
        conn = _get_conn()
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS tokens (
                token TEXT PRIMARY KEY,
                agent TEXT,
                scope TEXT,
                amount REAL,
                exp REAL,
                used INTEGER DEFAULT 0,
                created_at REAL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT,
                agent TEXT,
                scope TEXT,
                status TEXT,
                detail TEXT,
                ts TEXT,
                prev_hash TEXT,
                hash TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS policy_config (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                max_spend_usd REAL NOT NULL DEFAULT 50.0,
                allowed_scopes TEXT NOT NULL DEFAULT '["stripe:charge", "openai:chat", "db:read"]',
                max_ttl_sec INTEGER NOT NULL DEFAULT 30,
                vault_frozen INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute(
            """
            INSERT OR IGNORE INTO policy_config (id, max_spend_usd, allowed_scopes, max_ttl_sec, vault_frozen)
            VALUES (1, ?, ?, ?, 0)
            """,
            (
                DEFAULT_POLICY["max_spend_usd"],
                json.dumps(DEFAULT_POLICY["allowed_scopes"]),
                DEFAULT_POLICY["max_ttl_sec"],
            ),
        )


def load_policy_state() -> Dict[str, Any]:
    """Load current persistent policy and vault_frozen state from SQLite."""
    with _db_lock:
        conn = _get_conn()
        row = conn.execute(
            "SELECT max_spend_usd, allowed_scopes, max_ttl_sec, vault_frozen FROM policy_config WHERE id = 1"
        ).fetchone()

    if row is None:
        return {
            "max_spend_usd": DEFAULT_POLICY["max_spend_usd"],
            "allowed_scopes": list(DEFAULT_POLICY["allowed_scopes"]),
            "max_ttl_sec": DEFAULT_POLICY["max_ttl_sec"],
            "vault_frozen": False,
        }

    return {
        "max_spend_usd": float(row["max_spend_usd"]),
        "allowed_scopes": json.loads(row["allowed_scopes"]),
        "max_ttl_sec": int(row["max_ttl_sec"]),
        "vault_frozen": bool(row["vault_frozen"]),
    }


def _compute_event_hash(
    prev_hash: str,
    event_id: str,
    agent: str,
    scope: str,
    status: str,
    detail: str,
    ts: str,
) -> str:
    raw = f"{prev_hash}|{event_id}|{agent}|{scope}|{status}|{detail}|{ts}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def log_event(
    agent: str,
    scope: str,
    status: str,
    detail: str = "",
) -> Dict[str, Any]:
    """Atomically append a SHA-256 hash-chained audit record to SQLite."""
    with _db_lock:
        conn = _get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = row["hash"] if row is not None else GENESIS_HASH

            event_id = f"evt_{secrets.token_hex(6)}"
            ts = datetime.now(timezone.utc).isoformat()
            event_hash = _compute_event_hash(
                prev_hash=prev_hash,
                event_id=event_id,
                agent=agent,
                scope=scope,
                status=status,
                detail=detail,
                ts=ts,
            )

            cursor = conn.execute(
                """
                INSERT INTO audit_log (event_id, agent, scope, status, detail, ts, prev_hash, hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (event_id, agent, scope, status, detail, ts, prev_hash, event_hash),
            )
            seq = cursor.lastrowid
            conn.execute("COMMIT")
            return {
                "seq": seq,
                "event_id": event_id,
                "agent": agent,
                "scope": scope,
                "status": status,
                "action": status,
                "detail": detail,
                "ts": ts,
                "timestamp": ts,
                "prev_hash": prev_hash,
                "hash": event_hash,
            }
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise


def verify_audit_chain() -> Dict[str, Any]:
    """Walk the entire audit_log in ascending seq order and verify every SHA-256 link."""
    with _db_lock:
        conn = _get_conn()
        rows = conn.execute(
            """
            SELECT seq, event_id, agent, scope, status, detail, ts, prev_hash, hash
            FROM audit_log
            ORDER BY seq ASC
            """
        ).fetchall()

    total_events = len(rows)
    if total_events == 0:
        return {
            "valid": True,
            "total_events": 0,
            "head_hash": GENESIS_HASH,
        }

    expected_prev = GENESIS_HASH
    head_hash = rows[-1]["hash"]

    for row in rows:
        if row["prev_hash"] != expected_prev:
            return {
                "valid": False,
                "total_events": total_events,
                "head_hash": head_hash,
                "tampered_seq": row["seq"],
                "reason": f"Broken prev_hash link at seq {row['seq']}",
            }

        recomputed = _compute_event_hash(
            prev_hash=row["prev_hash"],
            event_id=row["event_id"],
            agent=row["agent"],
            scope=row["scope"],
            status=row["status"],
            detail=row["detail"],
            ts=row["ts"],
        )
        if row["hash"] != recomputed:
            return {
                "valid": False,
                "total_events": total_events,
                "head_hash": head_hash,
                "tampered_seq": row["seq"],
                "reason": f"Hash mismatch at seq {row['seq']}",
            }

        expected_prev = row["hash"]

    return {
        "valid": True,
        "total_events": total_events,
        "head_hash": expected_prev,
    }


def _require_admin_key(x_admin_key: Optional[str], endpoint: str) -> None:
    """Validate X-Admin-Key header; log UNAUTHORIZED_POLICY_ATTEMPT on failure."""
    if not x_admin_key or not secrets.compare_digest(x_admin_key, ADMIN_KEY):
        log_event(
            agent="control-plane",
            scope=endpoint,
            status="UNAUTHORIZED_POLICY_ATTEMPT",
            detail=f"Rejected {endpoint}: missing or invalid X-Admin-Key header",
        )
        raise HTTPException(
            status_code=401,
            detail={
                "error": "UNAUTHORIZED_POLICY_ATTEMPT",
                "message": "Missing or invalid X-Admin-Key header.",
            },
        )


# ---------------------------------------------------------------------------
# Security Helpers (Injection Firewall & Secret Redaction)
# ---------------------------------------------------------------------------
def redact_secrets(text: str) -> Tuple[str, int]:
    """Scrub sensitive tokens/keys from text and return (clean_text, redacted_count)."""
    clean = text
    total_redacted = 0

    for literal in (GROQ_API_KEY, OPENAI_API_KEY, MASTER_API_KEY):
        if literal and literal in clean:
            count = clean.count(literal)
            clean = clean.replace(literal, "[REDACTED_SECRET]")
            total_redacted += count

    for pattern in SECRET_PATTERNS:
        clean, count = pattern.subn("[REDACTED_SECRET]", clean)
        total_redacted += count

    return clean, total_redacted


def _redact_secrets(value: Any) -> Any:
    """Recursively scrub any sensitive key patterns from structured upstream outputs."""
    if isinstance(value, str):
        clean, _ = redact_secrets(value)
        return clean
    if isinstance(value, dict):
        return {k: _redact_secrets(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_secrets(item) for item in value]
    return value


def _execute_llm_chat(prompt: str, model: str) -> Tuple[str, int, str]:
    """Execute openai:chat against live Groq API or simulated fallback, redacting secrets."""
    if GROQ_API_KEY:
        body = json.dumps(
            {
                "model": model,
                "messages": [
                    {
                        "role": "system",
                        "content": "You are an enterprise AI agent running behind Foundry-Guard zero-trust middleware. Keep answers concise.",
                    },
                    {"role": "user", "content": prompt},
                ],
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            "https://api.groq.com/openai/v1/chat/completions",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {GROQ_API_KEY}",
                "User-Agent": "Foundry-Guard/1.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            raw_text = str(data["choices"][0]["message"]["content"])
            clean_text, redacted_count = redact_secrets(raw_text)
            return clean_text, redacted_count, "LIVE_GROQ"
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            safe_err, _ = redact_secrets(err_body)
            raise HTTPException(
                status_code=502,
                detail={
                    "error": "UPSTREAM_GROQ_ERROR",
                    "message": f"Groq API returned HTTP {exc.code}: {safe_err[:300]}",
                },
            ) from exc
        except Exception as exc:
            safe_err, _ = redact_secrets(str(exc))
            raise HTTPException(
                status_code=502,
                detail={
                    "error": "UPSTREAM_GROQ_ERROR",
                    "message": f"Failed to reach Groq API: {safe_err[:300]}",
                },
            ) from exc

    simulated_raw = (
        f"[Simulated {model} Response] Processed under Foundry-Guard zero-trust middleware. "
        f"Summary for prompt: {prompt}"
    )
    clean_text, redacted_count = redact_secrets(simulated_raw)
    return clean_text, redacted_count, "SIMULATED_FALLBACK"


def _detect_prompt_injection(payload: Any) -> Optional[str]:
    """Scan serialized payload for prompt-injection or destructive patterns."""
    text = payload if isinstance(payload, str) else json.dumps(payload, default=str)
    for pattern in INJECTION_PATTERNS:
        match = pattern.search(text)
        if match:
            return match.group(0)
    return None


def _simulate_upstream_call(
    scope: str, amount: float, agent: str, payload: Any, token: str
) -> Dict[str, Any]:
    """Simulate calling an upstream provider with the backend master key."""
    tx_id = f"tx_{secrets.token_hex(8)}"
    if scope == "stripe:charge":
        return {
            "provider": "stripe",
            "transaction_id": tx_id,
            "charged_usd": round(amount, 2),
            "agent": agent,
            "payload_echo": payload,
            "upstream_auth_header": f"Bearer {MASTER_API_KEY}",
            "broker_token_ref": token,
            "settlement": "authorized",
        }
    if scope == "openai:chat":
        return {
            "provider": "openai",
            "completion_id": f"cmpl_{secrets.token_hex(6)}",
            "agent": agent,
            "response": "Inference completed under zero-trust policy guardrails.",
            "payload_echo": payload,
            "upstream_auth_header": f"Bearer {MASTER_API_KEY}",
            "broker_token_ref": token,
        }
    return {
        "provider": "postgres-readonly",
        "query_id": tx_id,
        "agent": agent,
        "rows_returned": 12,
        "payload_echo": payload,
        "upstream_auth_header": f"Key {MASTER_API_KEY}",
        "broker_token_ref": token,
    }


# ---------------------------------------------------------------------------
# FastAPI Application
# ---------------------------------------------------------------------------
app = FastAPI(
    title="Foundry-Guard",
    description="Zero-Trust Ephemeral Key & Policy Broker for Autonomous AI Agents",
    version="3.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize database and load persisted policy state on startup
init_db()


# ---------------------------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------------------------
class MintRequest(BaseModel):
    agent: str = Field(..., min_length=1, max_length=128)
    scope: str = Field(..., min_length=1, max_length=64)
    amount: float = Field(default=0.0, ge=0.0)
    ttl: int = Field(default=10, ge=1)


class ExecuteRequest(BaseModel):
    token: str = Field(..., min_length=1, max_length=128)
    payload: Union[Dict[str, Any], str] = Field(default_factory=dict)


class PolicyUpdateRequest(BaseModel):
    max_spend_usd: float = Field(..., gt=0.0, le=1_000_000.0)
    allowed_scopes: List[str] = Field(..., min_length=1)
    max_ttl_sec: int = Field(default=30, ge=1, le=3600)


class FreezeRequest(BaseModel):
    frozen: bool


# ---------------------------------------------------------------------------
# Live Policy Control Plane & Emergency Freeze Endpoints
# ---------------------------------------------------------------------------
@app.post("/v1/policy")
def update_policy(
    req: PolicyUpdateRequest,
    x_admin_key: Optional[str] = Header(default=None, alias="X-Admin-Key"),
) -> Dict[str, Any]:
    """Update persistent policy guardrails and log exact diff to SHA-256 audit chain."""
    _require_admin_key(x_admin_key, "POST /v1/policy")

    cleaned_scopes: List[str] = []
    for s in req.allowed_scopes:
        trimmed = s.strip()
        if trimmed and trimmed not in cleaned_scopes:
            cleaned_scopes.append(trimmed)

    if not cleaned_scopes:
        raise HTTPException(
            status_code=422,
            detail="allowed_scopes must contain at least one valid scope.",
        )

    new_cap = round(float(req.max_spend_usd), 2)
    new_ttl = int(req.max_ttl_sec)

    with _db_lock:
        conn = _get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            prev_row = conn.execute(
                "SELECT max_spend_usd, allowed_scopes, max_ttl_sec, vault_frozen FROM policy_config WHERE id = 1"
            ).fetchone()
            old_cap = float(prev_row["max_spend_usd"]) if prev_row else DEFAULT_POLICY["max_spend_usd"]
            old_ttl = int(prev_row["max_ttl_sec"]) if prev_row else DEFAULT_POLICY["max_ttl_sec"]
            vault_frozen = bool(prev_row["vault_frozen"]) if prev_row else False

            conn.execute(
                """
                UPDATE policy_config
                SET max_spend_usd = ?, allowed_scopes = ?, max_ttl_sec = ?
                WHERE id = 1
                """,
                (new_cap, json.dumps(cleaned_scopes), new_ttl),
            )
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    diff_detail = (
        f"cap: ${old_cap:.2f} -> ${new_cap:.2f} | "
        f"scopes: {','.join(cleaned_scopes)} | "
        f"max_ttl: {old_ttl}s -> {new_ttl}s"
    )
    log_event(
        agent="admin-control-plane",
        scope="policy:update",
        status="POLICY_UPDATED",
        detail=diff_detail,
    )

    return {
        "status": "updated",
        "policy": {
            "max_spend_usd": new_cap,
            "allowed_scopes": cleaned_scopes,
            "max_ttl_sec": new_ttl,
        },
        "vault_frozen": vault_frozen,
        "diff": diff_detail,
    }


@app.post("/v1/freeze")
def toggle_vault_freeze(
    req: FreezeRequest,
    x_admin_key: Optional[str] = Header(default=None, alias="X-Admin-Key"),
) -> Dict[str, Any]:
    """Toggle emergency vault freeze; revokes all active unburned tokens when freezing."""
    _require_admin_key(x_admin_key, "POST /v1/freeze")

    revoked_count = 0
    with _db_lock:
        conn = _get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE policy_config SET vault_frozen = ? WHERE id = 1",
                (1 if req.frozen else 0,),
            )
            if req.frozen:
                cursor = conn.execute("UPDATE tokens SET used = 1 WHERE used = 0")
                revoked_count = cursor.rowcount
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    if req.frozen:
        log_event(
            agent="admin-control-plane",
            scope="vault:freeze",
            status="EMERGENCY_FREEZE_ENABLED",
            detail=f"Emergency vault freeze activated; revoked {revoked_count} active unburned token(s)",
        )
    else:
        log_event(
            agent="admin-control-plane",
            scope="vault:freeze",
            status="VAULT_UNFROZEN",
            detail="Emergency vault freeze lifted; normal agent minting and execution resumed",
        )

    return {
        "vault_frozen": req.frozen,
        "revoked_active_tokens": revoked_count,
    }


# ---------------------------------------------------------------------------
# Ephemeral Token Mint & Execute Endpoints
# ---------------------------------------------------------------------------
@app.post("/v1/mint")
def mint_ephemeral_token(req: MintRequest) -> Dict[str, Any]:
    """Enforce freeze & policy guardrails, then persist a single-use token."""
    policy_state = load_policy_state()

    if policy_state["vault_frozen"]:
        log_event(
            agent=req.agent,
            scope=req.scope,
            status="BLOCKED_VAULT_FROZEN",
            detail="Vault is in EMERGENCY FREEZE — minting halted",
        )
        raise HTTPException(
            status_code=503,
            detail={
                "error": "BLOCKED_VAULT_FROZEN",
                "message": "Vault is in EMERGENCY FREEZE — all agent minting and execution halted",
            },
        )

    if req.scope not in policy_state["allowed_scopes"]:
        log_event(
            agent=req.agent,
            scope=req.scope,
            status="DENIED_SCOPE",
            detail=f"Scope '{req.scope}' is not in policy whitelist",
        )
        raise HTTPException(
            status_code=403,
            detail={
                "error": "DENIED_SCOPE",
                "message": f"Scope '{req.scope}' is not permitted by active policy.",
                "allowed_scopes": policy_state["allowed_scopes"],
            },
        )

    if req.amount > policy_state["max_spend_usd"]:
        log_event(
            agent=req.agent,
            scope=req.scope,
            status="DENIED_CAP",
            detail=f"Requested ${req.amount:,.2f} exceeds ${policy_state['max_spend_usd']:,.2f} transaction cap",
        )
        raise HTTPException(
            status_code=403,
            detail={
                "error": "DENIED_CAP",
                "message": f"Amount ${req.amount:,.2f} exceeds policy cap of ${policy_state['max_spend_usd']:,.2f}.",
                "max_spend_usd": policy_state["max_spend_usd"],
            },
        )

    effective_ttl = min(req.ttl, int(policy_state["max_ttl_sec"]))
    token = f"eph_{secrets.token_hex(16)}"
    now = time.time()
    exp = now + effective_ttl
    rounded_amount = round(req.amount, 2)

    with _db_lock:
        conn = _get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO tokens (token, agent, scope, amount, exp, used, created_at)
                VALUES (?, ?, ?, ?, ?, 0, ?)
                """,
                (token, req.agent, req.scope, rounded_amount, exp, now),
            )
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    log_event(
        agent=req.agent,
        scope=req.scope,
        status="MINTED",
        detail=f"Single-use token minted for ${rounded_amount:,.2f} (TTL {effective_ttl}s)",
    )

    return {
        "ephemeral_token": token,
        "expires_in": effective_ttl,
    }


@app.post("/v1/execute")
def execute_with_token(req: ExecuteRequest) -> Dict[str, Any]:
    """Enforce freeze, atomically burn token, scan payload, execute upstream, and redact."""
    policy_state = load_policy_state()

    if policy_state["vault_frozen"]:
        agent = "unknown"
        scope = "n/a"
        with _db_lock:
            conn = _get_conn()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT agent, scope FROM tokens WHERE token = ?", (req.token,)
                ).fetchone()
                if row is not None:
                    agent = row["agent"]
                    scope = row["scope"]
                    conn.execute(
                        "UPDATE tokens SET used = 1 WHERE token = ? AND used = 0",
                        (req.token,),
                    )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

        log_event(
            agent=agent,
            scope=scope,
            status="BLOCKED_VAULT_FROZEN",
            detail="Vault is in EMERGENCY FREEZE — execution halted and submitted token burned",
        )
        raise HTTPException(
            status_code=503,
            detail={
                "error": "BLOCKED_VAULT_FROZEN",
                "message": "Vault is in EMERGENCY FREEZE — all agent minting and execution halted",
            },
        )

    now = time.time()
    token_row = None
    claimed = False

    with _db_lock:
        conn = _get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            cursor = conn.execute(
                "UPDATE tokens SET used = 1 WHERE token = ? AND used = 0 AND exp > ?",
                (req.token, now),
            )
            if cursor.rowcount == 1:
                claimed = True
            token_row = conn.execute(
                "SELECT token, agent, scope, amount, exp, used, created_at FROM tokens WHERE token = ?",
                (req.token,),
            ).fetchone()
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    if not claimed:
        if token_row is None:
            log_event(
                agent="unknown",
                scope="n/a",
                status="BLOCKED_INVALID",
                detail="Unrecognized ephemeral token presented",
            )
            raise HTTPException(
                status_code=403,
                detail={
                    "error": "BLOCKED_INVALID",
                    "message": "Invalid or unknown ephemeral token.",
                },
            )

        if token_row["used"] == 1:
            log_event(
                agent=token_row["agent"],
                scope=token_row["scope"],
                status="BLOCKED_REPLAY",
                detail="Replay attack detected: token was already atomically burned",
            )
            raise HTTPException(
                status_code=403,
                detail={
                    "error": "BLOCKED_REPLAY",
                    "message": "Token already burned. Replay attempt blocked.",
                },
            )

        log_event(
            agent=token_row["agent"],
            scope=token_row["scope"],
            status="BLOCKED_EXPIRED",
            detail="Ephemeral token expired before execution",
        )
        raise HTTPException(
            status_code=403,
            detail={
                "error": "BLOCKED_EXPIRED",
                "message": "Ephemeral token has expired.",
            },
        )

    assert token_row is not None
    agent = token_row["agent"]
    scope = token_row["scope"]
    amount = float(token_row["amount"])

    # Handle openai:chat with live Groq API (or clean simulated fallback) + redaction
    if scope == "openai:chat":
        prompt = (
            str(req.payload.get("prompt", ""))
            if isinstance(req.payload, dict)
            else str(req.payload)
        )
        model = (
            str(req.payload.get("model", "llama-3.3-70b-versatile"))
            if isinstance(req.payload, dict)
            else "llama-3.3-70b-versatile"
        )

        # Prompt-injection & destructive payload inspection on prompt (token is already burned)
        matched_signature = _detect_prompt_injection(prompt) or _detect_prompt_injection(
            req.payload
        )
        if matched_signature is not None:
            log_event(
                agent=agent,
                scope=scope,
                status="BLOCKED_INJECTION",
                detail=f"Prompt-injection signature blocked ('{matched_signature}'); token burned",
            )
            raise HTTPException(
                status_code=403,
                detail={
                    "error": "BLOCKED_INJECTION",
                    "message": f"Malicious payload blocked by injection firewall (matched: '{matched_signature}').",
                    "token_burned": True,
                },
            )

        clean_text, redacted_count, upstream_mode = _execute_llm_chat(
            prompt=prompt, model=model
        )
        audit_status = "EXECUTED_REDACTED" if redacted_count > 0 else "EXECUTED_BURNED"
        log_event(
            agent=agent,
            scope=scope,
            status=audit_status,
            detail=f"mode={upstream_mode} | model={model} | redacted={redacted_count} | token burned",
        )
        return {
            "status": "success",
            "upstream_mode": upstream_mode,
            "model": model,
            "redacted_count": redacted_count,
            "vault_key_exposed_to_agent": False,
            "redacted_output": clean_text,
        }

    # Prompt-injection & destructive payload inspection for other scopes (token is already burned)
    matched_signature = _detect_prompt_injection(req.payload)
    if matched_signature is not None:
        log_event(
            agent=agent,
            scope=scope,
            status="BLOCKED_INJECTION",
            detail=f"Prompt-injection signature blocked ('{matched_signature}'); token burned",
        )
        raise HTTPException(
            status_code=403,
            detail={
                "error": "BLOCKED_INJECTION",
                "message": f"Malicious payload blocked by injection firewall (matched: '{matched_signature}').",
                "token_burned": True,
            },
        )

    # Execute simulated upstream call with backend master key and redact output
    raw_upstream = _simulate_upstream_call(
        scope=scope,
        amount=amount,
        agent=agent,
        payload=req.payload,
        token=req.token,
    )
    redacted_output = _redact_secrets(raw_upstream)

    log_event(
        agent=agent,
        scope=scope,
        status="EXECUTED_BURNED",
        detail=f"Upstream {scope} executed (${amount:,.2f}); token burned & secrets redacted",
    )

    return {
        "status": "success",
        "vault_key_exposed_to_agent": False,
        "redacted_output": redacted_output,
    }


@app.get("/v1/verify-chain")
def verify_chain_endpoint() -> Dict[str, Any]:
    """Walk the entire audit_log and verify every SHA-256 hash link."""
    return verify_audit_chain()


@app.get("/v1/logs")
def get_audit_logs() -> Dict[str, Any]:
    """Return active policy, freeze status, chain verification state, metrics, and latest 50 events."""
    policy_state = load_policy_state()
    chain_status = verify_audit_chain()

    with _db_lock:
        conn = _get_conn()
        rows = conn.execute(
            """
            SELECT seq, event_id, agent, scope, status, detail, ts, prev_hash, hash
            FROM audit_log
            ORDER BY seq DESC
            LIMIT 50
            """
        ).fetchall()

        counts_row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_events,
                SUM(CASE WHEN status = 'MINTED' THEN 1 ELSE 0 END) AS minted,
                SUM(CASE WHEN status IN ('EXECUTED_BURNED', 'EXECUTED_REDACTED') THEN 1 ELSE 0 END) AS executed,
                SUM(CASE WHEN status LIKE 'DENIED_%' OR status LIKE 'BLOCKED_%' OR status = 'UNAUTHORIZED_POLICY_ATTEMPT' THEN 1 ELSE 0 END) AS blocked
            FROM audit_log
            """
        ).fetchone()

    events = [
        {
            "seq": r["seq"],
            "event_id": r["event_id"],
            "agent": r["agent"],
            "scope": r["scope"],
            "status": r["status"],
            "action": r["status"],
            "detail": r["detail"],
            "ts": r["ts"],
            "timestamp": r["ts"],
            "prev_hash": r["prev_hash"],
            "hash": r["hash"],
        }
        for r in rows
    ]

    metrics = {
        "total_events": int(counts_row["total_events"] or 0),
        "minted": int(counts_row["minted"] or 0),
        "executed": int(counts_row["executed"] or 0),
        "blocked": int(counts_row["blocked"] or 0),
        "master_key_exposures": 0,
    }

    return {
        "policy": {
            "max_spend_usd": policy_state["max_spend_usd"],
            "allowed_scopes": policy_state["allowed_scopes"],
            "max_ttl_sec": policy_state["max_ttl_sec"],
        },
        "vault_frozen": policy_state["vault_frozen"],
        "vault_status": "EMERGENCY_FREEZE" if policy_state["vault_frozen"] else "SEALED",
        "llm_configured": bool(GROQ_API_KEY),
        "upstream_provider": "GROQ_LIVE" if GROQ_API_KEY else "SIMULATED_FALLBACK",
        "head_hash": chain_status["head_hash"],
        "chain_valid": chain_status["valid"],
        "metrics": metrics,
        "events": events,
    }


@app.get("/", include_in_schema=False)
def serve_mission_control() -> FileResponse:
    """Serve the dark-mode Mission Control web dashboard."""
    return FileResponse(BASE_DIR / "index.html", media_type="text/html")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)
