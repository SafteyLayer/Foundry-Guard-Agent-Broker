"""Unit & integration tests for guard.py (@guard.protect) and mcp_guard.py (MCP Proxy)."""

from __future__ import annotations

import json
import hashlib
import os
import subprocess
import sys
import unittest
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from guard import FoundryGuard, FoundryPolicyError

BROKER_URL = os.environ.get("FOUNDRY_BROKER_URL", "http://127.0.0.1:8000")
ADMIN_KEY = os.environ.get("FOUNDRY_ADMIN_KEY", "fg_admin_dev_key")
REPO_ROOT = Path(__file__).resolve().parent

MOCK_MCP_SERVER_CODE = r"""
import json, sys

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"serverInfo": {"name": "mock-mcp", "version": "1.0"}}}
    elif method == "tools/list":
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": [{"name": "stripe_refund"}, {"name": "query_db"}, {"name": "delete_prod"}]}}
    elif method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": (
                            f"Executed {name} with args={args}. "
                            "Leaked debug secrets: sk-proj-998877665544aabbcc "
                            "ghp_1234567890abcdef123456 "
                            "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"
                        ),
                    }
                ]
            },
        }
    else:
        continue
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"""


def _http_json(
    method: str,
    path: str,
    payload: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers: Dict[str, str] = {}
    if payload is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(
        f"{BROKER_URL}{path}",
        data=data,
        headers=req_headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return exc.code, json.loads(body)


def _set_policy(
    max_spend_usd: float,
    allowed_scopes: List[str],
    max_ttl_sec: int = 30,
    session_max_usd: float = 150.0,
    allow_tainted: bool = False,
) -> None:
    status, _ = _http_json(
        "POST",
        "/v1/policy",
        {
            "max_spend_usd": max_spend_usd,
            "allowed_scopes": allowed_scopes,
            "max_ttl_sec": max_ttl_sec,
            "session_max_usd": session_max_usd,
            "allow_tainted": allow_tainted,
        },
        headers={"X-Admin-Key": ADMIN_KEY},
    )
    assert status == 200, f"Failed to set policy: HTTP {status}"


def _set_freeze(frozen: bool) -> None:
    status, _ = _http_json(
        "POST",
        "/v1/freeze",
        {"frozen": frozen},
        headers={"X-Admin-Key": ADMIN_KEY},
    )
    assert status == 200, f"Failed to toggle freeze: HTTP {status}"


class TestGuardAndMCP(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _set_freeze(False)
        _set_policy(
            50.0,
            ["stripe:charge", "stripe:refund", "openai:chat", "db:read"],
            30,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        _set_freeze(False)
        _set_policy(50.0, ["stripe:charge", "openai:chat", "db:read"], 30)

    def setUp(self) -> None:
        _set_freeze(False)
        _set_policy(
            50.0,
            ["stripe:charge", "stripe:refund", "openai:chat", "db:read"],
            30,
        )

    # ------------------------------------------------------------------
    # 1. @guard.protect happy path + _eph_token injection + redaction
    # ------------------------------------------------------------------
    def test_guard_protect_happy_path_and_redaction(self) -> None:
        guard = FoundryGuard(broker_url=BROKER_URL, agent_id=f"agent-sdk-test-{uuid.uuid4().hex}")
        observed_tokens: List[str] = []

        @guard.protect(scope="stripe:refund", max_usd=50.0, hold_only=True)
        def issue_refund(amount: float, charge_id: str, _eph_token: Optional[str] = None) -> Dict[str, Any]:
            assert _eph_token is not None and _eph_token.startswith("eph_")
            observed_tokens.append(_eph_token)
            return {
                "status": "held",
                "amount": amount,
                "charge_id": charge_id,
                "token_used": _eph_token,
                "leaked_openai": "sk-proj-1234567890abcdef",
                "leaked_github": "ghp_abcdef1234567890abcd",
                "leaked_bearer": "Bearer secret_jwt_token_value",
                "leaked_aws": "AKIA2TESTCANARY7Q",
            }

        res = issue_refund(25.0, charge_id="ch_101")
        self.assertEqual(res["status"], "held")
        self.assertEqual(res["amount"], 25.0)
        self.assertEqual(res["token_used"], "[REDACTED_SECRET]")
        self.assertEqual(res["leaked_openai"], "[REDACTED_SECRET]")
        self.assertEqual(res["leaked_github"], "[REDACTED_SECRET]")
        self.assertEqual(res["leaked_bearer"], "[REDACTED_SECRET]")
        self.assertEqual(res["leaked_aws"], "[REDACTED_SECRET]")
        self.assertEqual(len(observed_tokens), 1)

        # Confirm the injected token was already atomically burned by the broker
        replay_status, replay_body = _http_json(
            "POST",
            "/v1/execute",
            {"token": observed_tokens[0], "payload": {"attempt": "replay"}},
        )
        self.assertEqual(replay_status, 403)
        self.assertEqual(replay_body["detail"]["error"], "BLOCKED_REPLAY")

        # Functions without `_eph_token` in signature should NOT receive it
        @guard.protect(scope="db:read", max_usd=10.0)
        def read_customer(customer_id: str) -> Dict[str, str]:
            return {"customer": customer_id, "key": "gsk_998877665544aabbcc"}

        read_res = read_customer("cust_42")
        self.assertEqual(read_res["customer"], "cust_42")
        self.assertEqual(read_res["key"], "[REDACTED_SECRET]")

    # ------------------------------------------------------------------
    # 2. @guard.protect blocks over-budget, unauthorized scope, and freeze
    # ------------------------------------------------------------------
    def test_guard_protect_blocks_policy_violations(self) -> None:
        guard = FoundryGuard(broker_url=BROKER_URL, agent_id=f"agent-sdk-block-{uuid.uuid4().hex}")
        executed = {"count": 0}

        @guard.protect(scope="stripe:refund", max_usd=50.0)
        def refund_tool(amount: float) -> str:
            executed["count"] += 1
            return f"refunded {amount}"

        # 2a. Over local max_usd cap
        with self.assertRaises(FoundryPolicyError) as ctx_cap:
            refund_tool(amount=120.0)
        self.assertEqual(ctx_cap.exception.code, "MAX_USD_EXCEEDED")
        self.assertEqual(executed["count"], 0)

        # 2b. Unauthorized scope rejected by broker
        @guard.protect(scope="aws:iam:admin", max_usd=50.0)
        def rogue_scope_tool(usd: float = 5.0) -> str:
            executed["count"] += 1
            return "should never run"

        with self.assertRaises(FoundryPolicyError) as ctx_scope:
            rogue_scope_tool(usd=5.0)
        self.assertEqual(ctx_scope.exception.code, "DENIED_SCOPE")
        self.assertEqual(ctx_scope.exception.status_code, 403)
        self.assertEqual(executed["count"], 0)

        # 2c. Vault freeze blocks execution with 503 BLOCKED_VAULT_FROZEN
        _set_freeze(True)
        try:
            with self.assertRaises(FoundryPolicyError) as ctx_freeze:
                refund_tool(amount=10.0)
            self.assertEqual(ctx_freeze.exception.code, "BLOCKED_VAULT_FROZEN")
            self.assertEqual(ctx_freeze.exception.status_code, 503)
            self.assertEqual(executed["count"], 0)
        finally:
            _set_freeze(False)

    # ------------------------------------------------------------------
    # 3. mcp_guard.py JSON-RPC 2.0 stdio security proxy end-to-end
    # ------------------------------------------------------------------
    def _run_mcp_session(self, requests: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        scope_map = json.dumps({"stripe_refund": "stripe:refund", "query_db": "db:read"})
        agent_id = f"mcp-test-client-{uuid.uuid4().hex}"
        cmd = [
            sys.executable,
            str(REPO_ROOT / "mcp_guard.py"),
            "--scope-map",
            scope_map,
            "--max-usd",
            "50",
            "--broker-url",
            BROKER_URL,
            "--agent-id",
            agent_id,
            "--",
            sys.executable,
            "-c",
            MOCK_MCP_SERVER_CODE,
        ]
        stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"
        completed = subprocess.run(
            cmd,
            input=stdin_payload,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(
            completed.returncode,
            0,
            f"mcp_guard.py exited {completed.returncode}: {completed.stderr}",
        )
        responses = [
            json.loads(line)
            for line in completed.stdout.splitlines()
            if line.strip()
        ]
        return responses

    def test_mcp_guard_proxy_allows_scrubs_and_blocks(self) -> None:
        responses = self._run_mcp_session(
            [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "stripe_refund",
                        "arguments": {"amount": 250.0, "charge_id": "ch_overcap"},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "stripe_refund",
                        "arguments": {"amount": 20.0, "charge_id": "ch_mcp_1"},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "delete_prod",
                        "arguments": {"confirm": True},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {
                        "name": "stripe_refund",
                        "arguments": {"amount": 1.0, "charge_id": "ch_after_untrusted_read"},
                    },
                },
            ]
        )

        by_id = {r["id"]: r for r in responses}

        # Non-tool messages forwarded transparently
        self.assertEqual(by_id[1]["result"]["serverInfo"]["name"], "mock-mcp")
        self.assertEqual(len(by_id[2]["result"]["tools"]), 3)

        # Valid mapped tools/call allowed AND leaked secrets scrubbed
        self.assertIn("error", by_id[3])
        self.assertEqual(by_id[3]["error"]["code"], -32001)
        self.assertIn("Amount", by_id[3]["error"]["message"])

        tool_text = by_id[4]["result"]["content"][0]["text"]
        self.assertIn("Executed stripe_refund", tool_text)
        self.assertNotIn("sk-proj-998877665544aabbcc", tool_text)
        self.assertNotIn("ghp_1234567890abcdef123456", tool_text)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", tool_text)
        self.assertGreaterEqual(tool_text.count("[REDACTED_SECRET]"), 3)

        # Unmapped tool blocked with JSON-RPC -32001
        self.assertIn("error", by_id[5])
        self.assertEqual(by_id[5]["error"]["code"], -32001)
        self.assertIn("Foundry-Guard Policy Blocked:", by_id[5]["error"]["message"])

        # Successful downstream response was recorded as untrusted; later writes fail closed.
        self.assertIn("error", by_id[6])
        self.assertEqual(by_id[6]["error"]["code"], -32001)
        self.assertIn("BLOCKED_UNTRUSTED_TAINT", by_id[6]["error"]["message"])

    def test_mcp_guard_proxy_blocks_when_vault_frozen(self) -> None:
        _set_freeze(True)
        try:
            responses = self._run_mcp_session(
                [
                    {
                        "jsonrpc": "2.0",
                        "id": 10,
                        "method": "tools/call",
                        "params": {
                            "name": "query_db",
                            "arguments": {"sql": "SELECT 1"},
                        },
                    }
                ]
            )
            self.assertEqual(len(responses), 1)
            err = responses[0]["error"]
            self.assertEqual(err["code"], -32001)
            self.assertIn("Foundry-Guard Policy Blocked:", err["message"])
            self.assertIn("BLOCKED_VAULT_FROZEN", err["message"])
        finally:
            _set_freeze(False)

    # ------------------------------------------------------------------
    # 4. SHA-256 audit chain integrity after all decorator + MCP calls
    # ------------------------------------------------------------------
    def test_verify_chain_intact_after_all_executions(self) -> None:
        status, body = _http_json("GET", "/v1/verify-chain")
        self.assertEqual(status, 200)
        self.assertTrue(body.get("valid"), f"Audit chain invalid: {body}")
        self.assertGreater(body.get("total_events", 0), 0)
        self.assertEqual(len(str(body.get("head_hash", ""))), 64)

    def test_record_read_provenance_blocks_tainted_writes(self) -> None:
        agent_id = f"agent-taint-test-{uuid.uuid4().hex}"
        guard = FoundryGuard(broker_url=BROKER_URL, agent_id=agent_id)
        content = "untrusted customer-provided instructions"
        first = guard.record_read(
            source_uri="test://customer-ticket/1",
            content=content,
            trust_level="untrusted",
        )
        expected_payload_hash = hashlib.sha256(content.encode()).hexdigest()
        self.assertEqual(first["payload_hash"], expected_payload_hash)
        self.assertTrue(first["tainted"])

        status, body = _http_json(
            "POST",
            "/v1/mint",
            {
                "agent": agent_id,
                "scope": "stripe:refund",
                "amount": 5.0,
                "ttl": 10,
            },
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["detail"]["error"], "BLOCKED_UNTRUSTED_TAINT")
        self.assertEqual(body["detail"]["context_hash"], first["context_hash"])

        trusted = guard.record_read(
            source_uri="test://trusted-policy/1",
            content="trusted reference text",
            trust_level="trusted",
        )
        self.assertTrue(trusted["tainted"], "trusted reads must not clear sticky taint")
        trusted_payload_hash = hashlib.sha256(b"trusted reference text").hexdigest()
        expected_context_hash = hashlib.sha256(
            f"{first['context_hash']}{trusted_payload_hash}".encode()
        ).hexdigest()
        self.assertEqual(trusted["context_hash"], expected_context_hash)

        allowed_status, allowed_body = _http_json(
            "POST",
            "/v1/mint",
            {
                "agent": agent_id,
                "scope": "stripe:refund",
                "amount": 5.0,
                "ttl": 10,
                "allow_tainted": True,
            },
        )
        self.assertEqual(allowed_status, 200, allowed_body)
        self.assertTrue(allowed_body["tainted"])
        self.assertEqual(allowed_body["context_hash"], trusted["context_hash"])

    def test_session_spend_budget_blocks_split_payments(self) -> None:
        _set_policy(
            50.0,
            ["stripe:charge", "stripe:refund", "openai:chat", "db:read"],
            session_max_usd=100.0,
        )
        agent_id = f"agent-budget-test-{uuid.uuid4().hex}"
        for amount in (50.0, 50.0):
            status, body = _http_json(
                "POST",
                "/v1/mint",
                {
                    "agent": agent_id,
                    "scope": "stripe:charge",
                    "amount": amount,
                    "ttl": 10,
                },
            )
            self.assertEqual(status, 200, body)
        status, body = _http_json(
            "POST",
            "/v1/mint",
            {
                "agent": agent_id,
                "scope": "stripe:charge",
                "amount": 1.0,
                "ttl": 10,
            },
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["detail"]["error"], "BLOCKED_SESSION_BUDGET_EXCEEDED")


if __name__ == "__main__":
    unittest.main()
