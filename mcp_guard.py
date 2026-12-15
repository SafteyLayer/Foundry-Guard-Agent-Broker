"""Foundry-Guard Native MCP (Model Context Protocol) JSON-RPC 2.0 Security Proxy.

Sits transparently over stdio between any MCP client (Claude Desktop, Cursor,
custom MCP host) and any downstream MCP server command. Intercepts every
`tools/call` request, enforces default-deny scope mapping and spend caps, mints
and atomically burns a single-use `eph_` token against the Foundry-Guard broker,
blocks unauthorized/over-cap/frozen calls with JSON-RPC error code `-32001`, and
scrubs leaked secrets from downstream tool responses.

Usage:
    python3 mcp_guard.py \\
        --scope-map '{"stripe_refund": "stripe:refund", "query_db": "db:read"}' \\
        --max-usd 50 \\
        -- python3 your_mcp_server.py
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import threading
from typing import Any, Dict, List, Optional, Set, TextIO

from guard import AMOUNT_PARAM_NAMES, FoundryGuard, FoundryPolicyError, redact_value

POLICY_BLOCKED_ERROR_CODE = -32001


def _extract_mcp_amount(arguments: Any) -> float:
    if not isinstance(arguments, dict):
        return 0.0
    for key in AMOUNT_PARAM_NAMES:
        if key in arguments and arguments[key] is not None:
            try:
                return float(arguments[key])
            except (TypeError, ValueError):
                pass
    return 0.0


def _make_jsonrpc_error(req_id: Any, reason: str) -> Dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": POLICY_BLOCKED_ERROR_CODE,
            "message": f"Foundry-Guard Policy Blocked: {reason}",
        },
    }


class MCPGuardProxy:
    """Stdio JSON-RPC 2.0 security proxy backed by Foundry-Guard."""

    def __init__(
        self,
        scope_map: Dict[str, str],
        broker_url: str = "http://127.0.0.1:8000",
        agent_id: str = "mcp-proxy",
        max_usd: Optional[float] = None,
        ttl: int = 10,
    ) -> None:
        self.scope_map = dict(scope_map)
        self.max_usd = max_usd
        self.ttl = max(1, min(int(ttl), 10))
        self.guard = FoundryGuard(broker_url=broker_url, agent_id=agent_id)
        self._tool_call_ids: Dict[Any, str] = {}
        self._inflight_tool_calls: Set[Any] = set()
        self._condition = threading.Condition()

    def evaluate_client_message(
        self, msg: Dict[str, Any]
    ) -> tuple[bool, Optional[Dict[str, Any]]]:
        """Evaluate a client JSON-RPC message.

        Returns `(should_forward, immediate_error_response)`.
        """
        if msg.get("method") != "tools/call":
            return True, None

        req_id = msg.get("id")
        params = msg.get("params") or {}
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}

        if not tool_name or tool_name not in self.scope_map:
            return False, _make_jsonrpc_error(
                req_id,
                f"Unmapped MCP tool '{tool_name}' denied under default-deny policy",
            )

        scope = self.scope_map[tool_name]
        amount = _extract_mcp_amount(arguments)

        if self.max_usd is not None and amount > float(self.max_usd):
            return False, _make_jsonrpc_error(
                req_id,
                f"Amount ${amount:,.2f} exceeds proxy max-usd cap of ${float(self.max_usd):,.2f}",
            )

        try:
            mint_resp = self.guard.mint(scope=scope, amount=amount, ttl=self.ttl)
            eph_token = mint_resp["ephemeral_token"]
            self.guard.execute(
                token=eph_token,
                payload={
                    "mcp_tool": tool_name,
                    "scope": scope,
                    "amount": amount,
                    "arguments": arguments,
                },
            )
        except FoundryPolicyError as exc:
            return False, _make_jsonrpc_error(req_id, f"{exc.code}: {exc.message}")

        if req_id is not None:
            with self._condition:
                self._tool_call_ids[req_id] = str(tool_name)
                self._inflight_tool_calls.add(req_id)

        return True, None

    def process_server_message(self, msg: Dict[str, Any]) -> Dict[str, Any]:
        """Scrub leaked secrets from downstream `tools/call` JSON-RPC responses."""
        req_id = msg.get("id")
        tool_name: Optional[str] = None
        if req_id is not None:
            with self._condition:
                if req_id in self._tool_call_ids:
                    tool_name = self._tool_call_ids.pop(req_id)

        if tool_name is None:
            return msg

        try:
            if "result" in msg:
                scrubbed = dict(msg)
                scrubbed["result"] = redact_value(msg["result"])
                result = scrubbed["result"]
                if not (isinstance(result, dict) and result.get("isError") is True):
                    self.guard.record_read(
                        source_uri=f"mcp://tool/{tool_name}",
                        content=json.dumps(result, sort_keys=True, separators=(",", ":")),
                        trust_level="untrusted",
                    )
                return scrubbed
            return msg
        except FoundryPolicyError as exc:
            return _make_jsonrpc_error(
                req_id,
                f"READ_PROVENANCE_FAILED: {exc.code}: {exc.message}",
            )
        finally:
            with self._condition:
                self._inflight_tool_calls.discard(req_id)
                self._condition.notify_all()

    def run(
        self,
        downstream_cmd: List[str],
        client_in: TextIO = sys.stdin,
        client_out: TextIO = sys.stdout,
    ) -> int:
        """Spawn the downstream MCP server and proxy JSON-RPC messages over stdio."""
        proc = subprocess.Popen(
            downstream_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            bufsize=1,
        )
        assert proc.stdin is not None
        assert proc.stdout is not None

        out_lock = threading.Lock()

        def write_to_client(obj: Dict[str, Any]) -> None:
            line = json.dumps(obj, separators=(",", ":")) + "\n"
            with out_lock:
                client_out.write(line)
                client_out.flush()

        def relay_server_to_client() -> None:
            try:
                for raw_line in proc.stdout:  # type: ignore[union-attr]
                    stripped = raw_line.strip()
                    if not stripped:
                        continue
                    try:
                        msg = json.loads(stripped)
                    except json.JSONDecodeError:
                        with out_lock:
                            client_out.write(raw_line)
                            client_out.flush()
                        continue
                    cleaned = self.process_server_message(msg)
                    write_to_client(cleaned)
            except Exception:
                pass

        relay_thread = threading.Thread(target=relay_server_to_client, daemon=True)
        relay_thread.start()

        try:
            for raw_line in client_in:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    msg = json.loads(stripped)
                except json.JSONDecodeError:
                    proc.stdin.write(raw_line)
                    proc.stdin.flush()
                    continue

                if msg.get("method") == "tools/call":
                    # Do not authorize a later action until the prior tool result
                    # has been added to the provenance context and taint state.
                    with self._condition:
                        ready = self._condition.wait_for(
                            lambda: not self._inflight_tool_calls,
                            timeout=60.0,
                        )
                    if not ready:
                        if msg.get("id") is not None:
                            write_to_client(
                                _make_jsonrpc_error(
                                    msg.get("id"),
                                    "Timed out waiting for previous tool provenance recording",
                                )
                            )
                        continue

                should_forward, err_resp = self.evaluate_client_message(msg)
                if not should_forward:
                    if err_resp is not None and msg.get("id") is not None:
                        write_to_client(err_resp)
                    continue

                proc.stdin.write(json.dumps(msg, separators=(",", ":")) + "\n")
                proc.stdin.flush()
        finally:
            try:
                proc.stdin.close()
            except Exception:
                pass
            relay_thread.join(timeout=5.0)
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=2.0)

        return proc.returncode if proc.returncode is not None else 0


def parse_args(argv: Optional[List[str]] = None) -> tuple[argparse.Namespace, List[str]]:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if "--" in raw_argv:
        sep_idx = raw_argv.index("--")
        proxy_argv = raw_argv[:sep_idx]
        downstream_cmd = raw_argv[sep_idx + 1 :]
    else:
        proxy_argv = raw_argv
        downstream_cmd = []

    parser = argparse.ArgumentParser(
        description="Foundry-Guard Native MCP JSON-RPC 2.0 Security Proxy"
    )
    parser.add_argument(
        "--scope-map",
        required=True,
        help='JSON object mapping MCP tool names to Foundry-Guard scopes, e.g. \'{"query_db": "db:read"}\'',
    )
    parser.add_argument(
        "--max-usd",
        type=float,
        default=None,
        help="Optional maximum USD transaction cap enforced by the proxy",
    )
    parser.add_argument(
        "--broker-url",
        default="http://127.0.0.1:8000",
        help="Foundry-Guard broker URL (default: http://127.0.0.1:8000)",
    )
    parser.add_argument(
        "--agent-id",
        default="mcp-proxy",
        help="Agent ID recorded in the SHA-256 audit ledger (default: mcp-proxy)",
    )
    parser.add_argument(
        "--ttl",
        type=int,
        default=10,
        help="Ephemeral token TTL in seconds, max 10 (default: 10)",
    )

    args = parser.parse_args(proxy_argv)
    if not downstream_cmd:
        parser.error("Provide the downstream MCP server command after `--`.")

    return args, downstream_cmd


def main(argv: Optional[List[str]] = None) -> int:
    args, downstream_cmd = parse_args(argv)
    try:
        scope_map = json.loads(args.scope_map)
        if not isinstance(scope_map, dict):
            raise ValueError("scope-map must be a JSON object")
    except Exception as exc:
        sys.stderr.write(f"Invalid --scope-map JSON: {exc}\n")
        return 2

    proxy = MCPGuardProxy(
        scope_map={str(k): str(v) for k, v in scope_map.items()},
        broker_url=args.broker_url,
        agent_id=args.agent_id,
        max_usd=args.max_usd,
        ttl=args.ttl,
    )
    return proxy.run(downstream_cmd)


if __name__ == "__main__":
    sys.exit(main())
