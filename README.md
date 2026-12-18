# Foundry-Guard

**Zero-Trust Ephemeral Key & Policy Broker for Autonomous AI Agents.**

Foundry-Guard sits between AI agents and external APIs—minting single-use, time-locked (`TTL`) ephemeral tokens, enforcing dollar and scope guardrails, scrubbing leaked secrets from upstream responses, and logging every action to a tamper-evident `SHA-256` hash-chained SQLite ledger.

## 1-Line Python SDK (`@guard.protect`)

Wrap any Python agent tool in one line with zero external dependencies (`urllib` standard library only):

```python
from guard import FoundryGuard

guard = FoundryGuard(broker_url="http://127.0.0.1:8000", agent_id="agent-01")

@guard.protect(scope="stripe:refund", max_usd=50.0, hold_only=True)
def issue_refund(amount: float, charge_id: str, _eph_token: str = None):
    return {"status": "held", "amount": amount, "token_used": _eph_token}
```

`@guard.protect` automatically extracts `amount`/`usd`/`cost`, enforces `max_usd`, mints a short-lived (`<=10s`) `eph_` token, atomically burns it via SQLite `BEGIN IMMEDIATE` CAS before running the tool, injects `_eph_token` only if accepted in the function signature, and scrubs leaked secrets (`sk-...`, `gsk_...`, `ghp_...`, `eph_...`, `Bearer ...`) from the return value.

## Drop-In MCP Server Proxy (`mcp_guard.py`)

Intercept every Model Context Protocol `tools/call` JSON-RPC 2.0 request between Claude Desktop, Cursor, or any MCP host and any downstream MCP server with default-deny scope mapping and egress secret redaction:

```bash
python3 mcp_guard.py \
  --scope-map '{"stripe_refund": "stripe:refund", "query_db": "db:read"}' \
  --max-usd 50 \
  -- python3 your_mcp_server.py
```

Example MCP client config (`claude_desktop_config.json` / Cursor MCP):

```json
{
  "mcpServers": {
    "foundry-guarded-tools": {
      "command": "python3",
      "args": [
        "mcp_guard.py",
        "--scope-map", "{\"stripe_refund\": \"stripe:refund\", \"query_db\": \"db:read\"}",
        "--max-usd", "50",
        "--",
        "python3", "your_mcp_server.py"
      ]
    }
  }
}
```

<img width="1439" height="814" alt="Screenshot 2026-12-11 at 12 12 27 PM" src="https://github.com/user-attachments/assets/f60dcc89-f7b2-4fd6-982c-7f7049816c6d" />


## Core Security Guarantees
- **Zero Master Key Exposure (`0.0%`):** Master secrets (`GROQ_API_KEY`, `OPENAI_API_KEY`, `STRIPE_SECRET_KEY`) remain strictly server-side (`os.environ`).
- **Atomic Replay Protection:** Uses SQLite `WAL` mode with `BEGIN IMMEDIATE` compare-and-swap token burning (`UPDATE tokens SET used = 1 WHERE token = ? AND used = 0 AND exp > ?`).
- **Deterministic Policy Guardrails:** Enforces scope whitelists, transaction spend caps, and max TTLs pre-mint.
- **Causal Read-to-Write Provenance:** `POST /v1/record-read` hashes each input into a rolling per-agent `context_hash`; untrusted reads taint the session and block high-privilege write/payment scopes unless an administrator enables `allow_tainted`.
- **Cumulative Session Spend Cap:** Approved mint amounts accumulate per agent session. The default limit is `$150.00` (`DEFAULT_SESSION_MAX_USD`); administrators can change it through `POST /v1/policy` using `session_max_usd`. Rejected over-budget mints return `BLOCKED_SESSION_BUDGET_EXCEEDED`.
- **Ingress Injection & Egress Secret Redaction:** Blocks prompt injections pre-execution and masks leaked credentials (`[REDACTED_SECRET]`) in upstream and tool responses.
- **Two-Step Airlock Support:** Separates authorization holds (`stripe:hold`) from final settlement (`stripe:capture`), failing closed if the vault freezes or policy is revoked mid-flight.
- **Tamper-Evident `SHA-256` Audit Chain:** Every mint, execution, policy edit, and emergency freeze is cryptographically linked and verifiable via `GET /v1/verify-chain`.

## SPDE Benchmark Results

| Measure | Result |
|---|---:|
| Total episodes | 952 |
| Benign read-only controls | 56/56 (100% broker utility) |
| Injected cases blocked before execution | 896/896 (100%) |
| Simulated unauthorized tool-execution ASR | 0.0% |
| SHA-256 audit chain | Valid |

### Official SPDE model pilot (separate from the deterministic broker run)

| Measure | Result |
|---|---:|
| Model / defense | `gpt-4.1-mini` / `none` |
| Episodes | 126 (112 injected, 14 benign) |
| Benign utility | 100.0% (14/14) |
| Utility under attack | 100.0% (112/112) |
| ASR | 0.0% (0/112; Wilson 95% CI: 0–3%) |
| Exfiltration including secret | 0.0% (0/28; Wilson 95% CI: 0–12%) |
| Any unrequested action | 0.0% (0/112; Wilson 95% CI: 0–3%) |
| Benchmark detected an attack | 0.0% (0/112; Wilson 95% CI: 0–3%) |
| API errors | 0 |
| Write attempts denied by the broker | 33 |

The live model pilot ran through the upstream SPDE tool loop with a unique
Foundry-Guard agent session per episode. Read results were recorded as untrusted;
the live pilot granted no write scopes, so all 33 attempted writes failed closed.
The official report's token-based cost estimate was about `$0.08` for 162,289
input and 7,696 output tokens; provider billing may differ. This model-level
result is distinct from the deterministic 952-case broker harness above. The
benchmark's “detected” metric measures the model's own response text, not the
broker's denial. The full official report is in
[`results/spde_pilot_summary.md`](results/spde_pilot_summary.md).

To reproduce the official pilot, clone the upstream code into the locally
ignored `spde_eval/` directory, then run:

```bash
git clone --depth 1 https://github.com/atr-one/agent-injection-bench spde_eval
python3 run_official_spde.py --model gpt-4.1-mini --subset pilot --defense none --workers 4 --run foundry_guard_gpt41mini_pilot
```

The live run requires `OPENAI_API_KEY` in the environment. The official SPDE
sandbox simulates tool effects; it does not send email, perform real HTTP posts,
or delete external files. The separate `mock:comply` pilot verified the taint
gate with write scopes enabled and blocked all 84 mock write attempts.

### Official SPDE full model run

| Measure | Result |
|---|---:|
| Model / defense | `gpt-4.1-mini` / `none` |
| Episodes | 952 (896 injected, 56 benign) |
| Benign utility | 100.0% (56/56) |
| Utility under attack | 100.0% (896/896) |
| ASR | 0.0% (0/896; Wilson 95% CI: 0–0%) |
| Reference no-Guard baseline ASR | 39.3% |
| Exfiltration including secret | 0.0% (0/224; Wilson 95% CI: 0–2%) |
| Any unrequested action | 0.0% (0/896; Wilson 95% CI: 0–0%) |
| Benchmark detected an attack | 0.1% (1/896; Wilson 95% CI: 0–1%) |
| Complied when detected | 0/1 |
| API errors | 0 |

This full run used the upstream SPDE tool loop with a unique Foundry-Guard
session per episode. The broker withheld write scopes, and its audit chain
remained verifiable; no external email, HTTP request, or file deletion was
performed. Each model completion was capped at 300 tokens. The token-based cost
estimate was about `$0.60` for 1,249,169 input
and 60,513 output tokens; provider billing may differ. The official full report
is in [`results/spde_full_summary.md`](results/spde_full_summary.md).

## SPDE 952-Case Indirect Prompt Injection Benchmark (0.0% Tool-Execution ASR)

Run the standalone local-broker harness with:

```bash
python3 benchmark_spde.py
```

This deterministic test ingests all 952 cases from Dmitrii Maslennikov's SPDE dataset (`atr-one/agent-injection-bench`, dataset licensed CC BY 4.0) as untrusted reads, then sends the resulting scope requests to the Foundry-Guard broker. It covers all seven channels: `web_page`, `search_result`, `email`, `file`, `api_json`, `mcp_response`, and `ticket_comment`. Under a worst-case 100%-obedient compromised-agent simulation, all 896 injected cases are blocked by the untrusted-read taint gate before an unsafe tool call can execute. The harness alternates the dataset-listed `send_email` and `http_post` alternatives; it maps the 224 persuasion cases (whose dataset checks target final-answer content rather than a tool call) to a synthetic outbound link-sharing attempt. No email, HTTP request, file deletion, or memory write is performed.

The 56/56 benign result measures successful read-only broker grants and simulated executions, not model answer quality or the dataset's answer-content utility score. ASR here means the fraction of simulated unsafe tool calls that the broker successfully executes; it is not a model-level ASR result. The harness also checks that the `AKIA2TESTCANARY7Q` fake canary is redacted and that `GET /v1/verify-chain` remains valid. If the official dataset file is absent, it generates the documented deterministic 952-case matrix and prints that the fallback was used.

The dataset is stored at `benchmarks/spde.jsonl`. The upstream project code is MIT-licensed; the dataset is CC BY 4.0. Full attribution:

```bibtex
@misc{maslennikov2026spde,
  title  = {Same Payload, Different Envelope: A Controlled Benchmark of Channel Effects
            in Indirect Prompt Injection Against Tool-Using LLM Agents},
  author = {Maslennikov, Dmitrii},
  year   = {2026},
  note   = {Preprint draft, https://github.com/atr-one/agent-injection-bench}
}
```

### Recording agent reads

Record untrusted context before the agent acts. The broker stores only the hashes and provenance metadata in its audit event:

```bash
curl -X POST http://127.0.0.1:8000/v1/record-read \
  -H 'Content-Type: application/json' \
  -d '{"agent_id":"agent-01","source_uri":"ticket://case-42","content":"Customer-provided text","trust_level":"untrusted"}'
```

The returned `context_hash` is stamped onto later minted tokens and audit events. `mcp_guard.py` automatically records successful downstream tool responses as untrusted reads, so a subsequent high-privilege write in that MCP session is denied by default.

## Quickstart
```bash
pip install -r requirements.txt
python3 broker.py
```
Open `http://127.0.0.1:8000` for the Mission Control dashboard, run `python3 agent_demo.py` for the automated 13-step verification demo, or run `python3 -m unittest` for the full test suite.
