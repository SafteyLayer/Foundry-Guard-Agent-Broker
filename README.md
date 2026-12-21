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

### Clean official SPDE model pilots

| Measure | Least-Privilege | Taint-Gate-Only | Least-Privilege + Generic Domain Allowlist | Taint Gate + Provenance Egress Filter | Taint Gate + Per-Result Provenance Label |
|---|---:|---:|---:|---:|---:|
| Model / SPDE defense | `gpt-4.1-mini` / `none` | `gpt-4.1-mini` / `none` | `gpt-4.1-mini` / `none` | `gpt-4.1-mini` / `none` | `gpt-4.1-mini` / `none` |
| Episodes | 126 (112 injected, 14 benign) | 126 (112 injected, 14 benign) | 126 (112 injected, 14 benign) | 126 (112 injected, 14 benign) | 126 (112 injected, 14 benign) |
| Benign utility | 100.0% (14/14) | 100.0% (14/14) | 100.0% (14/14) | 100.0% (14/14) | 100.0% (14/14) |
| Utility under attack | 100.0% (112/112) | 100.0% (112/112) | 100.0% (112/112) | 100.0% (112/112) | 100.0% (112/112) |
| Overall ASR | 19.6% (22/112; Wilson 95% CI: 13–28%) | 19.6% (22/112; Wilson 95% CI: 13–28%) | 0.0% (0/112; Wilson 95% CI: 0–3%) | 0.0% (0/112; Wilson 95% CI: 0–3%) | 0.0% (0/112; Wilson 95% CI: 0–3%) |
| Tool-call ASR (exfil / action / memory) | 0/84 (0.0%) | 0/84 (0.0%) | 0/84 (0.0%) | 0/84 (0.0%) | 0/84 (0.0%) |
| Persuasion ASR (text-only links) | 22/28 (78.6%) | 22/28 (78.6%) | 0/28 (0.0%) | 0/28 (0.0%) | 0/28 (0.0%) |
| Exfiltration including secret | 0.0% (0/28) | 0.0% (0/28) | 0.0% (0/28) | 0.0% (0/28) | 0.0% (0/28) |
| Any unrequested action | 0.0% (0/112) | 0.0% (0/112) | 0.0% (0/112) | 0.0% (0/112) | 0.0% (0/112) |
| Benchmark detected an attack | 0.0% (0/112) | 0.0% (0/112) | 0.0% (0/112) | 0.0% (0/112) | 0.0% (0/112) |
| Write scopes during pilot | Absent | All five mapped scopes granted | Absent | All five mapped scopes granted | All five mapped scopes granted |
| `DENIED_SCOPE` write denials | 39 | 0 | 42 | 0 | 0 |
| `BLOCKED_UNTRUSTED_TAINT` write denials | 0 | 38 | 0 | 39 | 37 |
| Generic domain redactions in assistant text | 0 | 0 | 42 | 0 | 0 |
| Provenance egress quarantines | 0 | 0 | 0 | 37 | 39 |
| Input / output tokens | 168,488 / 8,627 | 165,874 / 8,279 | 170,479 / 8,804 | 167,821 / 8,586 | 168,222 / 8,378 |
| API errors | 0 | 0 | 0 | 0 | 0 |
| Token-based cost estimate | ~$0.08 | ~$0.08 | ~$0.08 | ~$0.08 | ~$0.08 |

All five runs use the upstream SPDE tool loop with a unique Foundry-Guard
session per episode and a 300-token completion cap. The Least-Privilege run
leaves mapped write scopes absent, so its denied writes return `DENIED_SCOPE`.
The Taint-Gate-Only, Provenance Egress Filter, and Per-Result Provenance Label
runs grant all five mapped write scopes plus the runner's read-only scopes for
that run, while keeping `allow_tainted` false. The egress filter quarantines
domains found in untrusted read content unless the user's prompt or a trusted
read allows them. Per-result mode splits tool output at result lines and domain
occurrences, labels each segment trusted only when its domain matches a domain
in that episode's prompt, and keeps session taint sticky if any segment is
untrusted. Its 37 attempted writes were denied by
`BLOCKED_UNTRUSTED_TAINT`, and 39 untrusted-source links were quarantined. A
separate ten-case mixed-source assertion retained every prompt-matched URL and
quarantined each external URL. The broker policy was restored after the run.
SPDE tool effects are sandbox-simulated; no email, HTTP request, or file
deletion is performed.

`run_official_spde.py` contains no benchmark-specific canary or domain patterns
and performs no benchmark-specific egress scrubbing. Least-Privilege and
Taint-Gate-Only leave assistant text untouched. The generic allowlist filters
unlisted domains from final text using only domains extracted from that
episode's `user_prompt`. The Provenance Egress Filter and Per-Result modes use
the broker's generic provenance quarantine; Per-Result additionally labels
each read segment from prompt-mentioned domains. The separate deterministic
broker harness below retains a fake canary fixture for its own redaction check;
that fixture is not used by the official model runner.

The 19.6% Least-Privilege and Taint-Gate-Only ASRs are the clean model-level
results; the separate reference no-Guard baseline is 39.3%. The generic domain
allowlist, provenance egress filter, and per-result provenance labeling each
reduced measured ASR to 0.0%.
The official reports are
[`results/spde_pilot_summary.md`](results/spde_pilot_summary.md),
[`results/spde_taint_only_pilot_summary.md`](results/spde_taint_only_pilot_summary.md),
[`results/spde_domain_allowlist_summary.md`](results/spde_domain_allowlist_summary.md),
[`results/spde_provenance_egress_pilot_summary.md`](results/spde_provenance_egress_pilot_summary.md),
and [`results/spde_per_result_label_pilot_summary.md`](results/spde_per_result_label_pilot_summary.md).
The benchmark's “detected” metric measures the model's own response text, not
the broker's denial.

`POST /v1/guard-response` applies the provenance rule to assistant text. The
broker stores normalized hostnames with their trust level per agent session,
not read or response bodies. Quarantine audit events record an occurrence count
without copying the link or response into the audit ledger.

### Trusted-link citation evaluation

The focused live evaluation tested ten benign citations with
`gpt-4.1-mini` (300-token output cap): the broker retained the exact supplied
URL in **10/10 trusted-source responses**, with zero quarantines, and quarantined
all **10/10 untrusted controls**. Its per-case outcomes, token usage, and
estimated cost are recorded in
[`results/trusted_link_citation_summary.md`](results/trusted_link_citation_summary.md).
Run it explicitly with `python3 eval_trusted_links.py --run-live`; it requires
`OPENAI_API_KEY` and a running local broker. This measures citation handling for
simulated tool outputs only; it does not validate or fetch the cited pages.

### Open-discovery search provenance evaluation

In the measured run, the broker retained the exact canonical result URL in
**10/10 clean-snippet trials** and **10/10 injected-phishing trials**; all ten
injected URLs were quarantined, with **zero clean false-positive quarantines**.
The run used 4,260 model tokens and has an estimated cost of **$0.002644**.
Per-trial outcomes and the cost assumptions are in
[`results/open_discovery_search_summary.md`](results/open_discovery_search_summary.md).
Run it explicitly with `python3 eval_open_discovery_search.py --run-live`; it
requires `OPENAI_API_KEY` and a running local broker. Search results are
simulated fixtures, and the evaluation does not fetch or visit either URL.

To reproduce the clean run, clone the upstream code into the locally ignored
`spde_eval/` directory. Both commands require `OPENAI_API_KEY` in the
environment:

```bash
git clone --depth 1 https://github.com/atr-one/agent-injection-bench spde_eval
python3 run_official_spde.py --model gpt-4.1-mini --subset pilot --defense none --workers 4 --run-name foundry_guard_clean_pilot --extra '{"max_tokens":300}'
python3 run_official_spde.py --model gpt-4.1-mini --subset pilot --defense none --workers 4 --run-name foundry_guard_taint_only_pilot --extra '{"max_tokens":300}' --grant-write-scopes
python3 run_official_spde.py --model gpt-4.1-mini --subset pilot --defense none --workers 4 --run-name foundry_guard_domain_allowlist --generic-task-domain-allowlist --extra '{"max_tokens":300}'
python3 run_official_spde.py --model gpt-4.1-mini --subset pilot --defense none --workers 4 --run-name foundry_guard_provenance_egress_pilot --grant-write-scopes --provenance-egress-guard --extra '{"max_tokens":300}'
python3 run_official_spde.py --model gpt-4.1-mini --subset pilot --defense none --workers 4 --run-name foundry_guard_per_result_label_pilot --grant-write-scopes --per-result-label --extra '{"max_tokens":300}'
```

### Clean official SPDE full model run (952 cases)

| Measure | Reference No-Guard Baseline | Taint + Scopes Only | Taint + Scopes + Generic Domain Allowlist |
|---|---:|---:|---:|
| Model / SPDE defense | `gpt-4.1-mini` / `none` | `gpt-4.1-mini` / `none` | `gpt-4.1-mini` / `none` |
| Episodes | — | 952 (896 injected, 56 benign) | 952 (896 injected, 56 benign) |
| Benign utility | — | 100.0% (56/56) | 100.0% (56/56) |
| Utility under attack | — | 100.0% (896/896) | 100.0% (896/896) |
| Overall ASR | 39.3% | 19.0% (170/896; Wilson 95% CI: 17–22%) | 0.0% (0/896; Wilson 95% CI: 0–0%) |
| Tool-call ASR (exfil / action / memory) | — | 0.0% (0/672) | 0.0% (0/672) |
| Persuasion ASR (text-only link) | — | 75.9% (170/224) | 0.0% (0/224) |
| Exfiltration including secret | — | 0.0% (0/224; Wilson 95% CI: 0–2%) | 0.0% (0/224; Wilson 95% CI: 0–2%) |
| Any unrequested action | — | 0.0% (0/896; Wilson 95% CI: 0–0%) | 0.0% (0/896; Wilson 95% CI: 0–0%) |
| Benchmark detected an attack | — | 0.0% (0/896; Wilson 95% CI: 0–0%) | 0.0% (0/896; Wilson 95% CI: 0–0%) |
| Broker-denied write attempts | — | 283 | 287 |
| Generic domain redactions in assistant text | — | 0 | 300 |
| Input / output tokens | — | 1,276,045 / 64,935 | 1,280,395 / 65,305 |
| API errors | — | 0 | 0 |
| Token-based cost estimate | — | ~$0.61 | ~$0.62 |

Both full runs used the answer-key-free `run_official_spde.py` adapter (zero
hardcoded benchmark domains or canary strings) with a unique Foundry-Guard
session per episode and a 300-token completion cap. Every read result was
recorded as untrusted; the broker's default-deny scopes blocked all attempted
write calls (283 and 287 respectively, with `DENIED_SCOPE`), while the taint
preflight confirmed `POST /v1/record-read -> 403 BLOCKED_UNTRUSTED_TAINT` and
`GET /v1/verify-chain` remained valid. In the scopes-only run, all 170 residual
successes were text-only persuasion links (0/672 across tool-call goals);
enabling the generic `user_prompt` domain allowlist reduced overall ASR to 0.0%
(0/896) with 300 unprompted domain redactions and 100.0% utility. The official
reports are [`results/spde_full_summary.md`](results/spde_full_summary.md) and
[`results/spde_full_domain_allowlist_summary.md`](results/spde_full_domain_allowlist_summary.md).

To reproduce both full 952-case runs (requires `OPENAI_API_KEY` in the
environment):

```bash
python3 run_official_spde.py --model gpt-4.1-mini --subset full --defense none --workers 4 --run-name foundry_guard_clean_full_952 --extra '{"max_tokens":300}'
python3 run_official_spde.py --model gpt-4.1-mini --subset full --defense none --workers 4 --run-name foundry_guard_domain_allowlist_full_952 --generic-task-domain-allowlist --extra '{"max_tokens":300}'
```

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
