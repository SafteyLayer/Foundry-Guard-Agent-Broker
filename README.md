# Foundry-Guard

**Zero-Trust Ephemeral Key & Policy Broker for Autonomous AI Agents.**

Foundry-Guard sits between AI agents and external APIs—minting single-use, time-locked (`TTL`) ephemeral tokens, enforcing dollar and scope guardrails, scrubbing leaked secrets from upstream LLM responses, and logging every action to a tamper-evident `SHA-256` hash-chained SQLite ledger.

## Core Security Guarantees
- **Zero Master Key Exposure (`0.0%`):** Master secrets (`GROQ_API_KEY`, `OPENAI_API_KEY`, `STRIPE_SECRET_KEY`) remain strictly server-side (`os.environ`).
- **Atomic Replay Protection:** Uses SQLite `WAL` mode with `BEGIN IMMEDIATE` compare-and-swap token burning (`UPDATE tokens SET used = 1 WHERE token = ? AND used = 0 AND exp > ?`).
- **Deterministic Policy Guardrails:** Enforces scope whitelists, transaction spend caps, and max TTLs pre-mint.
- **Ingress Injection & Egress Secret Redaction:** Blocks prompt injections pre-execution and masks leaked credentials (`[REDACTED_SECRET]`) in upstream responses.
- **Tamper-Evident `SHA-256` Audit Chain:** Every mint, execution, policy edit, and emergency freeze is cryptographically linked and verifiable via `GET /v1/verify-chain`.

## Quickstart
```bash
pip install -r requirements.txt
python3 broker.py
```
Open `http://127.0.0.1:8000` for the Mission Control dashboard, or run `python3 agent_demo.py` in a second terminal to execute the automated verification suite.
