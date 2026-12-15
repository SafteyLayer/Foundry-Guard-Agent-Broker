# Foundry-Guard

Zero-Trust Ephemeral Key & Policy Broker for Autonomous AI Agents with a dark-mode Mission Control web dashboard.

## Run & Operate

- `uvicorn broker:app --host 0.0.0.0 --port 8000` — run the FastAPI broker and Mission Control UI (configured as the `Start application` workflow on port 8000)
- `python3 agent_demo.py` — run the 4-step CLI verification demo against `http://127.0.0.1:8000`
- Optional env: `UPSTREAM_API_KEY` — backend-only master secret (defaults to simulated vault key)

## Stack

- Python 3.12, FastAPI, Uvicorn, Pydantic
- Frontend: Single-page dark-mode Mission Control dashboard (`index.html`) using Tailwind CSS CDN
- CLI demo: Standalone `agent_demo.py` using Python standard library `urllib`

## Where things live

- `broker.py` — FastAPI application, strict policy engine, thread-safe ephemeral token vault, prompt-injection firewall, output secret redactor, and SHA-256 hash-chained audit ledger
- `index.html` — Dark-mode Mission Control dashboard served at `/` with 1.5s live ledger polling, guardrail cards, telemetry terminal, and interactive probes
- `agent_demo.py` — Automated 4-step zero-trust CLI demonstration script
