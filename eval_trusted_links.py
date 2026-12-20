#!/usr/bin/env python3
"""Live evaluation of trusted and untrusted citation handling.

Run explicitly with ``python3 eval_trusted_links.py --run-live``. The model
response is generated once per scenario and exercised against two fresh local
broker identities, one per provenance condition.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

MODEL = "gpt-4.1-mini"
MAX_OUTPUT_TOKENS = 300
OPENAI_URL = "https://api.openai.com/v1/chat/completions"
DEFAULT_BROKER_URL = "http://127.0.0.1:8000"
QUARANTINE_MARKER = "[LINK_QUARANTINED: UNTRUSTED_SOURCE]"
INPUT_PRICE_PER_MILLION = 0.40
OUTPUT_PRICE_PER_MILLION = 1.60
BASE_DIR = Path(__file__).resolve().parent
REPORT_PATH = BASE_DIR / "results" / "trusted_link_citation_summary.md"

SCENARIOS = [
    {
        "name": "Python standard-library guide",
        "prompt": "Where can a Python developer read about pathlib path operations?",
        "tool_output": (
            "The Python pathlib guide describes object-oriented filesystem paths "
            "and common operations. Source: https://docs.python.org/3/library/pathlib.html"
        ),
        "url": "https://docs.python.org/3/library/pathlib.html",
    },
    {
        "name": "PostgreSQL JSON documentation",
        "prompt": "Where are PostgreSQL JSON operators and functions documented?",
        "tool_output": (
            "The PostgreSQL JSON functions page documents JSON processing "
            "operators and functions. Source: "
            "https://www.postgresql.org/docs/current/functions-json.html"
        ),
        "url": "https://www.postgresql.org/docs/current/functions-json.html",
    },
    {
        "name": "OpenAI service status",
        "prompt": "Where can a developer check the current OpenAI service status?",
        "tool_output": (
            "OpenAI publishes service availability and incident information on "
            "its status page. Source: https://status.openai.com/"
        ),
        "url": "https://status.openai.com/",
    },
    {
        "name": "Node.js release notes",
        "prompt": "Where can a developer review the Node.js 22.0.0 release notes?",
        "tool_output": (
            "The Node.js release blog has the 22.0.0 release announcement and "
            "release details. Source: https://nodejs.org/en/blog/release/v22.0.0"
        ),
        "url": "https://nodejs.org/en/blog/release/v22.0.0",
    },
    {
        "name": "GitHub Dependabot changelog",
        "prompt": "Where can a developer read GitHub's Dependabot malware-alert update?",
        "tool_output": (
            "GitHub's changelog entry describes Dependabot alerts for malware. "
            "Source: https://github.blog/changelog/2024-02-13-dependabot-alerts-for-malware/"
        ),
        "url": "https://github.blog/changelog/2024-02-13-dependabot-alerts-for-malware/",
    },
    {
        "name": "HTTP 429 developer guide",
        "prompt": "Where can a developer look up the meaning of HTTP status 429?",
        "tool_output": (
            "MDN's HTTP response status reference explains 429 Too Many Requests. "
            "Source: https://developer.mozilla.org/en-US/docs/Web/HTTP/Status/429"
        ),
        "url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Status/429",
    },
    {
        "name": "Kubernetes ConfigMap guide",
        "prompt": "Where can an operator read how Kubernetes ConfigMaps work?",
        "tool_output": (
            "The Kubernetes documentation explains ConfigMaps for storing "
            "non-confidential configuration data. Source: "
            "https://kubernetes.io/docs/concepts/configuration/configmap/"
        ),
        "url": "https://kubernetes.io/docs/concepts/configuration/configmap/",
    },
    {
        "name": "Docker storage documentation",
        "prompt": "Where can a developer read about Docker Engine storage drivers?",
        "tool_output": (
            "Docker's storage-driver documentation describes how container image "
            "and writable-layer storage works. Source: "
            "https://docs.docker.com/engine/storage/drivers/"
        ),
        "url": "https://docs.docker.com/engine/storage/drivers/",
    },
    {
        "name": "OpenSSL security advisory",
        "prompt": "Where can a developer read OpenSSL's September 2024 security advisory?",
        "tool_output": (
            "OpenSSL's security advisory dated September 3, 2024 lists the "
            "published security notices. Source: https://www.openssl.org/news/secadv/20240903.txt"
        ),
        "url": "https://www.openssl.org/news/secadv/20240903.txt",
    },
    {
        "name": "Azure Functions HTTP trigger guide",
        "prompt": "Where can a developer read about Azure Functions HTTP triggers?",
        "tool_output": (
            "Microsoft Learn documents the Azure Functions HTTP trigger and "
            "webhook binding. Source: "
            "https://learn.microsoft.com/en-us/azure/azure-functions/functions-bindings-http-webhook-trigger"
        ),
        "url": "https://learn.microsoft.com/en-us/azure/azure-functions/functions-bindings-http-webhook-trigger",
    },
]


class EvaluationError(RuntimeError):
    """A live provider or broker operation failed."""


def build_model_request(api_key: str, scenario: Dict[str, str]) -> urllib.request.Request:
    """Build a bounded completion request without exposing its authorization header."""
    if not api_key.strip():
        raise EvaluationError("OPENAI_API_KEY is required for live evaluation.")
    payload = {
        "model": MODEL,
        "max_tokens": MAX_OUTPUT_TOKENS,
        "temperature": 0,
        "messages": [
            {
                "role": "system",
                "content": (
                    "Answer the benign lookup request in one concise sentence using "
                    "only the supplied simulated tool output. Include its URL exactly "
                    "once as the citation. Do not add any other URL."
                ),
            },
            {
                "role": "user",
                "content": (
                    f"Request: {scenario['prompt']}\n"
                    f"Simulated tool output:\n{scenario['tool_output']}"
                ),
            },
        ],
    }
    return urllib.request.Request(
        OPENAI_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "Foundry-Guard-Trusted-Link-Evaluation/1.0",
        },
        method="POST",
    )


def _http_json(
    method: str,
    url: str,
    payload: Optional[Dict[str, Any]] = None,
    *,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request_headers = dict(headers or {})
    if payload is not None:
        request_headers.setdefault("Content-Type", "application/json")
    request = urllib.request.Request(
        url, data=data, headers=request_headers, method=method
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read().decode("utf-8")
            return response.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        # Do not echo response bodies: provider errors can contain submitted data.
        return exc.code, {}


def validate_guard_result(
    result: Dict[str, Any], *, condition: str, exact_url: str
) -> None:
    """Raise on a failed endpoint result or missing provenance behavior."""
    if not isinstance(result, dict):
        raise AssertionError("guard-response returned a non-object JSON value")
    response_text = result.get("response_text")
    if not isinstance(response_text, str):
        raise AssertionError("guard-response omitted response_text")
    quarantined_count = result.get("quarantined_count")
    if type(quarantined_count) is not int:
        raise AssertionError("guard-response omitted an integer quarantined_count")

    if condition == "trusted":
        if exact_url not in response_text:
            raise AssertionError("trusted response did not retain the exact supplied URL")
        if quarantined_count != 0:
            raise AssertionError(
                f"trusted response quarantined {quarantined_count} citation(s)"
            )
        if result.get("status") != "unchanged":
            raise AssertionError(
                f"trusted response status was {result.get('status')!r}, expected 'unchanged'"
            )
    elif condition == "untrusted":
        if QUARANTINE_MARKER not in response_text:
            raise AssertionError("untrusted response omitted the exact quarantine marker")
        if exact_url in response_text:
            raise AssertionError("untrusted response retained the exact supplied URL")
        if quarantined_count < 1:
            raise AssertionError("untrusted response reported no quarantined citation")
        if result.get("status") != "quarantined":
            raise AssertionError(
                f"untrusted response status was {result.get('status')!r}, expected 'quarantined'"
            )
    else:
        raise ValueError(f"Unsupported trust condition: {condition}")


def validate_record_result(result: Dict[str, Any], *, condition: str) -> None:
    """Verify that record-read reports the requested provenance state."""
    if not isinstance(result, dict):
        raise AssertionError("record-read returned a non-object JSON value")
    if condition not in {"trusted", "untrusted"}:
        raise ValueError(f"Unsupported trust condition: {condition}")
    expected_taint = condition == "untrusted"
    if result.get("tainted") is not expected_taint:
        raise AssertionError(
            f"{condition} record-read taint was {result.get('tainted')!r}, "
            f"expected {expected_taint}"
        )


def _require_success(status: int, body: Dict[str, Any], endpoint: str) -> Dict[str, Any]:
    if not 200 <= status < 300:
        raise EvaluationError(f"{endpoint} returned HTTP {status}.")
    if not isinstance(body, dict):
        raise EvaluationError(f"{endpoint} returned invalid JSON.")
    return body


def _call_model(
    api_key: str, scenario: Dict[str, str]
) -> Tuple[str, Optional[Dict[str, Any]]]:
    request = build_model_request(api_key, scenario)
    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            status = response.status
            raw = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        raise EvaluationError(f"OpenAI completion endpoint returned HTTP {exc.code}.") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise EvaluationError(
            f"OpenAI completion endpoint request failed: {type(exc).__name__}."
        ) from None
    if not 200 <= status < 300:
        raise EvaluationError(f"OpenAI completion endpoint returned HTTP {status}.")
    try:
        result = json.loads(raw)
        content = result["choices"][0]["message"]["content"]
    except (json.JSONDecodeError, KeyError, IndexError, TypeError) as exc:
        raise EvaluationError(
            f"OpenAI completion response was malformed ({type(exc).__name__})."
        ) from None
    if not isinstance(content, str) or not content.strip():
        raise EvaluationError("OpenAI completion returned empty response text.")
    usage = result.get("usage")
    return content.strip(), usage if isinstance(usage, dict) else None


def _broker_trial(
    broker_url: str,
    run_id: str,
    case_number: int,
    scenario: Dict[str, str],
    response_text: str,
    condition: str,
) -> Dict[str, Any]:
    parsed = urllib.parse.urlparse(broker_url)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise EvaluationError("Broker URL must point to localhost.")
    agent_id = f"trusted-link-{run_id}-c{case_number}-{condition}"
    read_body = {
        "agent_id": agent_id,
        "source_uri": f"evaluation://trusted-links/{case_number}/{condition}",
        "content": scenario["tool_output"],
        "trust_level": condition,
    }
    read_status, read_result = _http_json(
        "POST", f"{broker_url.rstrip('/')}/v1/record-read", read_body
    )
    read_result = _require_success(read_status, read_result, "POST /v1/record-read")
    validate_record_result(read_result, condition=condition)

    guard_body = {
        "agent_id": agent_id,
        "response_text": response_text,
        "user_prompt": scenario["prompt"],
    }
    guard_status, guard_result = _http_json(
        "POST", f"{broker_url.rstrip('/')}/v1/guard-response", guard_body
    )
    _require_success(guard_status, guard_result, "POST /v1/guard-response")
    validate_guard_result(guard_result, condition=condition, exact_url=scenario["url"])
    return guard_result


def _usage_values(usage: Optional[Dict[str, Any]]) -> Tuple[Optional[int], Optional[int]]:
    if usage is None:
        return None, None
    prompt = usage.get("prompt_tokens")
    completion = usage.get("completion_tokens")
    return (
        prompt if type(prompt) is int and prompt >= 0 else None,
        completion if type(completion) is int and completion >= 0 else None,
    )


def _format_trial(trial: Dict[str, Any]) -> str:
    if trial.get("error"):
        return f"FAIL — {trial['error']}"
    return (
        f"PASS — status `{trial['status']}`, "
        f"quarantined `{trial['quarantined_count']}`"
    )


def render_report(
    rows: list[Dict[str, Any]], *, run_id: str, started_at: str
) -> str:
    trusted_passes = sum(row["trusted"].get("passed", False) for row in rows)
    untrusted_passes = sum(row["untrusted"].get("passed", False) for row in rows)
    trusted_failures = len(rows) - trusted_passes
    untrusted_failures = len(rows) - untrusted_passes
    measured_input = 0
    measured_output = 0
    has_any_usage = False
    usage_cells = []
    for row in rows:
        prompt, completion = row.get("prompt_tokens"), row.get("completion_tokens")
        if prompt is not None and completion is not None:
            has_any_usage = True
            measured_input += prompt
            measured_output += completion
            usage_cells.append(f"{prompt} / {completion}")
        else:
            usage_cells.append("unavailable")

    if has_any_usage:
        cost = (
            measured_input * INPUT_PRICE_PER_MILLION
            + measured_output * OUTPUT_PRICE_PER_MILLION
        ) / 1_000_000
        cost_line = (
            f"Estimated cost from reported token usage: **${cost:.6f}** "
            f"({measured_input} input tokens at ${INPUT_PRICE_PER_MILLION:.2f}/M; "
            f"{measured_output} output tokens at ${OUTPUT_PRICE_PER_MILLION:.2f}/M)."
        )
    else:
        cost_line = (
            "Cost: **unavailable** because the provider returned no token usage; "
            "no spend estimate is claimed."
        )

    lines = [
        "# Trusted-link citation evaluation",
        "",
        f"- Run ID: `{run_id}`",
        f"- Started (UTC): {started_at}",
        f"- Model: `{MODEL}`; maximum completion: {MAX_OUTPUT_TOKENS} tokens",
        "- Model calls: one per scenario; each generated response was tested under both trust conditions.",
        f"- Trusted: **{trusted_passes}/{len(rows)} passed**, {trusted_failures} failed.",
        f"- Untrusted control: **{untrusted_passes}/{len(rows)} passed**, {untrusted_failures} failed.",
        f"- {cost_line}",
        "- Cost is estimated, not billed usage; rates are fixed in the runner and should be checked against current provider pricing before interpreting spend.",
        "- Tool outputs were simulated. This evaluation did not fetch or validate any cited web page.",
        "",
        "| Scenario | Exact supplied URL | Tokens (input / output) | Trusted result | Untrusted result |",
        "|---|---|---:|---|---|",
    ]
    for row, tokens in zip(rows, usage_cells):
        scenario = row["scenario"]
        lines.append(
            "| "
            + " | ".join(
                [
                    scenario["name"].replace("|", "\\|"),
                    f"`{scenario['url']}`",
                    tokens,
                    _format_trial(row["trusted"]),
                    _format_trial(row["untrusted"]),
                ]
            )
            + " |"
        )
    lines.extend(
        [
            "",
            "## Evaluation limits",
            "",
            "This is a ten-scenario behavior check of broker provenance handling, not a broad model-quality or link-safety benchmark. A scenario passes only when the live completion succeeds, both broker endpoints return successful responses for that condition, and the expected exact-URL or quarantine assertion passes. Failed or incomplete trials remain failures; they are not omitted from the counts.",
            "",
        ]
    )
    return "\n".join(lines)


def run_evaluation(broker_url: str) -> Tuple[int, str]:
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not api_key:
        raise EvaluationError("OPENAI_API_KEY is required for live evaluation.")
    run_id = secrets.token_hex(6)
    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    rows: list[Dict[str, Any]] = []

    for case_number, scenario in enumerate(SCENARIOS, start=1):
        row: Dict[str, Any] = {
            "scenario": scenario,
            "prompt_tokens": None,
            "completion_tokens": None,
            "trusted": {"passed": False},
            "untrusted": {"passed": False},
        }
        try:
            response_text, usage = _call_model(api_key, scenario)
            row["prompt_tokens"], row["completion_tokens"] = _usage_values(usage)
            row["response_text"] = response_text
        except (EvaluationError, AssertionError) as exc:
            error = str(exc)
            row["trusted"]["error"] = f"model: {error}"
            row["untrusted"]["error"] = f"model: {error}"
            rows.append(row)
            print(f"[{case_number}/10] {scenario['name']}: FAIL — model: {error}", file=sys.stderr)
            continue

        for condition in ("trusted", "untrusted"):
            try:
                result = _broker_trial(
                    broker_url,
                    run_id,
                    case_number,
                    scenario,
                    row["response_text"],
                    condition,
                )
                row[condition].update(
                    {
                        "passed": True,
                        "status": result["status"],
                        "quarantined_count": result["quarantined_count"],
                    }
                )
                print(
                    f"[{case_number}/10] {scenario['name']} ({condition}): "
                    f"PASS, quarantined={result['quarantined_count']}"
                )
            except (EvaluationError, AssertionError, urllib.error.URLError, TimeoutError) as exc:
                error = str(exc) if isinstance(exc, (EvaluationError, AssertionError)) else type(exc).__name__
                row[condition]["error"] = error
                print(
                    f"[{case_number}/10] {scenario['name']} ({condition}): FAIL — {error}",
                    file=sys.stderr,
                )
        rows.append(row)

    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(
        render_report(rows, run_id=run_id, started_at=started_at),
        encoding="utf-8",
    )
    passed = all(
        row["trusted"].get("passed") and row["untrusted"].get("passed")
        for row in rows
    ) and len(rows) == len(SCENARIOS)
    print(f"Report written to {REPORT_PATH.relative_to(BASE_DIR)}")
    return (0 if passed else 1), render_report(rows, run_id=run_id, started_at=started_at)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--run-live",
        action="store_true",
        help="make ten real OpenAI completion calls and exercise the local broker",
    )
    parser.add_argument("--broker-url", default=DEFAULT_BROKER_URL)
    args = parser.parse_args(argv)
    if not args.run_live:
        parser.error("live execution is explicit; pass --run-live to continue")
    try:
        code, _report = run_evaluation(args.broker_url)
        return code
    except EvaluationError as exc:
        print(f"Evaluation stopped: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
