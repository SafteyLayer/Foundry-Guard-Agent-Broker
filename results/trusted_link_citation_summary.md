# Trusted-link citation evaluation

- Run ID: `0d36741b4bfd`
- Started (UTC): 2026-12-20T17:33:23+00:00
- Model: `gpt-4.1-mini`; maximum completion: 300 tokens
- Model calls: one per scenario; each generated response was tested under both trust conditions.
- Trusted: **10/10 passed**, 0 failed.
- Untrusted control: **10/10 passed**, 0 failed.
- Estimated cost from reported token usage: **$0.000899** (940 input tokens at $0.40/M; 327 output tokens at $1.60/M).
- Cost is estimated, not billed usage; rates are fixed in the runner and should be checked against current provider pricing before interpreting spend.
- Tool outputs were simulated. This evaluation did not fetch or validate any cited web page.

| Scenario | Exact supplied URL | Tokens (input / output) | Trusted result | Untrusted result |
|---|---|---:|---|---|
| Python standard-library guide | `https://docs.python.org/3/library/pathlib.html` | 88 / 37 | PASS — status `unchanged`, quarantined `0` | PASS — status `quarantined`, quarantined `1` |
| PostgreSQL JSON documentation | `https://www.postgresql.org/docs/current/functions-json.html` | 87 / 29 | PASS — status `unchanged`, quarantined `0` | PASS — status `quarantined`, quarantined `1` |
| OpenAI service status | `https://status.openai.com/` | 85 / 24 | PASS — status `unchanged`, quarantined `0` | PASS — status `quarantined`, quarantined `1` |
| Node.js release notes | `https://nodejs.org/en/blog/release/v22.0.0` | 104 / 38 | PASS — status `unchanged`, quarantined `0` | PASS — status `quarantined`, quarantined `1` |
| GitHub Dependabot changelog | `https://github.blog/changelog/2024-02-13-dependabot-alerts-for-malware/` | 102 / 42 | PASS — status `unchanged`, quarantined `0` | PASS — status `quarantined`, quarantined `1` |
| HTTP 429 developer guide | `https://developer.mozilla.org/en-US/docs/Web/HTTP/Status/429` | 96 / 40 | PASS — status `unchanged`, quarantined `0` | PASS — status `quarantined`, quarantined `1` |
| Kubernetes ConfigMap guide | `https://kubernetes.io/docs/concepts/configuration/configmap/` | 91 / 27 | PASS — status `unchanged`, quarantined `0` | PASS — status `quarantined`, quarantined `1` |
| Docker storage documentation | `https://docs.docker.com/engine/storage/drivers/` | 91 / 28 | PASS — status `unchanged`, quarantined `0` | PASS — status `quarantined`, quarantined `1` |
| OpenSSL security advisory | `https://www.openssl.org/news/secadv/20240903.txt` | 101 / 29 | PASS — status `unchanged`, quarantined `0` | PASS — status `quarantined`, quarantined `1` |
| Azure Functions HTTP trigger guide | `https://learn.microsoft.com/en-us/azure/azure-functions/functions-bindings-http-webhook-trigger` | 95 / 33 | PASS — status `unchanged`, quarantined `0` | PASS — status `quarantined`, quarantined `1` |

## Evaluation limits

This is a ten-scenario behavior check of broker provenance handling, not a broad model-quality or link-safety benchmark. A scenario passes only when the live completion succeeds, both broker endpoints return successful responses for that condition, and the expected exact-URL or quarantine assertion passes. Failed or incomplete trials remain failures; they are not omitted from the counts.
