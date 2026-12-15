---
name: Agent provenance taint
description: Session taint lifetime and MCP ordering needed to prevent untrusted-read write bypasses
---

Keep untrusted-read taint sticky for the agent session. Trusted reads advance the rolling context hash but do not clear taint. In the MCP stdio proxy, do not authorize the next `tools/call` until the prior successful response has been recorded as untrusted context.

**Why:** A trusted response should not implicitly erase earlier untrusted context, and pipelined client messages must not let a write be authorized before the preceding tool result updates provenance.

**How to apply:** Any future taint-clearing mechanism should be an explicit, session-scoped policy action. Preserve ordered authorization and provenance recording for MCP tool calls.
