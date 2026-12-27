# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.x` (`main`) | Yes |

## Security Architecture

`agent-guardrails-kit` is designed to fail closed at every execution boundary:

- **Deterministic Ingress Firewall (`inspectPolicyIngress`)**: Normalizes inputs (`NFKC` + zero-width/control character stripping) and blocks prompt-override attempts, hidden HTML/document injections, Base64/Base64URL-encoded payloads, shell/SQL metacharacters, secret exfiltration probes, and unallowlisted capabilities before any model invocation.
- **Session Capability Authentication (`X-Session-Token`)**: Stateful ledger, approval, replay, and reset routes require a valid HMAC-SHA256 session token minted by `POST /api/guardrails/session` (returning HTTP `401` on missing or invalid tokens).
- **Atomic Two-Phase Write Gates & Idempotency (`GuardrailsLedgerDO`)**: High-impact mutations are staged in SQLite-backed Durable Objects with `UNIQUE` idempotency keys and never execute until explicitly approved; duplicate approvals and retries are atomic no-ops.
- **Strict Perimeter Limits**: Bounded request body sizes (`8 KB` on `/api/guardrails/*`, `16 KB` on `/mcp`), strict JSON parsing, per-IP and per-session rate/token budgets, `Cache-Control: no-store`, and `X-Content-Type-Options: nosniff`.
- **Continuous Verification**: All 36 live adversarial, session-auth, idempotency, and MCP security tests execute automatically in GitHub Actions on every push, pull request, and daily schedule.

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately rather than opening a public GitHub issue:

- **Email:** `hello@neublink.com` (subject: `[Security] agent-guardrails-kit`)
- **GitHub Security Advisories:** [NeuBlink/agent-guardrails-kit/security](https://github.com/NeuBlink/agent-guardrails-kit/security)

Include reproduction steps, affected endpoint or function, and potential impact. We acknowledge reports within 24 hours and coordinate remediation and disclosure before publishing advisories.
