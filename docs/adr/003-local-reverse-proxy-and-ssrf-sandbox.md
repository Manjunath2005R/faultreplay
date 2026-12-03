# ADR 003 - Local reverse proxy and fixed sandbox targets

Accepted on 2026-12-03 for Stage 2.

## Context

Local developers control their receiver and can route synthetic webhooks through
a proxy. Transparent HTTPS interception would require certificate management
and extend capture beyond the intended endpoint. In a shared demo, caller-chosen
destinations would let users direct requests from the host's network (SSRF).

## Decision

The CLI binds a reverse proxy to loopback and forwards to one configured
upstream. Developers explicitly point the sender at the proxy. No HTTPS MITM,
trust-store changes or transparent interception are required.

- Accept bounded HTTP/1.1 JSON POST bodies and preserve the original UTF-8 bytes.
- Reject streaming, compression and redirect following in v1.
- Remove credential headers and query secrets before persistence. Keep sensitive
  originals out of saved cassettes and redact export copies before signing.

The hosted service accepts bundled scenario IDs and Payment or Order IDs only.
Resolve each ID to server-owned delivery and probe handlers. Reject URL, host,
hook and environment overrides before doing any work. Never follow redirects.
Keep `--before-run`, local state hooks and shell execution exclusively in the CLI.

Use per-session state stores with expiry. Reset between runs and enforce
request and concurrency budgets server-side. Expose only sanitized results.
Keep the host environment out of responses, logs and reproduction artifacts.

## Consequences

Custom receivers require the local CLI. The hosted demo remains reproducible
with isolated fixtures. Verify that invalid targets and hooks cause zero
dispatches, redirects are refused and two sessions cannot share wallet state.
A browser smoke test must show the attempt count and invariant verdict.
