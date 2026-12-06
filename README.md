# FaultReplay

FaultReplay deterministically reproduces webhook and event-driven API failures and verifies the resulting business state.

[Open the live FaultReplay sandbox](https://faultreplay.onrender.com) · [Health endpoint](https://faultreplay.onrender.com/health)

![FaultReplay live sandbox comparing Buggy vs. Fixed webhook receivers](docs/assets/sandbox-compare.png)

Render's free tier spins down after inactivity. The first cold request may take about 30–50 seconds to respond.

> **Scope & Deployment Boundary**
>
> The public Render sandbox runs bundled fixtures in one bounded, in-memory process. Keep customer data out of the demo. Use the local CLI (`record`, `replay`, `export`) and the drop-in CI gate for production integration and staging verification in your own environment. [Operations runbook](docs/operations.md)

## The problem with HTTP success

One signed payment webhook should credit a wallet by ₹5,000. The receiver accepts three deliveries of the same event and returns HTTP `204` each time. A buggy receiver applies all three credits, adding ₹15,000 and overcrediting the wallet by ₹10,000. FaultReplay reads `/state` before and after the deliveries, compares the delta at `/balancePaise`, and fails the invariant because it observed `1500000` paise against the expected `500000`. The fixed receiver returns the same three `204`s and passes the state check.

## Architecture and isolation

```mermaid
flowchart LR
    Traffic["Webhook Traffic / Cassette"] --> Replay["Deterministic Chaos Replay + Raw-Byte HMAC Re-Sign"]
    Replay --> Probe["JSON Pointer Business Invariant Probe"]
    Probe --> Output["Contract Diff + 3 Standalone Repro Exports (Node Test, cURL, Agent Fix Brief)"]
```

The [AST boundary linter](scripts/lint-boundaries.ts) keeps `src/core/` independent of the CLI and sandbox adapters and rejects AI SDK imports. FaultReplay has zero runtime dependencies and zero runtime LLM calls.

## Quickstart

Run from the repository root with Node.js `>=24.2.0`.

```sh
npm ci
npm run typecheck
npm run lint:boundaries
npm test
npm run faultreplay -- --help
```

**Distribution & Platform Notes**

- **Distribution.** FaultReplay ships as a zero-build source repository and a checksummed GitHub release archive. Run it with `node src/cli/index.ts` from the repository root. npm registry publishing is disabled.
- **Cross-Platform Test Count.** On Windows with Git Bash, all 109 tests pass with zero skips. Windows reports 103 passes and skips six POSIX shell export tests when `FAULTREPLAY_TEST_SHELL` is unset, even with `sh` and `curl` on `PATH`. With `curl` on `PATH`, run `$env:FAULTREPLAY_TEST_SHELL = "C:\Program Files\Git\bin\sh.exe"; npm test` in PowerShell. You can also set `FAULTREPLAY_TEST_SHELL` to `sh` if it's on `PATH`.

### Local sandbox

```sh
npm run sandbox
```

Open `http://127.0.0.1:<port>/` using the port printed by `FaultReplay sandbox listening on port <port>`. Select **Duplicate Delivery Idempotency**, run the **Buggy** receiver, then rerun with **Fixed**. Compare the attempt statuses and the invariant delta. Stop the server with Ctrl+C.

### CLI walkthrough

Use a POSIX shell with cURL. Start a synthetic loopback receiver in one terminal and leave it running through the walkthrough:

```sh
node --input-type=module <<'NODE'
import { createServer } from 'node:http';

let balancePaise = 0;
createServer((req, res) => {
  if (req.method === 'GET' && req.url === '/state') {
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ balancePaise }));
  }
  if (req.method !== 'POST' || req.url !== '/payments') return res.writeHead(404).end();
  req.resume();
  req.on('end', () => {
    balancePaise += 500000;
    res.writeHead(204).end();
  });
}).listen(4100, '127.0.0.1');
NODE
```

Start the recorder in a second terminal:

```sh
mkdir -p tmp/faultreplay
npm run faultreplay -- record --target http://127.0.0.1:4100 --port 4101 --out tmp/faultreplay/cassette.json
```

After the recorder starts listening, send one synthetic delivery from a third terminal:

```sh
curl --fail --silent --show-error -H 'Content-Type: application/json' \
  --data-binary '{"amountPaise":500000}' http://127.0.0.1:4101/payments
```

Press Ctrl+C in the recorder terminal to save the cassette. The recorder saves deliveries dispatched over an upstream connection in admission order. It records complete responses, including redirects, as `response`. It also records timeouts (`timeout`, HTTP `504`), sender disconnects (`client_aborted`), and upstream failures such as truncated responses (`upstream_error`, HTTP `502`). The cassette's `upstream.status` stores the observed HTTP status for responses, upstream errors, and sender disconnects when headers are available. It is `null` for timeouts or when the recorder received no headers. Older v1 cassettes still load and replay.

Keep the receiver running and execute the following from the third terminal. The replay checks that this single delivery increases the wallet by `500000` paise. The diff checks that the live state still has the baseline JSON shape. `MSYS2_ARG_CONV_EXCL` preserves the HTTP path and JSON Pointer when running from Git Bash on Windows.

```sh
MSYS2_ARG_CONV_EXCL='*' npm run faultreplay -- replay --cassette tmp/faultreplay/cassette.json --target http://127.0.0.1:4100 \
  --state-path /state --state-pointer /balancePaise --state-compare delta --state-expected 500000 \
  --report tmp/faultreplay/report.json
printf '%s\n' '{"balancePaise":0}' > tmp/faultreplay/baseline.json
npm run faultreplay -- diff --baseline tmp/faultreplay/baseline.json --candidate http://127.0.0.1:4100/state
npm run faultreplay -- export --cassette tmp/faultreplay/cassette.json --report tmp/faultreplay/report.json \
  --out-dir tmp/faultreplay/repro
FAULTREPLAY_TARGET=http://127.0.0.1:4100 node --test tmp/faultreplay/repro/repro.test.mjs
```

## Real-World Example & Drop-In CI Gate

The signed payment example sends three concurrent copies of one `payment.captured` event. Each returns HTTP `200`, and FaultReplay checks whether the ledger applied exactly one credit. The GitHub Actions template runs the same check on pull requests and uploads repro artifacts on failure. [Payment webhook walkthrough](examples/payment-webhook/README.md) · [CI gate template](examples/ci-gate/webhook-invariants.yml)

## Three-format repro exporter

| Artifact | Purpose |
| --- | --- |
| `repro.test.mjs` | Standalone Node test that embeds the sanitized cassette, schedule, and portable assertions. |
| `repro.sh` | POSIX shell script that uses Node and cURL to replay the sanitized bytes and check the results. |
| `repro.md` | Markdown Agent Fix Brief with the attempt evidence, expected and observed state, and rerun instructions. |

By default, `export --mode verify-fix` requires HTTP `2xx` for every delivery, so a repro from a `500` incident can pass once the receiver returns `204` and satisfies its business invariants. Use `export --mode reproduce-incident` to match the exact delivery statuses in the replay report, including `500`. Both modes check the same business invariants and fail explicitly if a recorded invariant cannot be reproduced with portable assertions.

Exports redact configured sensitive fields, omit live signatures and response bodies, and load signing keys from the environment at runtime. The brief flags payload changes introduced by redaction.

## Security and SSRF guard

- Replay signs the exact UTF-8 bytes sent on the wire. It supports Standard Webhooks, Stripe, and generic HMAC-SHA256 with configurable timestamp tolerance. See the [OWASP guide to inbound webhooks](https://wstg.owasp.org/latest/16-API_Testing/09-Inbound_Webhooks/).
- The recorder strips query strings from saved paths and redacts credential, signature, and configured sensitive headers in saved cassettes. Capture only synthetic bodies and configure JSON Pointer redaction for sensitive fields in exports.
- The sandbox uses stateless HMAC-signed session cookies with `HttpOnly` and `SameSite=Strict`, plus `Secure` behind HTTPS. The server allocates bounded run-session state on demand and sends a Content Security Policy (CSP) on responses.
- The SSRF guard fails closed. Only bundled scenario and target IDs can resolve to server-owned loopback receivers and probes. Arbitrary URLs, hooks, and environment overrides are rejected. Redirects are blocked and Node environment-proxy mode prevents startup.

## Webhook Signing & Receiver Compatibility Matrix

The automated suite exercises the bundled Node payment and webhook harnesses and raw-byte HMAC fixtures, and support for external providers and receiver stacks such as Stripe, GitHub, Go, Django, and Express is based on wire-protocol compatibility.

| Area | Compatibility and verification |
| --- | --- |
| HMAC-SHA256 | Tests verify exact raw UTF-8 bytes, body-only GitHub-style `X-Hub-Signature-256: sha256=…`, timestamped Stripe-style `t=…,v1=…`, and symmetric Standard Webhooks signatures. [Signer tests](tests/hmac-signer.test.ts) |
| Default header redaction | Covers `authorization`, `x-api-key`, `x-gitlab-token`, and the GitHub headers `x-hub-signature` and `x-hub-signature-256`. [Recorder tests](tests/recorder-cassette.test.ts) |
| HTTP/1.1 receivers | Node receivers are exercised end to end. Express, Fastify, Django, and Go can use the same HTTP/1.1 contract when configured to verify the raw request body. Framework-specific integrations are outside the current test suite. [Payment example](examples/payment-webhook/README.md) |
| Outside built-in scope | Ed25519 asymmetric signing, mutual TLS (mTLS), and multi-tenant cloud SaaS storage. |

## Deployment and evidence

[The Render Blueprint](render.yaml) provisions one Free Web Service with Node 24, an HTTP health check at `/health`, and a listener on `0.0.0.0` using Render's `PORT`. It runs the same entry point as `npm run sandbox` directly so the Node process receives `SIGTERM`.

[Implementation plan](docs/02-plan.md) · [Architecture decisions](docs/adr/) · [Codex Evidence Pack](CODEX_EVIDENCE_PACK/README.md)

[Release notes](CHANGELOG.md) · [Security audit](docs/security-audit.md) · [MIT license](LICENSE)
