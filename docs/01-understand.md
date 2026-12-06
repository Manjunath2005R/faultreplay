# Stage 1 · Understand

## Problem

A webhook receiver can return `2xx` for every delivery and still credit a wallet
three times for one payment. FaultReplay sends a repeatable delivery schedule to a
controlled receiver and checks what actually changed in its business state.

- Send exact duplicates concurrently and require a single side effect.
- Deliver distinct lifecycle events out of order and check that state does not regress.
- Reuse an event ID with a changed payload and require rejection or a flag without
  applying the changed event.
- Verify valid signatures over the original bytes and reject missing, invalid,
  body-mismatched, or stale signatures. Check that a fresh signature does not bypass
  receiver-side deduplication.

Concurrent duplicates, changed payloads under a reused ID, signature validation,
and replay protection follow [OWASP WSTG-APIT-09](https://owasp.github.io/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/09-Inbound_Webhooks).
Out-of-order delivery is also a documented [Stripe delivery behavior](https://docs.stripe.com/webhooks#event-ordering).

## Positioning

| Tool | Documented workflow |
| --- | --- |
| Keploy | Records app traffic as tests and replays requests while mocking downstream dependencies. [Keploy docs](https://keploy.io/docs/server/install/) |
| WireMock | Matches requests to configurable stubs and can issue asynchronous webhook callbacks. [WireMock docs](https://wiremock.org/docs/webhooks-and-callbacks/) |
| Stripe CLI | Triggers Stripe test events and forwards webhook deliveries to a local receiver. [Stripe docs](https://docs.stripe.com/webhooks) |

FaultReplay combines deliberate delivery failures against live receiver state,
fresh HMAC re-signing, Business Invariant probes, and reproduction exports as
JSON, cURL, and a standalone Node.js script. A fixed scenario controls payloads,
ordering, and concurrency. Measured latency can vary between runs.

## v1 Scope

| Priority | Deliverable | Observable outcome |
| --- | --- | --- |
| P0 | Local HTTP replay from synthetic cassettes with duplicate bursts, event reordering, and changed payloads under reused IDs | Seeded schedules and timing telemetry for every attempt |
| P0 | Standard Webhooks and Stripe HMAC signing | Fresh signatures over exact bytes and configurable timestamp tolerance |
| P0 | Business Invariant probe and payment reference receiver | Expected and observed wallet deltas with a pass/fail verdict |
| P0 | Three redacted reproduction formats | JSON cassette, cURL commands, and runnable Node.js script use supplied secrets at execution time |
| P0 | Hosted reference sandbox | Bundled scenarios and fixed targets with a browser smoke test |
| P1 | Additional delivery schedules and contract checks | Seeded delays and checks for expected response status and JSON fields |

## Explicit Non-Goals

- HTTPS MITM or transparent traffic interception.
- GraphQL, gRPC, or WebSocket support.
- LLMs or AI SDKs in the runtime.
- Arbitrary target URLs or shell execution in the hosted sandbox.

## Acceptance Criteria

1. By Day 3, `npm test` passes the duplicate-burst slice. Three concurrent copies
   of one ₹5,000 event yield three timed attempts and a ₹15,000 credit on the
   deliberately racy receiver. The same burst yields a ₹5,000 credit on the fixed
   receiver. The deliberately racy fixture remains a positive check for detection.
2. Signature tests use official Standard Webhooks reference implementation cases
   and Stripe SDK test vectors as compatibility oracles. Pin their revisions and
   record the sources. Verify exact-byte signatures, tampered bodies, stale
   timestamps, and the configured tolerance boundary for both providers.
   [Standard Webhooks specification](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md)
   · [Stripe SDK](https://github.com/stripe/stripe-node)
3. The Business Invariant probe reads wallet state before and after delivery. The
   ₹15,000 delta fails the ₹5,000 expectation even when every response is `2xx`.
4. The evidence pack records this nine-step Codex fix-and-verify loop for one issue.
   1. Capture the fixture and scenario.
   2. Run the scenario on the racy receiver.
   3. Save the redacted repro and attempt telemetry.
   4. Record the failing invariant and its expected value.
   5. Give Codex the repro and receiver code.
   6. Apply and inspect the idempotency fix.
   7. Rerun the same scenario against the fixed receiver.
   8. Verify all three attempts and the ₹5,000 wallet delta.
   9. Log the fix, before/after evidence, and verification commands.
5. The hosted sandbox dispatches only to server-owned reference targets and
   refuses redirects. Server-side tests verify that a user-supplied target URL or
   shell hook is rejected before dispatch. One Playwright smoke test runs the
   bundled duplicate scenario and verifies that its attempt count and invariant
   verdict appear in the browser.

### Implementation Status & Scope Reconciliation

Browser and UI verification used the [sandbox comparison screenshot](assets/sandbox-compare.png)
and the `live-sandbox-smoke` job in [scheduled-verify.yml](../.github/workflows/scheduled-verify.yml),
without adding Playwright or other browser-driver dependencies. The job checks the
live Render [homepage](https://faultreplay.onrender.com) and [`/health`](https://faultreplay.onrender.com/health),
then asserts that `POST /api/compare` returns three HTTP 204 deliveries per receiver
and reports a failing invariant for the buggy receiver and a passing invariant for the fixed one.

The [consolidated 9-step Codex fix-and-verify record](../CODEX_EVIDENCE_PACK/README.md#consolidated-end-to-end-codex-failure-to-fix-walkthrough-9-steps)
traces the recorder fixes from `v1.4.0` reproduction through `v1.4.1` verification.
