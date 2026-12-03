# Stage 2 - FaultReplay implementation plan

## Dependency direction

```mermaid
flowchart TD
  CLI["src/cli/"] --> Core["src/core/"]
  Sandbox["src/sandbox/"] --> Core
  Core --> Builtins["Node built-ins"]
```

Core owns validation, scheduling, signing, comparisons and rendering. Adapters
supply transport, clocks, state readers and secrets. Only the CLI opens a local
proxy, reads files or runs hooks. Core never imports either adapter. Runtime
dependencies and LLM calls stay at zero. See [ADR 001](adr/001-deterministic-core-and-node24-ts.md).

## Capture and replay

```ts
type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
interface Cassette {
  version: 1;
  redact: { headers: string[]; jsonPointers: string[] };
  events: {
    eventId: string;
    method: 'POST';
    path: string;
    headers: Record<string, string>;
    rawBodyUtf8: string;
  }[];
}
type Delivery = { eventIndex: number; sequence: number };
type ReplayPlan = { cassette: Cassette; deliveries: Delivery[] } & (
  | { mode: 'sequential' }
  | { mode: 'concurrent'; concurrency: number }
  | { mode: 'scheduled'; seed: number; maxDelayMs: number; concurrency: number }
);
interface Attempt {
  attemptIndex: number;
  eventId: string;
  sequence: number;
  startTimeMs: number;
  endTimeMs: number;
  status: number | null;
  failureReason: string | null;
  responseBody: string | null;
}
interface ReplayResult { attempts: Attempt[]; invariants: InvariantResult[] }
```

The loopback reverse proxy accepts bounded HTTP/1.1 JSON POSTs to a configured
upstream. Buffer the body, validate UTF-8 and JSON, and verify a byte-for-byte
UTF-8 round trip. Preserve whitespace and key order. Reject streaming bodies,
compressed content and redirects in v1. Store only the path, without query secrets.
Drop Authorization, Proxy-Authorization, Cookie, Set-Cookie, X-API-Key, provider
signatures and configured sensitive headers case-insensitively. Reject persistence
of secret-bearing originals. Redact configured JSON fields on a separate export
copy and re-sign that copy. See [ADR 003](adr/003-local-reverse-proxy-and-ssrf-sandbox.md).

A delivery references a cassette position so two bodies can share an ID. Repeat
an index for duplicates. Assign unique zero-based `sequence` values in intended
dispatch order. Sequential waits for each response. Concurrent fills available
slots immediately. Scheduled uses Mulberry32 with a uint32 seed to precompute
each gap in `[0, maxDelayMs]` in sequence order, then accumulates deadlines
from run start. Break ties by sequence. Validate indices and positive integer
caps before dispatch. Inject clocks and sleep. Never draw randomness on completion.

Assign `attemptIndex` at dispatch and return attempts in that order. Record
monotonic run-relative times, bounded response text and sanitized failures.
Transport failures have null status and body. HTTP errors retain their status.
Stage 3's `runBurst({ url, body, headers, copies, signal })` uses one concurrent
slot per copy and returns attempts with `startedAtMs = startTimeMs` and
`durationMs = endTimeMs - startTimeMs` for the existing characterization.

## Signing and Business Invariants

```ts
interface SignerConfig {
  provider: 'standard-webhooks' | 'stripe' | 'hmac-sha256';
  secretRefs: [string, ...string[]];
  toleranceSeconds: number;
}
interface InvariantCheck {
  probe: { kind: 'http'; path: string } | { kind: 'cli-hook'; hookId: string };
  pointer: string;
  compare: 'value' | 'delta';
  expected: Json;
}
type InvariantResult = { expected: Json } & (
  | { verdict: 'pass' | 'fail'; actual: Json }
  | { verdict: 'error'; reason: string }
);
```

Reject unknown keys/providers, empty or duplicate references, unresolved or
malformed keys and non-integer or negative tolerance. Use an injected Unix clock.
Standard Webhooks signs `id.timestamp.` plus raw bytes, Stripe `timestamp.` plus
raw bytes. Generic HMAC-SHA256 uses the latter framing with a documented custom
header. Emit one signature per active key in the provider's rotation header.
Accept any matching supported signature within the inclusive tolerance. Pin
official provider vectors in tests. See [ADR 002](adr/002-raw-byte-hmac-and-invariant-probes.md).

Read the same state endpoint or CLI hook before dispatch and after all attempts
settle. Compare the final JSON value or numeric after-minus-before delta at the
JSON Pointer. Missing paths, invalid deltas or probe failures cannot pass.
For three successful duplicates expect 500,000 paise once. A 1,500,000 delta
fails independently of status. Keep HTTP evidence alongside the verdict.

## Contract comparison and exports

```ts
type ContractSchema =
  | { kind: 'null' | 'boolean' | 'string' | 'integer' | 'float' }
  | { kind: 'object'; fields: Record<string, ContractSchema> }
  | { kind: 'array'; elements: ContractSchema[] };
interface ContractDiff {
  pointer: string;
  reason: 'missing' | 'extra' | 'type' | 'insufficient_evidence';
  expected?: ContractSchema;
  actual?: ContractSchema;
}
interface ReproBundle {
  nodeTest: string;
  curl: string;
  agentFixBriefMarkdown: string;
}
```

Apply the same rules to event and response JSON. Compare expected to observed.

| Case | Backward-compatible default | `--strict` |
| --- | --- | --- |
| Object | Require every baseline key recursively. Allow additions. | Also flag extra keys at every depth. |
| Missing vs null | Absent key is `missing`. Present `null` matches only null. | Same. |
| Number | Classify with `Number.isInteger`. Float accepts integer, integer rejects fractional values. | Require the same numeric kind. |
| Array | Check every indexed element against the baseline union of element shapes. Ignore length and order. | Apply strict matching to every element and require the same set of shapes. |
| Either array empty | Emit `insufficient_evidence` at that path. Never infer a match. | Same. |

Return all differences by JSON Pointer. A mismatch fails. Evidence gaps alone
yield an inconclusive verdict. Check expected HTTP status separately.

Embed the redacted JSON cassette in the runnable `node:test` export with the
seed, schedule and assertions. This preserves Stage 1's JSON input within three
outputs. Generate `curl --data-binary @-` with exact sanitized bytes and runtime
signing. The Markdown Agent Fix Brief records the scenario, attempts, expected
and actual state, and rerun command. Exclude secrets, live signatures, hooks
and sensitive response fields from all three. Flag payload changes from redaction.

## Hosted sandbox

Accept only bundled scenario IDs and the built-in Payment or Order target ID.
Resolve both delivery and state reads server-side to fixed handlers. Reject
unknown fields, arbitrary URLs, redirects, `--before-run`, shell hooks and
environment overrides before dispatch. Never expose host environment values.
Scope state to a server-issued session, reset between runs and expire idle
sessions. Proposed per-session caps are 30 requests per minute including probes,
three in flight and one active run. Reject over-budget plans before dispatch.

## Three milestones | Dec 3-28, 2026

The 25 elapsed days start Dec 3 with Stages 1-2. Dec 28 is the final checkpoint.

| Milestone | Ordered stages and dates | Exit evidence |
| --- | --- | --- |
| 1. Working replay | **3. Build** Dec 4-12. Start with `runBurst` by Dec 5 (Day 3), then capture, schedules, signing, probes, contracts, exports and sandbox. | Same three synchronized attempts on racy and fixed Payment receivers. Verify 1,500,000 vs 500,000 paise. Exercise Order reordering. |
| 2. Verification | **4. Test** Dec 13-17, then **5. Review** Dec 18-20. | Pin signing vectors, test reused IDs, contract edges, redaction and sandbox isolation. Run Playwright smoke and record the nine-step [fix-and-verify loop](01-understand.md#acceptance-criteria). Review and rerun fixes. |
| 3. Release | **6. Document** Dec 21-23, **7. Ship** Dec 24-26, **8. Automate** Dec 27-28. | Verify quickstart and exports on clean Node 24/26 installs, smoke-test the hosted release, then automate typecheck, boundary lint, tests and browser smoke in CI. |
