# Codex Evidence Pack

Append session and PR evidence chronologically. Keep prior rows intact and add a
follow-up row when correcting an earlier entry. Update the stage status as evidence
becomes available. Use repository-relative artifact links or PR URLs and redact secrets.

## GeeksforGeeks × OpenAI Challenge Stage Status

| Stage | Status | Evidence |
| --- | --- | --- |
| 1. Understand | Done | [Stage 1 spec](../docs/01-understand.md), [Day 1 characterization](../tests/duplicate-burst.test.ts) |
| 2. Plan | Done | [Blueprint](../docs/02-plan.md), [ADRs](../docs/adr/), [Boundary linter](../scripts/lint-boundaries.ts) |
| 3. Build | In Progress | [Replay runner](../src/core/chaos/replay.ts), [HTTP invariant probe](../src/core/invariant/probe.ts) |
| 4. Test | In Progress | [Day 1 characterization](../tests/duplicate-burst.test.ts), [replay modes](../tests/replay-modes.test.ts), [invariant probes](../tests/invariant-probe.test.ts) |
| 5. Review | In Progress | PR #1 P2 follow-up, [boundary linter regression tests](../tests/lint-boundaries.test.ts) |
| 6. Document | Pending | — |
| 7. Ship | Pending | — |
| 8. Automate | Pending | — |

## Model & Reasoning-Effort Discipline

| Model or rule | Default effort | Use |
| --- | --- | --- |
| GPT-6 Luna | Low | Summaries and routine documentation edits. |
| GPT-6.1 Terra | Medium | Browser walkthroughs and visual inspection. |
| GPT-6.2 Sol | Medium | Implementation, test authoring, and routine debugging. |
| GPT-6.2 Astra | High | Architecture review and complex concurrency or signing decisions. |
| Zero-LLM Runtime | None | Keep AI SDKs and model calls out of `src/`. Codex is a development tool. |

Record the actual model and effort when known. Use the lowest effort that supports
the task and log any escalation and its reason.

## Daily Session & PR Log

| # | Date | Stage | Model | Effort | Surface | Work and evidence | Verification |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 2026-12-03 | 1. Understand | GPT-6.2 Sol | Unrecorded | ChatGPT Work Desktop | Stage 1 specification, repository rules, and Day 1 duplicate-burst characterization. | `npm test` exited 1 on Node v24.15.0 with `ERR_MODULE_NOT_FOUND` for `src/core/chaos/replay.ts`. 0 passed, 1 failed. |
| 2 | 2026-12-03 | 2. Plan | GPT-6.2 Astra | High | ChatGPT Work Desktop | Escalated from Sol to Astra for core contracts, security boundaries, three ADRs and the AST linter. Enabled Node types. TypeScript 7 parses via Program and exposes `createSourceFile` via its AST factory. | `npm run lint:boundaries` exited 0 (no `src/`). In-memory checks passed for empty and allowed inputs and flagged all nine violations. `npm run typecheck` exited 1 only in `tests/duplicate-burst.test.ts` (TS2307 at line 5 for Stage 3 replay, TS7006 at lines 75 and 76). No Node type or linter errors. |
| 3 | 2026-12-03 | 5. Review | GPT-6.2 Sol | Medium | GitHub @codex review + ChatGPT Work Desktop | Addressed PR #1's P2 `createRequire` finding. The [AST linter](../scripts/lint-boundaries.ts) resolves Node module import bindings and checks literal loads through bound and chained callers, including `.resolve`, against both existing rules. Added [regression tests](../tests/lint-boundaries.test.ts). | On Node v24.15.0, `npm run lint:boundaries` exited 0 (no `src/`). `node --test tests/lint-boundaries.test.ts` exited 0 (13 passed, 0 failed). `npm run typecheck` exited 1 with the three baseline diagnostics in `tests/duplicate-burst.test.ts` (TS2307 at 5:26 and TS7006 at 75:49 and 76:52). |
| 4 | 2026-12-03 | 3. Build | GPT-6.2 Sol | Medium | ChatGPT Work Desktop | Merged [PR #1](https://github.com/Manjunath2005R/faultreplay/pull/1) as `58915e7` after a [clean `@codex review` on `aec4778`](https://github.com/Manjunath2005R/faultreplay/pull/1#issuecomment-7387354546). Added the [three-mode replay runner](../src/core/chaos/replay.ts) and [HTTP invariant probe](../src/core/invariant/probe.ts). The original characterization demonstrates a 1,500,000-paise credit across three overlapping 204 deliveries. The replay integration test reports that delta against the expected 500,000 paise. | On Node v24.15.0, `npm run typecheck` exited 0 with zero diagnostics. `npm run lint:boundaries` exited 0 and checked 2 TypeScript files in `src/`. `npm test` exited 0 with 29 passed and 0 failed across all four test files. |
| 5 | 2026-12-04 | 5. Review | GPT-6.2 Sol | Medium | GitHub @codex review + ChatGPT Work Desktop | Addressed [PR #2](https://github.com/Manjunath2005R/faultreplay/pull/2)'s P1 response-drain finding. [Replay](../src/core/chaos/replay.ts) drains to EOF under the request timeout, discards bytes beyond 64 KiB, and omits partial UTF-8 characters at the cap. Reviewed the successful probe path, which already reads to EOF. [Loopback regressions](../tests/replay-modes.test.ts) cover sequential ordering, the invariant verdict after a late mutation, UTF-8 truncation, and a stalled stream timing out and closing. | On Node v24.15.0, `node --test --test-name-pattern='telemetry cap' tests/replay-modes.test.ts` exited 1 before the fix with both regressions failing. After the fix, `npm run typecheck` exited 0 with zero diagnostics, `npm run lint:boundaries` exited 0 and checked 2 TypeScript files, and `npm test` exited 0 with 31 passed and 0 failed. |
| 6 | 2026-12-04 | 3. Build | GPT-6.2 Sol | Medium | ChatGPT Work Desktop | Merged [PR #2](https://github.com/Manjunath2005R/faultreplay/pull/2) as `b48d7c4` after a [clean `@codex review` on `fcfbd10`](https://github.com/Manjunath2005R/faultreplay/pull/2#issuecomment-7388394952). Added the [Raw-Byte HMAC Re-Signer](../src/core/signing/hmac.ts) for Standard Webhooks, Stripe, and generic HMAC-SHA256. [Replay](../src/core/chaos/replay.ts) resolves keys at runtime and replaces captured signing headers. [Tests](../tests/hmac-signer.test.ts) pin signatures and cover rotation, timestamp skew, malformed input, and signed loopback delivery. | On Node v24.15.0, the initial `node --test tests/hmac-signer.test.ts` exited 1 with two HTTP 401 responses in the loopback regression. `npm run typecheck` exited 0 with zero diagnostics, `npm run lint:boundaries` exited 0 and checked 3 TypeScript files, and `npm test` exited 0 with 43 passed and 0 failed. |
| 7 | 2026-12-04 | 3. Build | GPT-6.2 Sol | Medium | ChatGPT Work Desktop | Merged [PR #3](https://github.com/Manjunath2005R/faultreplay/pull/3) as `cda5c25` after the recorded clean `@codex review` on `5b67755`. Added the [local loopback recorder](../src/core/recorder/proxy.ts), [redacted cassette store](../src/core/cassette/store.ts), and [capture and replay tests](../tests/recorder-cassette.test.ts). The v1 cassette keeps exact request bytes and path-only URLs. Redacted response headers, status, and timing are available through the recorder callback. Redirects pass through without capture or following. | On Node v24.15.0, `node --test tests/recorder-cassette.test.ts` initially exited 1 with `ERR_MODULE_NOT_FOUND` for the recorder. After implementation, `npm run typecheck` exited 0 with zero diagnostics, `npm run lint:boundaries` exited 0 and checked 5 TypeScript files, and `npm test` exited 0 with 47 passed and 0 failed. |
| 8 | 2026-12-04 | 5. Review | GPT-6.2 Sol | Medium | GitHub @codex review + ChatGPT Work Desktop | Addressed [PR #4](https://github.com/Manjunath2005R/faultreplay/pull/4)'s P1 duplicate `webhook-id` identity finding. The [recorder](../src/core/recorder/proxy.ts) maps each unambiguous provider ID to a stable cassette pseudonym in memory. The [loopback regression](../tests/recorder-cassette.test.ts) verifies on-disk redaction, distinct delivery sequences, four valid signatures, and three business-state applications. | On Node v24.15.0, the focused regression exited 1 before the fix because the saved duplicates had different IDs. After the fix, `npm run typecheck` exited 0 with zero diagnostics, `npm run lint:boundaries` exited 0 and checked 5 TypeScript files, and `npm test` exited 0 with 48 passed and 0 failed. |
| 9 | 2026-12-04 | 3. Build | GPT-6.2 Sol | Medium | ChatGPT Work Desktop | Merged [PR #4](https://github.com/Manjunath2005R/faultreplay/pull/4) as `f9d47de` after the recorded clean `@codex review` on `929a284`. Added [JSON contract diffing](../src/core/diff/contract.ts) and [three redacted repro formats](../src/core/export/repro.ts). The [loopback tests](../tests/diff-and-export.test.ts) verify runtime signing, byte preservation, duplicate-key redaction, and the business invariant on both receiver variants. | On Node v24.15.0, the initial focused run exited 1 with 5 missing-module failures. `npm run typecheck` exited 0 with zero diagnostics. `npm run lint:boundaries` exited 0 and checked 8 TypeScript files. `npm test` with the Git POSIX shell enabled for the cURL integration exited 0 with 53 passed and 0 failed. |
