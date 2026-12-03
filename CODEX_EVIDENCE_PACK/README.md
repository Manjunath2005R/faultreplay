# Codex Evidence Pack

Append session and PR evidence chronologically. Keep prior rows intact and add a
follow-up row when correcting an earlier entry. Update the stage status as evidence
becomes available. Use repository-relative artifact links or PR URLs and redact secrets.

## GeeksforGeeks × OpenAI Challenge Stage Status

| Stage | Status | Evidence |
| --- | --- | --- |
| 1. Understand | Done | [Stage 1 spec](../docs/01-understand.md), [Day 1 characterization](../tests/duplicate-burst.test.ts) |
| 2. Plan | In Progress | [Blueprint](../docs/02-plan.md), [ADRs](../docs/adr/), [Boundary linter](../scripts/lint-boundaries.ts) |
| 3. Build | Pending | — |
| 4. Test | Pending | — |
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
