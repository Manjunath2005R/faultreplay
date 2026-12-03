# Codex Evidence Pack

Append session and PR evidence chronologically. Keep prior rows intact and add a
follow-up row when correcting an earlier entry. Update the stage status as evidence
becomes available. Use repository-relative artifact links or PR URLs and redact secrets.

## GeeksforGeeks × OpenAI Challenge Stage Status

| Stage | Status | Evidence |
| --- | --- | --- |
| 1. Understand | In progress | [Stage 1 spec](../docs/01-understand.md), [Day 1 characterization](../tests/duplicate-burst.test.ts) |
| 2. Plan | Pending | — |
| 3. Build | Pending | — |
| 4. Test | Pending | — |
| 5. Review | Pending | — |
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
