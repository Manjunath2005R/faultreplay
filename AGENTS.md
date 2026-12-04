# FaultReplay

FaultReplay reproduces webhook and event-driven API failures and verifies
the resulting business state. Start with the current stage document.

## Commands

Run from the repo root with Node.js v24.15.0.

| Command | Purpose |
| --- | --- |
| `npm run typecheck` | Check strict TypeScript without emitting files. |
| `npm test` | Run the native Node test runner. |
| `npm run lint:boundaries` | Check import boundaries. |

During Stage 1 the characterization test is intentionally red because its
replay module is scheduled for a later stage.

## Repository Map

| Path | Responsibility |
| --- | --- |
| `docs/01-understand.md` | Problem, scope, and acceptance criteria. |
| `docs/02-plan.md` | Planned implementation sequence and decisions. |
| `src/core/` | Deterministic engine and shared domain types. |
| `src/core/cassette/` | Captured event bodies, metadata, and cassette validation. |
| `src/core/chaos/` | Scenario scheduling and attempt telemetry. |
| `src/core/signer/` | Provider signing and timestamp tolerance. |
| `src/core/invariant/` | Business-state probes and verdicts. |
| `src/core/contract/` | Event and response contract checks. |
| `src/core/repro/` | Redacted reproduction exports. |
| `src/cli/` | Local command parsing, I/O, and CLI-only hooks. |
| `src/sandbox/` | Hosted demo restricted to bundled reference targets. |
| `reference-app/` | Controlled webhook receiver and state probes. |
| `tests/` | Characterization, regression, and smoke tests. |
| `CODEX_EVIDENCE_PACK/README.md` | Stage status and append-only session/PR evidence. |

Entries describe planned locations as well as existing ones.

## Hard Rules

1. Make zero LLM or AI SDK calls anywhere in `src/`. The runtime is
   deterministic TypeScript with zero runtime dependencies.
2. `src/core/` must never import from `src/cli/` or `src/sandbox/`.
3. Use Node 24+ erasable TypeScript only. Ban `enum`, `namespace`, and
   constructor parameter properties. Use `import type` for types and explicit
   `.ts` extensions on relative TypeScript imports.
4. Sign the exact raw UTF-8 body bytes. Support configurable timestamp tolerance
   and keep secrets out of logs and exported repros.
5. The hosted sandbox must never accept arbitrary target URLs or execute shell
   commands. `--before-run` is CLI-only.
6. Append one row to `CODEX_EVIDENCE_PACK/README.md` for every session/PR.

## Verification

- Use synthetic events and controlled receivers in tests.
- Use a fixed seed and injectable time for repeatable schedules and signing tests.
- Treat observed request timings as telemetry. Verify ordering and concurrency
  with explicit synchronization where the result depends on them.
- Verify business state after delivery completes, including state changes that
  still occurred when every HTTP response reported success.
- Use the same scenario to compare the failure and the verified fix.
- Record the actual commands, outcomes, and deviations in the evidence row.

## Pull Request and Scheduled Verification

- Use [FaultReplay PR gate](.agents/skills/faultreplay-pr-gate/SKILL.md) for the pre-PR checklist.
- See [Scheduled verification](.github/workflows/scheduled-verify.yml) for the
  weekly and manually triggered regression and hosted sandbox checks.

## Code Review Rules

For GitHub `@codex review`, report actionable regressions with severity, file
location, the triggering condition, and the user-visible effect.

- Prioritize lost or duplicated state changes, flaky schedules, and false passes.
- Check that signatures cover raw bytes and that stale timestamps are handled.
- Flag secrets in logs or exports and hosted paths that permit arbitrary targets,
  redirect escapes, or shell execution.
- Flag forbidden imports, runtime dependencies, AI SDK calls, and syntax Node
  cannot strip.
- Check that changes to replay behavior have evidence at the HTTP and state levels.
- Record verification gaps and skip formatting-only findings.
