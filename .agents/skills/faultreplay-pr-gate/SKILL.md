---
name: faultreplay-pr-gate
description: Verify FaultReplay changes before opening or updating a pull request, requesting Codex review, or merging. Check branch scope, runtime dependencies, tests, secret redaction, and PR evidence.
---

# FaultReplay PR gate

1. Read `AGENTS.md` from the repository root. Check the current branch, `git status -s`, and the diff against the PR base. Confirm every change is in scope, runtime dependencies remain at zero, and `src/` has no AI SDK imports or model calls.
2. Use Node.js v24.15.0 and run `npm run typecheck`, `npm run lint:boundaries`, and `npm test`. On Windows, set `FAULTREPLAY_TEST_SHELL` to Git Bash or Git's `sh.exe` and ensure cURL is on `PATH` so shell repro tests run. Record exit codes, test counts, and any skips.
3. Inspect changed cassettes, repros, and docs for exposed credentials, signatures, and sensitive payload fields. Confirm `CODEX_EVIDENCE_PACK/README.md` records the PR, lifecycle stage, model and effort, and actual verification output. Keep prior log rows intact.
4. Trigger `@codex review` on the PR. Resolve all P1–P3 findings, rerun the affected checks, and request review of the updated head before merging.
