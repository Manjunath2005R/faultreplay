# Changelog

## v1.4.1 (2026-12-06)

- Preserve dispatched deliveries in admission order when the sender disconnects or the upstream response is truncated. Cassettes record `client_aborted` or `upstream_error` and retain an observed upstream status for these outcomes. Existing v1 cassettes remain readable.
- Cover both retry paths with saved-cassette replay tests that detect duplicate credits even when both replay deliveries return HTTP `204`.

## v1.4.0 (2026-12-06)

- The recorder keeps deliveries that time out or encounter an upstream error before a response, preserving admission order and recording the upstream outcome. Existing v1 cassettes remain readable.
- Node and POSIX shell repros now require HTTP `2xx` by default and continue to check business invariants. Use `export --mode reproduce-incident` to assert the exact statuses in the replay report.
- Set the minimum Node.js version to `24.2.0` for `import.meta.main` in the CLI and sandbox entry points.

## v1.3.0 (2026-12-06)

- **Core correctness (PR #21).** Skip pre-delivery baselines for create-on-delivery `value` invariants across the CLI and both runnable exports (Node and POSIX shell). Preserve request admission order during concurrent proxy recording. All 100 tests passed with zero skips.
- **CI, release, and documentation (PR #22).** Add the zero-skip `verify-windows` CI job and the `release-artifact-verify` job, which verifies the downloaded archive checksum and runs the extracted CLI's version and help commands. Extend the live sandbox smoke check to assert the buggy and fixed business verdicts from `POST /api/compare`. Clarify automated test coverage and wire-protocol compatibility in the README matrix.

## v1.2.2 (2026-12-05)

- Set `private: true` and remove the unused `main: index.js` package entry.
- Document zero-build source and checksummed archive distribution, plus the test counts with and without a POSIX shell on Windows.
- Update SHA-pinned GitHub Actions through Dependabot PRs #18 (`actions/checkout`) and #19 (`actions/setup-node`).

## v1.2.1 (2026-12-05)

- Pin all GitHub Actions in CI, scheduled verification, and the CI gate template to full commit SHAs. Add weekly Dependabot updates for Actions and npm development dependencies.
- Run regression and live sandbox smoke checks when a GitHub release is published, in addition to weekly and manual runs.
- Document sandbox limits, health monitoring, Render recovery, and release checksum verification in the [operations runbook](docs/operations.md). Add the signing and receiver compatibility matrix to the [README](README.md).
- Document the GitHub branch ruleset for `main` and tag ruleset for `v*` as release governance controls. [Release checklist](docs/operations.md#release-checklist)

## v1.2.0 (2026-12-05)

- **Clean standalone repros.** The [exporter](src/core/export/program.ts) emits clean JavaScript for `readBoundedResponse` in standalone Node and cURL repros, with [regression coverage](tests/diff-and-export.test.ts).
- **Stable burst regression.** The [duplicate-burst test](tests/duplicate-burst.test.ts) gives the receiver barrier enough time under load. PR #15 verified 10 consecutive targeted passes and three full 95-test passes.
- **Runtime and skills.** [Package metadata](package.json) declares Node `>=24.0.0`. Removed the unused `handoff`, `test-driven-development`, and `verification-before-completion` skills, retaining `security-audit` and the repo-local `faultreplay-pr-gate`.
- **Release visuals and evidence.** The [README](README.md) includes a [live Compare screenshot](docs/assets/sandbox-compare.png) and Mermaid architecture diagram. The [Codex Evidence Pack](CODEX_EVIDENCE_PACK/README.md) opens with an executive Model Discipline summary.

## v1.1.0 (2026-12-05)

- **Security and HTTP compatibility.** The [read-only security audit](docs/security-audit.md) by GPT-6.2 Astra (High) led to five fixes covering sandbox session admission, cassette header redaction, recorder capture limits, repro invariant redaction, and bounded HTTP response reads. RFC-compliant `HEAD /` and `HEAD /health` return the corresponding GET headers without a body or session allocation.
- **Hosted sandbox.** `POST /api/compare` shows delivery responses and business-state verdicts side by side for the buggy and fixed receivers. All three repro artifacts have Copy and Download controls.
- **CLI and examples.** `replay --checks` runs multiple JSON-defined invariants in one replay. The [signed payment webhook race demo](examples/payment-webhook/README.md) checks the wallet balance and credit count and carries both assertions into the exported repro. The [drop-in CI gate](examples/ci-gate/webhook-invariants.yml) runs those invariants on pull requests and uploads repro artifacts on failure.
- **Repository hygiene.** Added the [MIT license](LICENSE) and marked vendored files with `linguist-vendored` in [`.gitattributes`](.gitattributes).

## v1.0.0 (2026-12-04)

- **Replay and verification.** Introduced deterministic sequential, parallel, and seeded burst replay, raw-byte HMAC re-signing, JSON Pointer invariant probes, and backward-compatible JSON contract diffing.
- **Reproduction.** Added three export formats for each run, including a standalone Node test, a POSIX shell/cURL repro, and a Markdown fix brief.
- **Deployment and automation.** Shipped an SSRF-hardened Render sandbox, the repo-local [`faultreplay-pr-gate` skill](.agents/skills/faultreplay-pr-gate/SKILL.md), and [scheduled regression and live sandbox verification](.github/workflows/scheduled-verify.yml) across PRs #1–#10.
