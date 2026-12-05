# Changelog

## v1.1.0 (2026-12-05)

- **Security and HTTP compatibility.** The [read-only security audit](docs/security-audit.md) by GPT-6.2 Astra (High) led to five fixes covering sandbox session admission, cassette header redaction, recorder capture limits, repro invariant redaction, and bounded HTTP response reads. RFC-compliant `HEAD /` and `HEAD /health` return the corresponding GET headers without a body or session allocation.
- **Hosted sandbox.** `POST /api/compare` shows delivery responses and business-state verdicts side by side for the buggy and fixed receivers. All three repro artifacts have Copy and Download controls.
- **CLI and examples.** `replay --checks` runs multiple JSON-defined invariants in one replay. The [signed payment webhook race demo](examples/payment-webhook/README.md) checks the wallet balance and credit count and carries both assertions into the exported repro. The [drop-in CI gate](examples/ci-gate/webhook-invariants.yml) runs those invariants on pull requests and uploads repro artifacts on failure.
- **Repository hygiene.** Added the [MIT license](LICENSE) and marked vendored files with `linguist-vendored` in [`.gitattributes`](.gitattributes).

## v1.0.0 (2026-12-04)

- **Replay and verification.** Introduced deterministic sequential, parallel, and seeded burst replay, raw-byte HMAC re-signing, JSON Pointer invariant probes, and backward-compatible JSON contract diffing.
- **Reproduction.** Added three export formats for each run, including a standalone Node test, a POSIX shell/cURL repro, and a Markdown fix brief.
- **Deployment and automation.** Shipped an SSRF-hardened Render sandbox, the repo-local [`faultreplay-pr-gate` skill](.agents/skills/faultreplay-pr-gate/SKILL.md), and [scheduled regression and live sandbox verification](.github/workflows/scheduled-verify.yml) across PRs #1–#10.
