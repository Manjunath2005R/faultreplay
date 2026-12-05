# FaultReplay security audit

GPT-6.2 Astra (High) performed a scoped, read-only audit of `c1c7b8f` on
2026-12-05. It reported four P2 findings, one P3 finding, and a separate
`HEAD` compatibility defect. PR #11 implements the fixes and adds regression
coverage.

## Scope and method

The review applied the installed [security-audit workflow](../.agents/skills/security-audit/SKILL.md)
to the sandbox server, target guard, UI, and scenarios, plus HMAC signing,
the recorder proxy, invariant probes, repro rendering, the CLI, the boundary
linter, and scheduled verification. The review traced inputs from HTTP routes,
cassettes, and CLI arguments through validation, authorization and signing,
outbound requests, buffering, and generated artifacts. It inspected the workflow
configuration for permissions and untrusted execution paths. The findings below
use local source evidence. PR #11 verifies the fixes with synthetic credentials
and controlled loopback fixtures.

## Controls that passed source review

| Check | Result within scope |
| --- | --- |
| Sandbox SSRF, DNS rebinding, and redirects | Clients select bundled fixture IDs. The sandbox obtains the receiver origin from its bound numeric IPv4 loopback address, rejects environment proxy mode, and the relevant HTTP clients use manual redirects. |
| Shell and JavaScript generation | Exports serialize input data as JSON. The shell wrapper uses a quoted heredoc, and its generated program invokes cURL with an argument array. Source review found no path that interprets cassette text as shell or JavaScript source. |
| JSON Pointer traversal | The invariant reader and generated repro traverse own properties and require canonical array indices. Prototype properties are outside that traversal. |
| HMAC and hosted command boundary | Signing uses raw request bytes. The hosted API accepts only its explicit run fields. The local CLI owns hook execution. |
| Import boundaries and scheduled verification | The linter checks static imports and statically identifiable Node `createRequire` loads. The scheduled workflow grants read-only repository content access and uses a fixed origin for its smoke check. |

## Findings and fixes in PR #11

| Priority | Finding on `c1c7b8f` | Remediation and regression coverage |
| --- | --- | --- |
| P2 | Cookie-less runs could fill the sandbox session table. Idle retention exceeded the 60-second budget window, and page visits refreshed it. | Limit new admissions to 128 per rolling minute and the table to 128 run sessions. Expire idle entries from the latest charged run, preserve running sessions, and keep page visits independent of expiry. Loopback tests cover capacity, recovery at the window boundary, and preservation of a later visitor's budget. |
| P2 | Default cassette redaction omitted GitLab's `x-gitlab-token` and GitHub's legacy `x-hub-signature`. | The shared defaults cover both headers. Older v1 cassettes are scrubbed in memory on load, and replay and all three exports omit the captured values. The recorder still forwards live provider headers to the configured receiver. |
| P2 | Recorder per-request limits left aggregate retained bytes, event count, and concurrent requests uncapped. | Reserve capacity before forwarding. Default limits are 10 MiB of accounted capture bytes, 200 events, and 16 in-flight requests. The recorder returns JSON HTTP 507 for capture limits or 429 for concurrency. Regressions cover reservations, release on non-capture, and preservation of previously recorded events. |
| P2 | Direct repro export used a narrower invariant redaction policy than the CLI. | Both entry points use the same sensitive-field and JSON Pointer policy. Checks with sensitive expectations remain explicitly incomplete in executable repros. Direct-export tests verify that sensitive observations and expectations are absent from all three artifacts. |
| P3 | Invariant probes, standalone repro state reads, and CLI HTTP diff input buffered whole response bodies. | Use one incremental reader, embedded in both standalone repro formats. It cancels bodies above 2 MiB after HTTP decompression. Open-stream loopback tests verify cancellation before EOF in the probe, CLI diff, and generated Node test. |
| Compatibility | `HEAD /` and `HEAD /health` returned 404. | Both return HTTP 200 with the corresponding GET content and security headers, no body, and no session cookie or allocation. Loopback tests cover both routes. |

## Limitations

This was a partial source review. The findings and passing checks apply to the
listed paths at `c1c7b8f`. The review did not exercise the production Render
edge, provider configuration, deployment infrastructure, or arbitrary targets.
The PR #11 regressions validate local behavior. Existing cassette files on disk
retain their original bytes until saved again.
