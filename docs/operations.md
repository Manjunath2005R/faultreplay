# FaultReplay operations

Run the CLI and sandbox with Node.js `>=24.2.0`.

## Deployment Boundary

The [public Render sandbox](https://faultreplay.onrender.com) is a bounded, single-process demo. It runs bundled fixtures only and keeps session state in memory. Keep customer data out of the sandbox. Multi-tenant storage and durability are outside its scope. A restart or deploy clears session state.

For production integrations and staging webhook tests, run `record`, `replay`, and `export` locally against receivers you control. Use synthetic deliveries and adapt the [drop-in CI gate](../examples/ci-gate/webhook-invariants.yml) to verify receiver state in your own CI environment.

## Runtime Limits & Expected Rejections

| Control | Limit and behavior |
| --- | --- |
| Sandbox request body | `/api/run` and `/api/compare` accept up to 4 KiB of uncompressed JSON. Oversized JSON returns HTTP `413`. Invalid input returns HTTP `400`. |
| Response reads | State probes, CLI HTTP contract diffs, and exported invariant checks cap body reads at 2 MiB. Replay attempt telemetry retains up to 64 KiB per response. |
| Concurrent runs | Four receiver slots per process. A run uses one slot and a Compare uses two. Each session can have one active run or comparison. Exceeding the limit returns HTTP `429`. |
| Session admission and eviction | Up to 128 tracked run sessions and 128 new run sessions per rolling minute. Each session has 30 request-cost units per rolling minute. Limits return HTTP `429`. Idle entries expire 60 seconds after their last charge, once the run finishes. Page views do not allocate run state or extend its lifetime. |
| Sandbox target isolation | Replay and probes use server-owned fixtures bound to IPv4 loopback (`127.0.0.1`). User-supplied target URLs, including loopback URLs, and unknown target IDs return HTTP `400`. Redirects are blocked. |

## Monitoring & Unhealthy Deployment Runbook

- [GET `/health`](https://faultreplay.onrender.com/health) returns HTTP `200` with `{"status":"ok"}`. `HEAD /health` returns the same status and headers with an empty body. Render uses `/health` for its deployment health check.
- Configure an UptimeRobot Keyword monitor for `https://faultreplay.onrender.com/health`. Set it to alert when `"status":"ok"` is missing and route alerts to the maintainer. Account for Render Free cold starts when triaging alerts.
- [Scheduled verification](../.github/workflows/scheduled-verify.yml) runs Mondays at 06:00 UTC, on published GitHub releases, and on manual dispatch. It runs the regression suite and checks the live sandbox separately. It allows up to 90 seconds for the health endpoint to respond.

1. Check Render's Deploys and Logs for the active commit, startup errors, and health-check failures. Retry `GET /health` for up to 90 seconds to allow for a cold start. Confirm `HEAD /health` also returns `200`.
2. If the same revision was healthy and the issue appears transient, use **Manual Deploy → Restart service**. If the problem began with a deploy, choose the last known-good deploy under **Deploys → Rollback**. If its build is no longer available, deploy the known-good commit or revert the faulty change through a PR. [Render rollback documentation](https://render.com/docs/rollbacks)
3. Confirm `GET` and `HEAD /health`, manually run Scheduled verification, then use the public Compare UI to confirm the buggy fixture fails its state check and the fixed fixture passes. After the fix is verified, restore auto-deploy if the dashboard rollback disabled it.

## Release checklist

1. In GitHub **Settings → Rules → Rulesets**, confirm an active branch ruleset for `main` requires pull requests and the `verify` CI status check and prevents deletion and force pushes. Confirm an active tag ruleset for `v*` prevents tag updates and deletion.
2. Generate `SHA256SUMS` from the exact files attached to the release. For a source-only release, attach a versioned archive created from the release commit along with its checksum manifest. Verify before publishing, then download the named assets from the published release into an empty directory and verify again with `sha256sum --check --strict SHA256SUMS`. Use the uploaded archive for this check. GitHub generates its own source archives separately.
3. Confirm that Scheduled verification starts for the published release and that both the regression and live sandbox jobs pass.
