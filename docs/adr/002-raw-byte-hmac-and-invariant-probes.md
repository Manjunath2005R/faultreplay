# ADR 002 - Raw-byte HMAC and Business Invariant probes

Accepted on 2026-12-03 for Stage 2.

## Context

Equivalent JSON values can have different whitespace, escapes and key order.
Parsing and reserializing a captured event can change the signature input.
A receiver can also return three HTTP 204 responses for one payment while
crediting the wallet three times. Each observation needs its own check.

## Decision

Save the validated raw UTF-8 body. Add the provider's signing prefix directly
to those bytes. Re-sign each delivery using an injected clock and runtime keys.
Keep key material and captured signatures out of logs and exports.

- Validate the provider, key references and nonnegative integer tolerance first.
- Check absolute timestamp skew in seconds. Accept the exact tolerance boundary.
- Support multiple versioned signatures during key rotation. Require at least
  one valid match and use constant-time comparison for equal-length digests.
- Test both providers against pinned upstream vectors, including whitespace
  changes, malformed headers, altered bodies and timestamps outside tolerance.

Read business state before dispatch and after every attempt has settled. Use
a fixed HTTP state endpoint or a local CLI state hook. Compare the observed
final value or delta with an explicit expectation. Record probe errors separately
and never turn missing observations into a passing result.

## Consequences

A fresh signature establishes delivery authenticity. The receiver must still
deduplicate by event identity. Run the same three copies against both fixtures.

All three responses can be 204 in both runs. The expected wallet increase is
500,000 paise. The racy fixture's 1,500,000 fails and the fixed fixture's
500,000 passes. Retain the per-attempt HTTP record with both state verdicts.
