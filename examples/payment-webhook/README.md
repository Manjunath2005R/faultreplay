# Payment webhook example

This loopback-only receiver simulates a `payment.captured` webhook for 250,000 paise (₹2,500). It verifies the Stripe-style `stripe-signature` header against the raw body, exposes `GET /health` and `GET /ledger/cust_demo_1`, and keeps the ledger in memory. The cassette contains three deliveries of the same synthetic event.

### 1. Start the buggy receiver

From the repository root with Node 24, run the command below. The default port is `4100`. The receiver uses `PAYMENT_WEBHOOK_SECRET` when set and otherwise uses the local-only demo key `demo_local_payment_secret`.

```sh
PAYMENT_WEBHOOK_SECRET=demo_local_payment_secret node examples/payment-webhook/server.ts --mode buggy
```

### 2. Replay the burst and export the failure

In a second terminal with a POSIX shell, use the same signing key for replay.

```sh
export PAYMENT_WEBHOOK_SECRET=demo_local_payment_secret
mkdir -p tmp/payment-webhook
npm run faultreplay -- replay --cassette examples/payment-webhook/cassette.json \
  --target http://127.0.0.1:4100 --mode concurrent --concurrency 3 \
  --signing-provider stripe --signing-secret-env PAYMENT_WEBHOOK_SECRET \
  --checks examples/payment-webhook/invariants.json --report tmp/payment-webhook/buggy.json
```

All three deliveries return HTTP `200`. FaultReplay exits `1` because the report shows `750000` at `/balance_paise` and `3` at `/credited_count`.

```sh
npm run faultreplay -- export --cassette examples/payment-webhook/cassette.json \
  --report tmp/payment-webhook/buggy.json --out-dir tmp/payment-webhook/repro
```

The exported `repro.test.mjs`, `repro.sh`, and `repro.md` carry both state checks. To run the Node repro against a fresh receiver, use the same demo signing key.

```sh
FAULTREPLAY_TARGET=http://127.0.0.1:4100 FAULTREPLAY_WEBHOOK_SECRET="$PAYMENT_WEBHOOK_SECRET" \
  node --test tmp/payment-webhook/repro/repro.test.mjs
```

### 3. Restart in fixed mode

Stop the buggy receiver with Ctrl+C and start a fresh process.

```sh
PAYMENT_WEBHOOK_SECRET=demo_local_payment_secret node examples/payment-webhook/server.ts --mode fixed
```

Rerun the replay in step 2 with `--report tmp/payment-webhook/fixed.json` to keep both reports. All three deliveries still return HTTP `200`. The fixed receiver applies one credit of `250000` paise, both checks pass, and FaultReplay exits `0`.

To use this pattern in a PR check, copy the [CI gate template](../ci-gate/webhook-invariants.yml) to `.github/workflows/` and adapt the receiver command, health URL, signing provider, cassette, and state checks.
