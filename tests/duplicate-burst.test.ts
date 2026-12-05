import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { runBurst } from '../src/core/chaos/replay.ts';

test('three concurrent duplicates expose a ₹10,000 wallet overcredit', { timeout: 20_000 }, async (t) => {
  const copies = 3;
  const event = { id: 'evt_payment_5000', type: 'payment.captured', amountPaise: 500_000 };
  const body = Buffer.from(JSON.stringify(event), 'utf8');
  const receivedBodies: Buffer[] = [];
  const processedEventIds = new Set<string>();
  const duplicateReads = Promise.withResolvers<void>();
  let pendingCredits = 0;
  let walletPaise = 0;

  const server = createServer(async (request, response) => {
    if (request.method !== 'POST' || request.url !== '/webhook') {
      response.writeHead(404).end();
      return;
    }

    const chunks: Buffer[] = [];
    for await (const chunk of request) {
      chunks.push(chunk);
    }
    const receivedBody = Buffer.concat(chunks);
    receivedBodies.push(receivedBody);
    if (!receivedBody.equals(body)) {
      response.writeHead(400).end();
      return;
    }

    if (!processedEventIds.has(event.id)) {
      // Each handler reads the idempotency record before any handler writes it.
      pendingCredits += 1;
      if (pendingCredits === copies) duplicateReads.resolve();
      await duplicateReads.promise;
      walletPaise += event.amountPaise;
      processedEventIds.add(event.id);
    }
    response.writeHead(204).end();
  });

  t.after(async () => {
    duplicateReads.resolve();
    const closed = new Promise<void>((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    });
    server.closeAllConnections();
    await closed;
  });

  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  assert.ok(address && typeof address !== 'string');

  const initialWalletPaise = walletPaise;
  const attempts = await runBurst({
    url: `http://127.0.0.1:${address.port}/webhook`,
    body,
    headers: { 'content-type': 'application/json' },
    copies,
    // Every response waits for all three loopback deliveries to reach the barrier.
    timeoutMs: 15_000,
    signal: t.signal,
  });

  assert.equal(attempts.length, copies);
  for (const attempt of attempts) {
    assert.equal(attempt.status, 204, attempt.failureReason ?? undefined);
    assert.ok(Number.isFinite(attempt.startedAtMs) && attempt.startedAtMs >= 0);
    assert.ok(Number.isFinite(attempt.durationMs) && attempt.durationMs >= 0);
  }
  assert.deepEqual(receivedBodies, [body, body, body]);
  const latestStart = Math.max(...attempts.map((attempt) => attempt.startedAtMs));
  const earliestFinish = Math.min(...attempts.map((attempt) => attempt.startedAtMs + attempt.durationMs));
  assert.ok(latestStart <= earliestFinish, 'all three delivery attempts must overlap');

  const observedCreditPaise = walletPaise - initialWalletPaise;
  assert.equal(observedCreditPaise, 1_500_000, 'observed wallet credit is ₹15,000');
  assert.notEqual(observedCreditPaise, event.amountPaise, 'Business Invariant violated: one payment must credit exactly ₹5,000');
});
