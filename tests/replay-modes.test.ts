import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import type { RequestListener } from 'node:http';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { runReplay } from '../src/core/chaos/replay.ts';
import type { Cassette, Delivery } from '../src/core/chaos/replay.ts';

const paths = ['/first', '/second', '/third'];
const cassette: Cassette = {
  version: 1,
  redact: { headers: [], jsonPointers: [] },
  events: paths.map((path) => ({
    eventId: path.slice(1), method: 'POST', path,
    headers: { 'content-type': 'application/json' }, rawBodyUtf8: '{}',
  })),
};
const deliveries: Delivery[] = [
  { eventIndex: 0, sequence: 2 },
  { eventIndex: 2, sequence: 0 },
  { eventIndex: 1, sequence: 1 },
];

async function listen(t: TestContext, handler: RequestListener) {
  const server = createServer(handler).listen(0, '127.0.0.1');
  t.after(() => {
    const closed = new Promise<void>((resolve) => server.close(() => resolve()));
    server.closeAllConnections();
    return closed;
  });
  await once(server, 'listening');
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  return { baseUrl: `http://127.0.0.1:${address.port}`, server };
}

test('sequential replay waits for each response body and follows sequence order', { timeout: 5_000 }, async (t) => {
  const firstStarted = Promise.withResolvers<void>();
  const finishFirst = Promise.withResolvers<void>();
  const arrived: string[] = [];
  const { baseUrl } = await listen(t, async (request, response) => {
    arrived.push(request.url!);
    response.writeHead(200).write('start');
    if (arrived.length === 1) {
      firstStarted.resolve();
      await finishFirst.promise;
    }
    response.end('finish');
  });
  t.signal.addEventListener('abort', () => finishFirst.resolve(), { once: true });

  const run = runReplay({ cassette, deliveries, mode: 'sequential' }, { baseUrl, signal: t.signal });
  await firstStarted.promise;
  finishFirst.resolve();
  const { attempts } = await run;

  assert.deepEqual(arrived, ['/third', '/second', '/first']);
  assert.deepEqual(attempts.map(({ attemptIndex, eventId, sequence, status, responseBody }) =>
    [attemptIndex, eventId, sequence, status, responseBody]), [
    [0, 'third', 0, 200, 'startfinish'],
    [1, 'second', 1, 200, 'startfinish'],
    [2, 'first', 2, 200, 'startfinish'],
  ]);
  assert.ok(attempts[0].endTimeMs <= attempts[1].startTimeMs);
  assert.ok(attempts[1].endTimeMs <= attempts[2].startTimeMs);
});

test('sequential replay and its invariant wait for EOF after the telemetry cap', { timeout: 5_000 }, async (t) => {
  const cap = 64 * 1024;
  const prefix = 'a'.repeat(cap - 1);
  const order: string[] = [];
  let healthy = true;
  const { baseUrl } = await listen(t, async (request, response) => {
    if (request.url === '/state') {
      order.push(`probe:${healthy}`);
      response.end(JSON.stringify({ healthy }));
    } else if (request.url === '/first') {
      response.once('finish', () => order.push('first finished'));
      response.writeHead(200).write(`${prefix}\u20acdiscarded`);
      await delay(50);
      healthy = false;
      response.end();
    } else {
      order.push('second started');
      response.writeHead(204).end();
    }
  });

  const { attempts, invariants } = await runReplay({
    cassette, mode: 'sequential', deliveries: [{ eventIndex: 0, sequence: 0 }, { eventIndex: 1, sequence: 1 }],
  }, {
    baseUrl, timeoutMs: 2_000, signal: t.signal,
    invariants: [{ probe: { kind: 'http', path: '/state' }, pointer: '/healthy', compare: 'value', expected: true }],
  });

  assert.deepEqual(order, ['probe:true', 'first finished', 'second started', 'probe:false']);
  assert.deepEqual(attempts.map(({ status, failureReason }) => [status, failureReason]), [[200, null], [204, null]]);
  assert.ok(attempts[0].responseBody !== null);
  assert.equal(Buffer.byteLength(attempts[0].responseBody, 'utf8'), cap - 1);
  assert.ok(attempts[0].responseBody === prefix, 'telemetry must omit the partial UTF-8 character');
  assert.deepEqual(invariants, [{
    verdict: 'fail', passed: false, expected: true, actual: false, reason: 'State did not match expected value',
  }]);
});

test('replay times out and closes a stalled response after the telemetry cap', { timeout: 5_000 }, async (t) => {
  const closed = Promise.withResolvers<void>();
  const { baseUrl } = await listen(t, (_request, response) => {
    response.once('close', () => closed.resolve());
    response.writeHead(200).write('a'.repeat(64 * 1024 + 1));
  });

  const { attempts } = await runReplay({
    cassette, mode: 'sequential', deliveries: [{ eventIndex: 0, sequence: 0 }],
  }, { baseUrl, timeoutMs: 250, signal: t.signal });

  assert.equal(attempts.length, 1);
  assert.equal(attempts[0].failureReason, 'Request timed out');
  await closed.promise;
});

test('concurrent replay overlaps requests and refills the configured slots', { timeout: 5_000 }, async (t) => {
  const firstPair = Promise.withResolvers<void>();
  t.signal.addEventListener('abort', () => firstPair.resolve(), { once: true });
  let active = 0;
  let peak = 0;
  const { baseUrl } = await listen(t, async (_request, response) => {
    active += 1;
    peak = Math.max(peak, active);
    if (active === 2) firstPair.resolve();
    await firstPair.promise;
    active -= 1;
    response.writeHead(204).end();
  });

  const { attempts } = await runReplay({ cassette, deliveries, mode: 'concurrent', concurrency: 2 },
    { baseUrl, signal: t.signal });
  assert.equal(peak, 2);
  assert.deepEqual(attempts.map(({ status }) => status), [204, 204, 204]);
  assert.ok(attempts[1].startTimeMs < attempts[0].endTimeMs);
  assert.ok(attempts[2].startTimeMs >= Math.min(attempts[0].endTimeMs, attempts[1].endTimeMs));
});

test('scheduled replay reproduces seeded deadlines and out-of-order delivery', { timeout: 5_000 }, async (t) => {
  const arrived: string[] = [];
  const { baseUrl } = await listen(t, (request, response) => {
    arrived.push(request.url!);
    response.writeHead(204).end();
  });
  async function run(seed: number, maxDelayMs = 100) {
    arrived.length = 0;
    let now = 20;
    const { attempts } = await runReplay({
      cassette, deliveries, mode: 'scheduled', seed, maxDelayMs, concurrency: 1,
    }, {
      baseUrl, signal: t.signal, now: () => now,
      sleep: async (delayMs) => { now += delayMs; },
    });
    assert.deepEqual(arrived, ['/third', '/second', '/first']);
    return attempts.map(({ startTimeMs }) => startTimeMs);
  }

  assert.deepEqual(await run(1), [63, 63, 116]);
  assert.deepEqual(await run(1), [63, 63, 116]);
  assert.deepEqual(await run(2), [74, 106, 134]);
  assert.deepEqual(await run(1, 0), [0, 0, 0]);
});

test('replay records timeouts and connection errors and continues after each failure', { timeout: 5_000 }, async (t) => {
  const { baseUrl } = await listen(t, (request, response) => {
    if (request.url === '/first') {
      response.writeHead(200).write('partial');
    } else if (request.url === '/second') {
      request.socket.destroy();
    } else {
      response.writeHead(503).end('unavailable');
    }
  });
  const { attempts } = await runReplay({
    cassette, mode: 'sequential', deliveries: paths.map((_, sequence) => ({ eventIndex: sequence, sequence })),
  }, { baseUrl, timeoutMs: 250, signal: t.signal });

  assert.deepEqual(attempts.map(({ status, responseBody, failureReason }) => [status, responseBody, failureReason]), [
    [null, null, 'Request timed out'],
    [null, null, 'HTTP request failed'],
    [503, 'unavailable', 'HTTP 503'],
  ]);
});

test('replay sends the exact raw UTF-8 bytes including JSON whitespace', { timeout: 5_000 }, async (t) => {
  const rawBodyUtf8 = '{\r\n  "currency" : "₹", "city" : "ಹೊಲಲ್ಕೆರೆ"\n}\n';
  const received: Buffer[] = [];
  const { baseUrl } = await listen(t, async (request, response) => {
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(chunk);
    received.push(Buffer.concat(chunks));
    response.writeHead(204).end();
  });

  const { attempts } = await runReplay({
    cassette: { ...cassette, events: [{ ...cassette.events[0], rawBodyUtf8 }] },
    mode: 'sequential', deliveries: [{ eventIndex: 0, sequence: 0 }],
  }, { baseUrl, signal: t.signal });
  assert.equal(attempts[0].status, 204);
  assert.deepEqual(received, [Buffer.from(rawBodyUtf8, 'utf8')]);
});

test('replay rejects invalid deliveries and caps before sending any requests', async (t) => {
  let received = 0;
  const { baseUrl } = await listen(t, (_request, response) => {
    received += 1;
    response.end();
  });
  const plan = { cassette, deliveries, mode: 'concurrent' as const, concurrency: 1 };
  await assert.rejects(runReplay({ ...plan, concurrency: 0 }, { baseUrl }), /concurrency/);
  await assert.rejects(runReplay({ ...plan, deliveries: [...deliveries, { eventIndex: 3, sequence: 3 }] },
    { baseUrl }), /eventIndex/);
  assert.equal(received, 0);
});

test('replay reports the state delta after all HTTP deliveries complete', { timeout: 5_000 }, async (t) => {
  let walletPaise = 100_000;
  const snapshots: number[] = [];
  const { baseUrl } = await listen(t, (request, response) => {
    if (request.method === 'GET') {
      snapshots.push(walletPaise);
      response.end(JSON.stringify({ walletPaise }));
    } else {
      walletPaise += 500_000;
      response.writeHead(204).end();
    }
  });
  const result = await runReplay({ cassette, deliveries, mode: 'concurrent', concurrency: 3 }, {
    baseUrl, signal: t.signal,
    invariants: [{ probe: { kind: 'http', path: '/state' }, pointer: '/walletPaise', compare: 'delta', expected: 500_000 }],
  });

  assert.deepEqual(snapshots, [100_000, 1_600_000]);
  assert.deepEqual(result.attempts.map(({ status }) => status), [204, 204, 204]);
  assert.deepEqual(result.invariants, [{
    verdict: 'fail', passed: false, expected: 500_000, actual: 1_500_000, reason: 'State did not match expected value',
  }]);
});
