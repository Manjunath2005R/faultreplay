import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { probeInvariant } from '../src/core/invariant/probe.ts';
import type { InvariantCheck } from '../src/core/invariant/probe.ts';

const check: InvariantCheck = {
  probe: { kind: 'http', path: '/state' }, pointer: '/wallet/creditPaise', compare: 'value', expected: 500_000,
};

async function stateEndpoint(t: TestContext, status: number, body: string | null) {
  const server = createServer((request, response) => {
    if (request.method !== 'GET' || request.url !== '/state') {
      response.writeHead(404).end();
      return;
    }
    response.writeHead(status, { 'content-type': 'application/json' });
    if (body !== null) response.end(body);
  }).listen(0, '127.0.0.1');
  const close = () => new Promise<void>((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections();
  });
  t.after(close);
  await once(server, 'listening');
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  return { baseUrl: `http://127.0.0.1:${address.port}`, close };
}

test('matching state reports the expected and observed value', async (t) => {
  const { baseUrl } = await stateEndpoint(t, 200, '{"wallet":{"creditPaise":500000}}');
  assert.deepEqual(await probeInvariant(check, { baseUrl }), {
    verdict: 'pass', passed: true, expected: 500_000, actual: 500_000, reason: null,
  });
});

test('wallet overcredit reports the exact mismatch', async (t) => {
  const { baseUrl } = await stateEndpoint(t, 200, '{"wallet":{"creditPaise":1500000}}');
  assert.deepEqual(await probeInvariant(check, { baseUrl }), {
    verdict: 'fail', passed: false, expected: 500_000, actual: 1_500_000, reason: 'State did not match expected value',
  });
});

test('predicates can compare values at escaped JSON Pointers', async (t) => {
  const { baseUrl } = await stateEndpoint(t, 200, '{"wallet/credit":{"~paise":[600000]}}');
  assert.deepEqual(await probeInvariant({
    ...check, pointer: '/wallet~1credit/~0paise/0', expected: 'at least 500000',
    predicate: (actual) => typeof actual === 'number' && actual >= 500_000,
  }, { baseUrl }), {
    verdict: 'pass', passed: true, expected: 'at least 500000', actual: 600_000, reason: null,
  });
});

test('missing JSON Pointer cannot match expected null', async (t) => {
  const { baseUrl } = await stateEndpoint(t, 200, '{"wallet":{}}');
  assert.deepEqual(await probeInvariant({ ...check, expected: null }, { baseUrl }), {
    verdict: 'error', passed: false, expected: null, actual: null, reason: 'State JSON Pointer was not found',
  });
});

for (const [name, status, body, reason] of [
  ['non-2xx status', 503, 'unavailable', 'State endpoint returned HTTP 503'],
  ['invalid JSON', 200, '{invalid', 'State endpoint returned invalid JSON'],
  ['timeout', 200, null, 'State request timed out'],
] as const) {
  test(`state probe reports ${name}`, async (t) => {
    const { baseUrl } = await stateEndpoint(t, status, body);
    assert.deepEqual(await probeInvariant(check, { baseUrl, timeoutMs: 250 }), {
      verdict: 'error', passed: false, expected: 500_000, actual: null, reason,
    });
  });
}

test('unreachable state endpoint returns a transport diagnostic', async (t) => {
  const { baseUrl, close } = await stateEndpoint(t, 200, '{}');
  await close();
  assert.deepEqual(await probeInvariant(check, { baseUrl }), {
    verdict: 'error', passed: false, expected: 500_000, actual: null, reason: 'State HTTP request failed',
  });
});
