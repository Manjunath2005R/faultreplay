import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { channel } from 'node:diagnostics_channel';
import { request as httpRequest } from 'node:http';
import test from 'node:test';
import type { TestContext } from 'node:test';
import { startSandboxServer } from '../src/sandbox/server.ts';
import { validateSandboxTarget } from '../src/sandbox/ssrf.ts';

const duplicate = { scenario: 'duplicate-delivery', receiver: 'buggy' };

async function start(t: TestContext, now?: () => number) {
  const sandbox = await startSandboxServer({ host: '127.0.0.1', port: 0, now });
  t.after(sandbox.close);
  return {
    url: sandbox.url,
    get: (path: string) => fetch(new URL(path, sandbox.url)),
    post: (body: string, cookie?: string, path = '/api/run') => fetch(new URL(path, sandbox.url), {
      method: 'POST', headers: { 'content-type': 'application/json', ...(cookie && { cookie }) }, body,
    }),
  };
}

test('the target guard rejects every client URL, even loopback aliases', () => {
  for (const url of [
    'http://169.254.169.254/latest/meta-data', 'http://127.0.0.1:8080', 'http://localhost/',
    'http://[::1]/', 'http://[::ffff:127.0.0.1]/', 'http://10.0.0.1/', 'http://192.168.1.1/',
    'http://172.16.0.1/', 'http://0.0.0.0/', 'http://2130706433/', 'http://example.com', 'file:///etc/passwd',
  ]) assert.throws(() => validateSandboxTarget(url), /bundled target/);
  assert.equal(validateSandboxTarget('payment'), 'payment');
  assert.equal(validateSandboxTarget('order'), 'order');
});

test('Node environment proxy mode is rejected before the sandbox starts listening', () => {
  const result = spawnSync(process.execPath, ['--use-env-proxy', 'src/sandbox/server.ts'], {
    encoding: 'utf8', timeout: 5_000,
  });
  assert.equal(result.status, 1);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /Unable to start FaultReplay sandbox/);
});

test('health and UI are served with a CSP that authorizes their inline assets by hash', async (t) => {
  const api = await start(t);
  const health = await api.get('/health');
  const page = await api.get('/');
  for (const response of [health, page]) {
    assert.equal(response.status, 200);
    assert.match(response.headers.get('content-security-policy') ?? '', /default-src 'none'/);
    assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(response.headers.get('x-frame-options'), 'DENY');
  }
  assert.deepEqual(await health.json(), { status: 'ok' });
  const html = await page.text();
  for (const tag of ['style', 'script']) {
    const matches = [...html.matchAll(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`, 'g'))];
    assert.equal(matches.length, 1, tag);
    const source = matches[0][1];
    assert.ok(source);
    const hash = createHash('sha256').update(source).digest('base64');
    assert.ok(page.headers.get('content-security-policy')?.split('; ').includes(`${tag}-src 'sha256-${hash}'`));
  }
  assert.doesNotMatch(html, /\son[a-z]+=|\binnerHTML\b|<(?:script|link)\s+[^>]*(?:src|href)=/i);
  assert.match(html, /Compare Buggy vs\. Fixed/);
  assert.match(html, /Business Invariant Verdict/);
  for (const [artifact, filename] of [
    ['nodeTest', 'faultreplay-repro.test.mjs'], ['curl', 'faultreplay-repro.sh'],
    ['agentFixBriefMarkdown', 'faultreplay-fix-brief.md'],
  ]) {
    assert.ok(html.includes(`data-copy="${artifact}"`));
    assert.ok(html.includes(`data-download="${artifact}" data-filename="${filename}"`));
  }
});

test('HEAD serves health and UI headers with no body or session cookie', async (t) => {
  const api = await start(t);
  for (const path of ['/', '/health']) {
    const get = await api.get(path);
    const head = await fetch(new URL(path, api.url), { method: 'HEAD' });
    assert.equal(head.status, 200);
    assert.equal(head.headers.get('set-cookie'), null);
    assert.equal(await head.text(), '');
    for (const name of ['content-type', 'content-length', 'content-security-policy', 'x-content-type-options',
      'referrer-policy', 'x-frame-options', 'cache-control']) {
      assert.ok(get.headers.has(name), name);
      assert.equal(head.headers.get(name), get.headers.get(name), name);
    }
    await get.arrayBuffer();
  }
});

test('signed duplicates all return 204 while wallet deltas distinguish buggy and fixed', async (t) => {
  const api = await start(t);
  const signatures = new Set<string>();
  const origins = new Set<string>();
  const deliveries = channel('undici:request:create');
  const observe = (data: unknown) => {
    const { request } = data as { request: { path: string; origin: string; headers: unknown } };
    if (request.path !== '/webhooks/payment') return;
    origins.add(request.origin);
    const signature = String(request.headers).match(/v1,[A-Za-z0-9+/]{43}=/)?.[0];
    if (signature) signatures.add(signature);
  };
  deliveries.subscribe(observe);
  t.after(() => { deliveries.unsubscribe(observe); });

  const bodies = [];
  for (const [receiver, verdict, actual] of [
    ['buggy', 'fail', 1_500_000], ['fixed', 'pass', 500_000],
  ] as const) {
    const response = await api.post(JSON.stringify({ ...duplicate, receiver }));
    assert.equal(response.status, 200);
    const body = await response.text();
    bodies.push(body);
    const result = JSON.parse(body);
    assert.equal(result.receiver, receiver);
    assert.equal(result.mode, 'concurrent');
    assert.equal(result.contractDiff, null);
    assert.equal(Object.hasOwn(result, 'statusCounts'), false);
    assert.deepEqual(result.attempts.map(({ status }: { status: number }) => status), [204, 204, 204]);
    assert.equal(result.invariants[0].verdict, verdict);
    assert.equal(result.invariants[0].actual, actual);
    assert.equal(result.invariants[0].expected, 500_000);
    assert.match(result.repro.nodeTest, /FaultReplay business invariant/);
    assert.match(result.repro.curl, /--data-binary/);
    assert.match(result.repro.agentFixBriefMarkdown, /Scenario and observed outcome/);
    assert.doesNotMatch(body, /whsec_[A-Za-z0-9+/]{40,}|127\.0\.0\.1|SANDBOX_SIGNING_KEY/);
  }
  assert.ok(signatures.size >= 2, 'each run signs with an independent key');
  for (const origin of origins) assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
  for (const body of bodies) for (const signature of signatures) assert.ok(!body.includes(signature));
});

test('compare reports delivery counts, business verdicts and buggy exports for every fixture', async (t) => {
  const api = await start(t);
  for (const [input, mode, expected, buggyActual, buggyStatuses, fixedStatuses] of [
    [{ scenario: 'duplicate-delivery' }, 'concurrent', 500_000, 1_500_000, { 204: 3 }, { 204: 3 }],
    [{ scenario: 'out-of-order' }, 'scheduled', 'shipped', 'pending', { 204: 2 }, { 204: 2 }],
    [{ scenario: 'signature-timestamp', deliveryMode: 'concurrent' }, 'concurrent', 1, 2, { 200: 2 }, { 200: 1, 401: 1 }],
  ] as const) {
    const response = await api.post(JSON.stringify(input), undefined, '/api/compare');
    assert.equal(response.status, 200, input.scenario);
    const body = await response.text();
    const { buggy, fixed } = JSON.parse(body);
    for (const [result, receiver, counts, verdict, actual] of [
      [buggy, 'buggy', buggyStatuses, 'fail', buggyActual],
      [fixed, 'fixed', fixedStatuses, 'pass', expected],
    ]) {
      assert.equal(result.scenario, input.scenario);
      assert.equal(result.receiver, receiver);
      assert.equal(result.mode, mode);
      assert.deepEqual(result.statusCounts, counts);
      assert.equal(result.invariants[0].verdict, verdict);
      assert.equal(result.invariants[0].expected, expected);
      assert.equal(result.invariants[0].actual, actual);
    }
    assert.deepEqual(buggy.attempts.map(({ eventId }: { eventId: string }) => eventId),
      fixed.attempts.map(({ eventId }: { eventId: string }) => eventId));
    assert.equal(buggy.contractDiff?.verdict ?? null, input.scenario === 'signature-timestamp' ? 'fail' : null);
    assert.equal(fixed.contractDiff?.verdict ?? null, input.scenario === 'signature-timestamp' ? 'pass' : null);
    assert.match(buggy.repro.nodeTest, /FaultReplay business invariant/);
    assert.match(buggy.repro.curl, /--data-binary/);
    assert.match(buggy.repro.agentFixBriefMarkdown, /Scenario and observed outcome/);
    assert.equal(Object.hasOwn(fixed, 'repro'), false);
    assert.doesNotMatch(body, /whsec_[A-Za-z0-9+/]{40,}|127\.0\.0\.1|SANDBOX_SIGNING_KEY/);
  }
});

test('compare shares request validation and charges both receivers atomically against the run budget', async (t) => {
  const api = await start(t);
  const page = await api.get('/');
  const cookie = page.headers.get('set-cookie')?.split(';')[0];
  assert.ok(cookie);
  await page.arrayBuffer();
  const input = { scenario: duplicate.scenario };
  const compare = (body: string) => api.post(body, cookie, '/api/compare');
  for (const fields of [{ targetUrl: 'https://example.invalid/' }, { targetId: 'payment' }, { receiver: 'buggy' },
    { mode: 'concurrent' }, { deliveryMode: null }, { scenario: 'out-of-order', deliveryMode: 'sequential' }]) {
    const refused = await compare(JSON.stringify({ ...input, ...fields }));
    assert.equal(refused.status, 400);
    assert.equal(typeof (await refused.json()).error, 'string');
  }
  const oversized = await compare(' '.repeat(4097));
  assert.equal(oversized.status, 413);
  await oversized.arrayBuffer();
  const run = await api.post(JSON.stringify({ ...duplicate, deliveries: 2 }), cookie);
  assert.equal(run.status, 200);
  await run.arrayBuffer();
  for (let index = 0; index < 2; index++) {
    const response = await compare(JSON.stringify(input));
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('set-cookie'), null);
    await response.arrayBuffer();
  }
  // 24/30 is spent. The rejected pair must leave enough for a single run (5).
  const rejected = await compare(JSON.stringify(input));
  assert.equal(rejected.status, 429);
  assert.deepEqual(await rejected.json(), { error: 'Session request budget exceeded' });
  const single = await api.post(JSON.stringify(duplicate), cookie);
  assert.equal(single.status, 200);
  await single.arrayBuffer();
  const exhausted = await api.post(JSON.stringify(duplicate), cookie);
  assert.equal(exhausted.status, 429);
  assert.deepEqual(await exhausted.json(), { error: 'Session request budget exceeded' });
});

test('seeded out-of-order delivery keeps the new status only on the fixed receiver', async (t) => {
  const api = await start(t);
  for (const [receiver, verdict, actual] of [['buggy', 'fail', 'pending'], ['fixed', 'pass', 'shipped']]) {
    const response = await api.post(JSON.stringify({ scenario: 'out-of-order', targetId: 'order', receiver,
      mode: 'scheduled', seed: 42 }));
    assert.equal(response.status, 200);
    const result = await response.json();
    assert.deepEqual(result.attempts.map(({ eventId }: { eventId: string }) => eventId), ['order-v2', 'order-v1']);
    assert.equal(result.invariants[0].verdict, verdict);
    assert.equal(result.invariants[0].actual, actual);
  }
});

test('signed fresh bytes pass while excessive timestamp skew fails only on the fixed receiver', async (t) => {
  const api = await start(t);
  for (const [receiver, statuses, verdict, actual] of [
    ['buggy', [200, 200], 'fail', 2], ['fixed', [200, 401], 'pass', 1],
  ] as const) {
    const response = await api.post(JSON.stringify({ scenario: 'signature-timestamp', receiver }));
    assert.equal(response.status, 200);
    const result = await response.json();
    assert.deepEqual(result.attempts.map(({ status }: { status: number }) => status), statuses);
    assert.equal(result.invariants[0].verdict, verdict);
    assert.equal(result.invariants[0].actual, actual);
    assert.equal(result.contractDiff.verdict, receiver === 'fixed' ? 'pass' : 'fail');
    assert.deepEqual(result.contractDiff.diffs.map(({ pointer }: { pointer: string }) => pointer),
      receiver === 'fixed' ? [] : ['/reason']);
  }
});

test('invalid JSON, overrides, and over-budget requests never create a replay or probe request', async (t) => {
  const api = await start(t);
  const requests: string[] = [];
  const requestChannel = channel('undici:request:create');
  const observe = (data: unknown) => {
    const { request } = data as { request: { path: string } };
    if (request.path !== '/api/run') requests.push(request.path);
  };
  requestChannel.subscribe(observe);
  t.after(() => { requestChannel.unsubscribe(observe); });

  for (const body of [
    '{', '[]',
    ...[
      { targetUrl: 'http://169.254.169.254/latest/meta-data' }, { target: 'payment' },
      { targetId: 'http://localhost/' }, { targetId: 'order' }, { scenario: 'external' },
      { concurrency: 0 }, { concurrency: 4 }, { deliveries: 11 }, { deliveries: 1 },
      { seed: 2 ** 32 }, { mode: 'unknown' }, { receiver: null }, { beforeRun: 'echo hi' },
      { env: {} }, { ['__proto__']: {} },
    ].map((fields) => JSON.stringify({ ...duplicate, ...fields })),
  ]) {
    const response = await api.post(body);
    assert.equal(response.status, 400, body);
    assert.equal(typeof (await response.json()).error, 'string');
  }
  const oversized = await api.post(' '.repeat(20_000));
  assert.equal(oversized.status, 413);
  assert.equal(typeof (await oversized.json()).error, 'string');
  const chunked = await new Promise<number | undefined>((resolve, reject) => {
    const request = httpRequest(new URL('/api/run', api.url), {
      method: 'POST', headers: { 'content-type': 'application/json', 'transfer-encoding': 'chunked' },
    }, (response) => { response.resume(); response.once('end', () => resolve(response.statusCode)); });
    request.once('error', reject);
    request.end(' '.repeat(5000));
  });
  assert.equal(chunked, 413);
  assert.deepEqual(requests, []);
});

test('overlapping runs enforce the global cap and isolate exact state by run', async (t) => {
  const api = await start(t);
  const ready = Promise.withResolvers<void>();
  const full = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  const fetchRequest = globalThis.fetch;
  let waiting = 0;
  let holdFourth = false;
  t.mock.method(globalThis, 'fetch', async (...args: Parameters<typeof fetch>) => {
    const [url] = args;
    if (url instanceof URL && url.pathname === '/state' && waiting < (holdFourth ? 4 : 3)) {
      if (++waiting === 3) ready.resolve();
      if (waiting === 4) full.resolve();
      await release.promise;
    }
    return fetchRequest(...args);
  });
  const run = async (index: number) => {
    const buggy = index % 2 === 0;
    const response = await api.post(JSON.stringify({ ...duplicate, receiver: buggy ? 'buggy' : 'fixed',
      mode: 'scheduled', seed: 42, deliveries: 10 }));
    assert.equal(response.status, 200);
    const result = await response.json();
    assert.equal(result.attempts.length, 10);
    assert.equal(result.invariants[0].verdict, buggy ? 'fail' : 'pass');
    assert.equal(result.invariants[0].actual, buggy ? 5_000_000 : 500_000);
  };
  const runs = [run(0), run(1), run(2)];
  try {
    await Promise.race([ready.promise, Promise.race(runs).then(() => assert.fail('A run settled before probes overlapped'))]);
    const comparison = await api.post(JSON.stringify({ scenario: duplicate.scenario }), undefined, '/api/compare');
    assert.equal(comparison.status, 429);
    assert.deepEqual(await comparison.json(), { error: 'Sandbox is at its concurrent run limit' });
    holdFourth = true;
    runs.push(run(3));
    await Promise.race([full.promise, Promise.race(runs).then(() => assert.fail('A run settled before the cap was reached'))]);
    const rejected = await api.post(JSON.stringify(duplicate));
    assert.equal(rejected.status, 429);
    await rejected.text();
  } finally {
    release.resolve();
    await Promise.all(runs);
  }
});

test('a session budget counts probes as well as deliveries and issues a new run with clean state', async (t) => {
  const api = await start(t);
  const page = await api.get('/');
  const cookie = page.headers.get('set-cookie')?.split(';')[0];
  assert.ok(cookie);
  await page.text();
  const body = JSON.stringify({ ...duplicate, deliveries: 10 });
  for (let index = 0; index < 2; index++) {
    const response = await api.post(body, cookie);
    assert.equal(response.status, 200);
    assert.equal((await response.json()).invariants[0].actual, 5_000_000);
  }
  const rejected = await api.post(body, cookie);
  assert.equal(rejected.status, 429);
  await rejected.text();
});

async function loadCookieLessPages(api: Awaited<ReturnType<typeof start>>) {
  for (let index = 0; index < 1_100; index++) {
    const page = await api.get('/');
    assert.equal(page.status, 200);
    await page.arrayBuffer();
  }
}

test('1,100 cookie-less page loads leave room for a fresh visitor to run an experiment', async (t) => {
  const api = await start(t);
  await loadCookieLessPages(api);

  const page = await api.get('/');
  assert.equal(page.status, 200);
  const cookie = page.headers.get('set-cookie')?.split(';')[0];
  assert.ok(cookie);
  await page.arrayBuffer();

  const response = await api.post(JSON.stringify(duplicate), cookie);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('set-cookie'), null);
  const result = await response.json();
  assert.equal(result.attempts.length, 3);
  assert.equal(result.invariants[0].actual, 1_500_000);
});

test('1,100 cookie-less page loads preserve an existing visitor’s exhausted request budget', async (t) => {
  const api = await start(t);
  const page = await api.get('/');
  const cookie = page.headers.get('set-cookie')?.split(';')[0];
  assert.ok(cookie);
  await page.arrayBuffer();

  for (const deliveries of [10, 10, 4]) {
    const response = await api.post(JSON.stringify({ ...duplicate, deliveries }), cookie);
    assert.equal(response.status, 200);
    assert.equal((await response.json()).attempts.length, deliveries);
  }
  await loadCookieLessPages(api);

  const rejected = await api.post(JSON.stringify(duplicate), cookie);
  assert.equal(rejected.status, 429);
  assert.deepEqual(await rejected.json(), { error: 'Session request budget exceeded' });
});

test('new run admissions reset at window expiry and preserve a later visitor budget', async (t) => {
  let time = 0;
  const api = await start(t, () => time);
  const body = JSON.stringify(duplicate);
  let oldCookie: string | undefined;
  for (let index = 0; index < 127; index++) {
    const run = await api.post(body);
    assert.equal(run.status, 200);
    oldCookie ??= run.headers.get('set-cookie')?.split(';')[0];
    await run.arrayBuffer();
  }

  time = 1;
  const first = await api.post(JSON.stringify({ ...duplicate, deliveries: 10 }));
  const activeCookie = first.headers.get('set-cookie')?.split(';')[0];
  assert.ok(activeCookie);
  assert.equal(first.status, 200);
  await first.arrayBuffer();
  for (const deliveries of [10, 4]) {
    const run = await api.post(JSON.stringify({ ...duplicate, deliveries }), activeCookie);
    assert.equal(run.status, 200);
    await run.arrayBuffer();
  }
  const overflow = await api.post(body);
  assert.equal(overflow.status, 429);
  assert.deepEqual(await overflow.json(), { error: 'Session limit reached' });

  time = 59_999;
  assert.ok(oldCookie);
  const page = await fetch(api.url, { headers: { cookie: oldCookie } });
  assert.equal(page.status, 200);
  await page.arrayBuffer();

  time = 60_000;
  // Every slot belonging to the earlier cohort is available even after a page visit.
  for (let index = 0; index < 127; index++) {
    const run = await api.post(body);
    assert.equal(run.status, 200);
    await run.arrayBuffer();
  }
  const limited = await api.post(body, activeCookie);
  assert.equal(limited.status, 429);
  assert.deepEqual(await limited.json(), { error: 'Session request budget exceeded' });
});
