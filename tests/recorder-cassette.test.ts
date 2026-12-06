import assert from 'node:assert/strict';
import { createServer, request } from 'node:http';
import type { RequestListener } from 'node:http';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { createRecorder } from '../src/core/recorder/proxy.ts';
import { loadCassette, saveCassette, toReplayPlan } from '../src/core/cassette/store.ts';
import { runReplay } from '../src/core/chaos/replay.ts';
import { exportRepro } from '../src/core/export/repro.ts';
import { createHmacSigner } from '../src/core/signing/hmac.ts';
import type { SignerConfig } from '../src/core/signing/hmac.ts';

async function backend(t: TestContext, listener: RequestListener) {
  const server = createServer(listener);
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  t.after(() => {
    if (!server.listening) return;
    server.closeAllConnections();
    return new Promise<void>((resolve) => server.close(() => resolve()));
  });
  const address = server.address();
  assert(address && typeof address === 'object');
  return { server, url: new URL('http://127.0.0.1:' + address.port) };
}

async function cassetteFile(t: TestContext) {
  const directory = await mkdtemp(join(tmpdir(), 'faultreplay-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return join(directory, 'cassette.json');
}

function post(url: URL, body: Buffer, headers: Record<string, string> = {}, signal?: AbortSignal) {
  return new Promise<{ status: number | undefined; headers: import('node:http').IncomingHttpHeaders; body: string }>(
    (resolve, reject) => {
      const req = request(url, {
        method: 'POST',
        signal,
        headers: { 'content-type': 'application/json', 'content-length': String(body.length), ...headers },
      }, async (res) => {
        try {
          const chunks: Buffer[] = [];
          for await (const chunk of res) chunks.push(chunk);
          resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString() });
        } catch (error) {
          reject(error);
        }
      });
      req.on('error', reject);
      req.end(body);
    },
  );
}

test('captures and re-signs exact bytes without persisting credentials or query strings', async (t) => {
  const original = Buffer.from('{ "total" : "₹",\n  "id": 12 }\n');
  const config: SignerConfig = { provider: 'hmac-sha256', secretRefs: ['test'], toleranceSeconds: 0 };
  const liveRuntime = { resolveSecret: () => 'live-fixture-key', nowSeconds: () => 123 };
  const replayRuntime = { resolveSecret: () => 'replay-fixture-key', nowSeconds: () => 456 };
  const live = createHmacSigner(config, liveRuntime);
  const replay = createHmacSigner(config, replayRuntime);
  const signed = live.sign(original);
  const seen: { body: Buffer; url?: string; auth?: string; cookie?: string; valid: boolean; hop?: string | string[] }[] = [];
  const { url } = await backend(t, async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    const verifier = seen.length === 0 ? live : replay;
    seen.push({
      body, url: req.url, auth: req.headers.authorization, cookie: req.headers.cookie,
      valid: verifier.verify(body, req.headers), hop: req.headers['x-hop'],
    });
    res.writeHead(201, {
      'X-Reply': 'receiver', 'Set-Cookie': 'session=reply', 'Connection': 'x-response-hop',
      'X-Response-Hop': 'remove-me',
    }).end('accepted');
  });
  const observations: unknown[] = [];
  const recorder = createRecorder({ upstream: url, port: 0, sensitiveHeaders: ['X-Private'],
    onResponse: (metadata) => observations.push(metadata) });
  t.after(() => recorder.stop());
  const address = await recorder.start();
  assert.equal(address.hostname, '127.0.0.1');
  const response = await post(new URL('/hook?token=query-secret', address), original, {
    ...signed, Authorization: 'Bearer super-secret-token', Cookie: 'sid=xyz',
    'X-Private': 'custom-secret', Connection: 'x-hop', 'X-Hop': 'remove-me',
  });
  assert.deepEqual(seen[0], {
    body: original, url: '/hook?token=query-secret', auth: 'Bearer super-secret-token',
    cookie: 'sid=xyz', valid: true, hop: undefined,
  });
  assert.equal(response.status, 201);
  assert.equal(response.headers['x-reply'], 'receiver');
  assert.deepEqual(response.headers['set-cookie'], ['session=reply']);
  assert.equal(response.headers['x-response-hop'], undefined);
  assert.equal(response.body, 'accepted');
  assert.equal(observations.length, 1);
  assert.match(JSON.stringify(observations), /"status":201/);
  assert.doesNotMatch(JSON.stringify(observations), /session=reply/);

  const file = await cassetteFile(t);
  await saveCassette(file, recorder.cassette);
  const stored = await readFile(file, 'utf8');
  for (const secret of ['super-secret-token', 'sid=xyz', 'session=reply', 'custom-secret', 'query-secret',
    signed['x-webhook-signature']]) {
    assert(!stored.includes(secret));
  }
  const cassette = await loadCassette(file);
  assert.equal(cassette.events[0].path, '/hook');
  assert.deepEqual(Buffer.from(cassette.events[0].rawBodyUtf8), original);
  for (const name of ['authorization', 'cookie', 'x-private', 'x-webhook-signature']) {
    assert(cassette.redact.headers.includes(name));
    assert.equal(cassette.events[0].headers[name], '[REDACTED]');
  }

  const replayed = await runReplay(toReplayPlan(cassette, config), { baseUrl: url, ...replayRuntime });
  assert.equal(replayed.attempts[0].status, 201);
  assert.deepEqual(seen[1], { body: original, url: '/hook', auth: undefined, cookie: undefined, valid: true, hop: undefined });
});

test('preserves duplicate webhook identity through cassette capture and signed replay', async (t) => {
  const capture = await backend(t, (req, res) => {
    req.once('end', () => res.writeHead(204).end());
    req.resume();
  });
  const recorder = createRecorder({ upstream: capture.url });
  t.after(() => recorder.stop());
  const address = await recorder.start();
  const body = Buffer.from('{ "credit": 100 }\n');
  const headers: Record<string, string>[] = [
    { 'Webhook-Id': 'msg_dup_001' },
    { 'webhook-id': 'msg_dup_001' },
    { 'webhook-id': 'msg_unique_002' },
    {},
  ];
  for (const deliveryHeaders of headers) {
    assert.equal((await post(address, body, deliveryHeaders)).status, 204);
  }

  const file = await cassetteFile(t);
  await saveCassette(file, recorder.cassette);
  const stored = await readFile(file, 'utf8');
  const expectedIds = ['event-1', 'event-1', 'event-2', 'event-3'];
  assert.deepEqual(JSON.parse(stored).events.map((event: { eventId: string }) => event.eventId), expectedIds);
  assert.doesNotMatch(stored, /msg_dup_001|msg_unique_002/);

  const cassette = await loadCassette(file);
  const config: SignerConfig = { provider: 'standard-webhooks', secretRefs: ['test'], toleranceSeconds: 0 };
  const runtime = { resolveSecret: () => 'whsec_' + Buffer.from('replay-fixture-key').toString('base64'),
    nowSeconds: () => 456 };
  const verifier = createHmacSigner(config, runtime);
  const verifiedIds: string[] = [];
  const appliedIds = new Set<string>();
  let balance = 0;
  const replay = await backend(t, async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk);
    const bytes = Buffer.concat(chunks);
    const id = req.headers['webhook-id'];
    if (typeof id !== 'string' || !verifier.verify(bytes, req.headers)) {
      res.writeHead(401).end();
      return;
    }
    verifiedIds.push(id);
    if (!appliedIds.has(id)) {
      balance += JSON.parse(bytes.toString('utf8')).credit;
      appliedIds.add(id);
    }
    res.writeHead(204).end();
  });

  const result = await runReplay(toReplayPlan(cassette, config), { baseUrl: replay.url, ...runtime });
  assert.deepEqual(result.attempts.map(({ sequence, eventId, status }) => [sequence, eventId, status]), [
    [0, 'event-1', 204], [1, 'event-1', 204], [2, 'event-2', 204], [3, 'event-3', 204],
  ]);
  assert.deepEqual(verifiedIds, expectedIds);
  assert.deepEqual([...appliedIds], ['event-1', 'event-2', 'event-3']);
  assert.equal(balance, 300);
});

test('redacts GitLab tokens and legacy GitHub signatures through capture, storage, replay and export', async (t) => {
  const credentials = { 'x-gitlab-token': 'fixture-gitlab-value', 'x-hub-signature': 'sha1=fixture-github-value' };
  const seen: unknown[] = [];
  const { url } = await backend(t, (req, res) => {
    seen.push(Object.fromEntries(Object.keys(credentials).map((name) => [name, req.headers[name]])));
    req.resume();
    req.on('end', () => res.writeHead(204).end());
  });
  const recorder = createRecorder({ upstream: url });
  t.after(recorder.stop);
  assert.equal((await post(await recorder.start(), Buffer.from('{}'), credentials)).status, 204);
  assert.deepEqual(seen[0], credentials);
  const captured = recorder.cassette;
  assert.deepEqual(captured.redact.headers, Object.keys(credentials));
  for (const name of Object.keys(credentials)) assert.equal(captured.events[0].headers[name], '[REDACTED]');

  const file = await cassetteFile(t);
  await saveCassette(file, captured);
  const persisted = await readFile(file, 'utf8');
  const replayPlan = toReplayPlan(await loadCassette(file));
  const replay = await runReplay(replayPlan, { baseUrl: url });
  assert.equal(replay.attempts[0].status, 204);
  assert.deepEqual(seen[1], { 'x-gitlab-token': undefined, 'x-hub-signature': undefined });

  // v1 cassettes created before these defaults can still be loaded safely.
  const legacy = structuredClone(captured);
  legacy.redact.headers = [];
  Object.assign(legacy.events[0].headers, credentials);
  await writeFile(file, JSON.stringify(legacy));
  assert.deepEqual(await loadCassette(file), captured);
  const artifacts = exportRepro({ ...replayPlan, cassette: legacy }, replay);
  for (const secret of Object.values(credentials)) {
    assert.ok(!persisted.includes(secret));
    for (const artifact of Object.values(artifacts)) assert.ok(!artifact.includes(secret));
  }
});

for (const [limits, error] of [
  [{ maxCapturedBytes: 800 }, 'Recorder capture byte limit reached'],
  [{ maxRecordedEvents: 1 }, 'Recorder event limit reached'],
] as const) {
  test(error + ' preserves captured events and rejects before forwarding', async (t) => {
    const requests: (string | undefined)[] = [];
    const { url } = await backend(t, (req, res) => {
      requests.push(req.url);
      req.resume();
      req.on('end', () => res.writeHead(204).end());
    });
    const recorder = createRecorder({ upstream: url, ...limits });
    t.after(recorder.stop);
    const proxy = await recorder.start();
    const body = Buffer.from(JSON.stringify('a'.repeat(450)));
    assert.equal((await post(new URL('/first', proxy), body)).status, 204);
    const rejected = await post(new URL('/second', proxy), body);
    assert.equal(rejected.status, 507);
    assert.deepEqual(JSON.parse(rejected.body), { error });
    assert.deepEqual(requests, ['/first']);
    assert.deepEqual(recorder.cassette.events.map((event) => event.rawBodyUtf8), [body.toString()]);
  });
}

test('concurrent captures are saved and replayed in request admission order', { timeout: 10_000 }, async (t) => {
  const firstReceived = Promise.withResolvers<void>();
  const releaseFirst = Promise.withResolvers<void>();
  const abortedReceived = Promise.withResolvers<void>();
  const received: (string | undefined)[] = [];
  let holdAborted = true;
  const { url } = await backend(t, async (req, res) => {
    received.push(req.url);
    req.resume();
    if (req.url === '/aborted' && holdAborted) {
      holdAborted = false;
      abortedReceived.resolve();
      return;
    }
    if (req.url === '/first') {
      firstReceived.resolve();
      await releaseFirst.promise;
    }
    res.writeHead(204).end();
  });
  const recorder = createRecorder({ upstream: url });
  t.after(recorder.stop);
  const proxy = await recorder.start();
  const body = Buffer.from('{}');
  const first = post(new URL('/first', proxy), body);
  try {
    await Promise.race([firstReceived.promise, first.then(() => assert.fail('First request did not reach upstream'))]);
    assert.equal((await post(new URL('/invalid', proxy), Buffer.from('invalid'))).status, 400);
    assert.equal((await post(new URL('/second', proxy), body)).status, 204);
    assert.deepEqual(recorder.cassette.events.map(({ path }) => path), ['/second']);
  } finally {
    releaseFirst.resolve();
    assert.equal((await first).status, 204);
  }
  assert.deepEqual(received, ['/first', '/second']);

  const aborted = assert.rejects(post(new URL('/aborted', proxy), body), { code: 'ECONNRESET' });
  await Promise.race([abortedReceived.promise, aborted.then(() => assert.fail('Request closed before reaching upstream'))]);
  await recorder.stop();
  await aborted;

  const file = await cassetteFile(t);
  await saveCassette(file, recorder.cassette);
  const saved = await loadCassette(file);
  assert.deepEqual(saved.events.map(({ path, upstream }) => [path, upstream]), [
    ['/first', { outcome: 'response', status: 204 }],
    ['/second', { outcome: 'response', status: 204 }],
    ['/aborted', { outcome: 'client_aborted', status: null }],
  ]);

  received.length = 0;
  const plan = toReplayPlan(saved);
  assert.equal(plan.mode, 'sequential');
  const result = await runReplay(plan, { baseUrl: url });
  assert.deepEqual(result.attempts.map(({ status }) => status), [204, 204, 204]);
  assert.deepEqual(received, ['/first', '/second', '/aborted']);
});

test('concurrency and pending capture reservations preserve prior events', { timeout: 10_000 }, async (t) => {
  for (const [limits, status, error] of [
    [{ maxInFlightRequests: 1 }, 429, 'Recorder concurrent request limit reached'],
    [{ maxRecordedEvents: 2 }, 507, 'Recorder event limit reached'],
    [{ maxCapturedBytes: 1_350 }, 507, 'Recorder capture byte limit reached'],
  ] as const) {
    const ready = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    const requests: (string | undefined)[] = [];
    const { url } = await backend(t, async (req, res) => {
      requests.push(req.url);
      req.resume();
      if (req.url === '/pending') {
        ready.resolve();
        await release.promise;
      }
      res.writeHead(req.url === '/pending' ? 302 : 204).end();
    });
    const recorder = createRecorder({ upstream: url, ...limits });
    t.after(recorder.stop);
    const proxy = await recorder.start();
    const body = Buffer.from(JSON.stringify('b'.repeat(450)));
    assert.equal((await post(new URL('/first', proxy), body)).status, 204);
    const pending = post(new URL('/pending', proxy), body);
    try {
      await Promise.race([ready.promise, pending.then(() => assert.fail('Request did not reach receiver'))]);
      const rejected = await post(new URL('/blocked', proxy), body);
      assert.equal(rejected.status, status);
      assert.deepEqual(JSON.parse(rejected.body), { error });
      assert.deepEqual(recorder.cassette.events.map((event) => event.path), ['/first']);
    } finally {
      release.resolve();
      assert.equal((await pending).status, 302);
    }
    const expectedPaths = status === 429 ? ['/first', '/pending', '/retry'] : ['/first', '/pending'];
    assert.equal((await post(new URL('/retry', proxy), body)).status, status === 429 ? 204 : 507);
    assert.deepEqual(requests, expectedPaths);
    assert.deepEqual(recorder.cassette.events.map((event) => event.path), expectedPaths);
  }
});

test('passes through redirects and rejects unsupported or oversized traffic', async (t) => {
  const paths: (string | undefined)[] = [];
  const { url } = await backend(t, (req, res) => {
    paths.push(req.url);
    if (req.url === '/redirect') res.writeHead(302, { Location: '/destination' }).end('move');
    else if (req.url === '/large') res.end('0123456789');
    else res.end('ok');
  });
  const recorder = createRecorder({ upstream: url, port: 0, maxRequestBytes: 8, maxResponseBytes: 8 });
  t.after(() => recorder.stop());
  const address = await recorder.start();
  const redirect = await post(new URL('/redirect', address), Buffer.from('{}'));
  assert.equal(redirect.status, 302);
  assert.equal(redirect.headers.location, '/destination');
  assert.equal(redirect.body, 'move');
  assert.equal((await post(address, Buffer.from('{"a":123}'))).status, 413);
  assert.equal((await post(address, Buffer.from('{}'), { 'content-encoding': 'gzip' })).status, 415);
  assert.equal((await post(address, Buffer.from([0xff]))).status, 400);
  assert.equal((await post(address, Buffer.from('broken'))).status, 400);
  assert.equal((await post(new URL('/large', address), Buffer.from('{}'))).status, 502);
  assert.equal((await post(address, Buffer.from('{}'))).status, 200);
  assert.deepEqual(paths, ['/redirect', '/large', '/']);
  assert.deepEqual(recorder.cassette.events.map(({ path, upstream }) => [path, upstream]), [
    ['/redirect', { outcome: 'response', status: 302 }],
    ['/large', { outcome: 'upstream_error', status: 200 }],
    ['/', { outcome: 'response', status: 200 }],
  ]);
});

test('captures stalled responses and upstream disconnects but excludes connection refusals', async (t) => {
  const listener: RequestListener = (req, res) => {
    if (req.url === '/stall') {
      res.writeHead(200).write('partial');
    } else if (req.url === '/disconnect') {
      req.once('end', () => req.socket.destroy());
      req.resume();
    } else {
      res.end('ok');
    }
  };
  const { server, url } = await backend(t, listener);
  const recorder = createRecorder({ upstream: url, port: 0, timeoutMs: 250 });
  t.after(() => recorder.stop());
  const address = await recorder.start();
  assert.equal((await post(new URL('/stall', address), Buffer.from('{}'))).status, 504);
  assert.equal((await post(new URL('/disconnect', address), Buffer.from('{}'))).status, 502);
  assert.equal((await post(address, Buffer.from('{}'))).status, 200);
  await new Promise<void>((resolve) => server.close(() => resolve()));
  assert.equal((await post(address, Buffer.from('{}'))).status, 502);
  await new Promise<void>((resolve) => server.listen(Number(url.port), '127.0.0.1', resolve));
  assert.equal((await post(address, Buffer.from('{}'))).status, 200);
  const file = await cassetteFile(t);
  await saveCassette(file, recorder.cassette);
  const saved = await loadCassette(file);
  assert.deepEqual(saved.events.map(({ path, upstream }) => [path, upstream]), [
    ['/stall', { outcome: 'timeout', status: null }],
    ['/disconnect', { outcome: 'upstream_error', status: null }],
    ['/', { outcome: 'response', status: 200 }],
    ['/', { outcome: 'response', status: 200 }],
  ]);
});

test('persists a timed-out delivery and its retry, then replays the duplicate credit', { timeout: 10_000 }, async (t) => {
  let balance = 0;
  let stallFirstDelivery = true;
  const { url } = await backend(t, async (req, res) => {
    if (req.method === 'GET') {
      res.end(JSON.stringify({ balance }));
      return;
    }
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk);
    balance += JSON.parse(Buffer.concat(chunks).toString('utf8')).credit;
    if (stallFirstDelivery) {
      stallFirstDelivery = false;
      return;
    }
    res.writeHead(204).end();
  });
  const recorder = createRecorder({ upstream: url, timeoutMs: 500, maxRecordedEvents: 2 });
  t.after(recorder.stop);
  const proxy = await recorder.start();
  const body = Buffer.from('{"credit":100}');
  const headers = { 'webhook-id': 'payment-retry' };
  assert.equal((await post(proxy, body, headers)).status, 504);
  assert.equal(balance, 100);
  assert.equal((await post(proxy, body, headers)).status, 204);
  assert.equal(balance, 200);
  assert.equal((await post(proxy, body, headers)).status, 507);
  await recorder.stop();

  const file = await cassetteFile(t);
  await saveCassette(file, recorder.cassette);
  const saved = await loadCassette(file);
  assert.deepEqual(saved.events.map(({ eventId, upstream }) => [eventId, upstream]), [
    ['event-1', { outcome: 'timeout', status: null }],
    ['event-1', { outcome: 'response', status: 204 }],
  ]);
  balance = 0;
  const replay = await runReplay(toReplayPlan(saved), { baseUrl: url, invariants: [
    { probe: { kind: 'http', path: '/state' }, pointer: '/balance', compare: 'delta', expected: 100 },
  ] });
  assert.deepEqual(replay.attempts.map(({ status }) => status), [204, 204]);
  assert.equal(replay.invariants[0].verdict, 'fail');
  assert.equal(replay.invariants[0].actual, 200);
});

for (const failure of ['client_aborted', 'upstream_error'] as const) {
  const disconnect = failure === 'client_aborted';
  const description = disconnect ? 'a sender disconnect' : 'a truncated upstream response';
  test(`persists ${description} and its retry, then replays the duplicate credit`, { timeout: 10_000 }, async (t) => {
    const firstCredited = Promise.withResolvers<void>();
    const firstClosed = Promise.withResolvers<void>();
    let balance = 0;
    let firstDelivery = true;
    const { url } = await backend(t, async (req, res) => {
      if (req.method === 'GET') {
        res.end(JSON.stringify({ balance }));
        return;
      }
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(chunk);
      balance += JSON.parse(Buffer.concat(chunks).toString('utf8')).credit;
      if (firstDelivery) {
        firstDelivery = false;
        res.once('close', firstClosed.resolve);
        firstCredited.resolve();
        if (!disconnect) {
          const socket = req.socket;
          res.writeHead(200, { 'Content-Length': '10' });
          res.write('x', () => socket.destroy());
        }
        return;
      }
      res.writeHead(204).end();
    });
    const recorder = createRecorder({ upstream: url, timeoutMs: 5_000, maxInFlightRequests: 2 });
    t.after(recorder.stop);
    const proxy = await recorder.start();
    const body = Buffer.from('{"credit":100}');
    const headers = { 'webhook-id': 'payment-retry' };
    const sender = new AbortController();
    const first = post(proxy, body, headers, sender.signal);
    if (disconnect) {
      const firstAborted = assert.rejects(first, { code: 'ABORT_ERR' });
      await Promise.race([firstCredited.promise, firstAborted.then(() => assert.fail('Sender closed before upstream credit'))]);
      assert.equal(balance, 100);
      sender.abort();
      // Start the retry without waiting for the first upstream connection to close.
      const retry = post(proxy, body, headers);
      await firstAborted;
      assert.equal((await retry).status, 204);
      await firstClosed.promise;
    } else {
      assert.equal((await first).status, 502);
      assert.equal(balance, 100);
      assert.equal((await post(proxy, body, headers)).status, 204);
    }
    assert.equal(balance, 200);
    await recorder.stop();

    const file = await cassetteFile(t);
    await saveCassette(file, recorder.cassette);
    const saved = await loadCassette(file);
    assert.deepEqual(saved.events.map(({ eventId, upstream }) => [eventId, upstream]), [
      ['event-1', { outcome: failure, status: disconnect ? null : 200 }],
      ['event-1', { outcome: 'response', status: 204 }],
    ]);
    balance = 0;
    const replay = await runReplay(toReplayPlan(saved), { baseUrl: url, invariants: [
      { probe: { kind: 'http', path: '/state' }, pointer: '/balance', compare: 'delta', expected: 100 },
    ] });
    assert.deepEqual(replay.attempts.map(({ status }) => status), [204, 204]);
    assert.equal(replay.invariants[0].verdict, 'fail');
    assert.equal(replay.invariants[0].actual, 200);
  });
}

test('rejects malformed JSON, schema versions, and unsafe entries without leaking originals', async (t) => {
  const file = await cassetteFile(t);
  await writeFile(file, '{broken');
  await assert.rejects(loadCassette(file), /Cassette.*JSON/);
  await writeFile(file, '{"version":2,"redact":{"headers":[],"jsonPointers":[]},"events":[]}');
  await assert.rejects(loadCassette(file), /version/);
  await writeFile(file, '{"version":1,"redact":{"headers":[],"jsonPointers":[]},"events":[{}]}');
  await assert.rejects(loadCassette(file), /events\[0\]/);
  const unsanitized = {
    version: 1 as const, redact: { headers: [], jsonPointers: [] },
    events: [{ eventId: 'event-1', method: 'POST' as const, path: '/hook',
      headers: { Authorization: 'save-fixture-secret' }, rawBodyUtf8: '{}' }],
  };
  await writeFile(file, JSON.stringify(unsanitized));
  await assert.rejects(loadCassette(file), /unredacted sensitive header/);
  await saveCassette(file, unsanitized);
  assert.doesNotMatch(await readFile(file, 'utf8'), /save-fixture-secret/);
  const legacy = await loadCassette(file);
  assert.equal(legacy.events[0].headers.authorization, '[REDACTED]');
  assert.equal(Object.hasOwn(legacy.events[0], 'upstream'), false);
  for (const upstream of [{ outcome: 'unknown', status: null }, { outcome: 'timeout', status: 504 }]) {
    await writeFile(file, JSON.stringify({ ...legacy, events: [{ ...legacy.events[0], upstream }] }));
    await assert.rejects(loadCassette(file), /upstream outcome or status/);
  }
});
