import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import test from 'node:test';
import type { TestContext } from 'node:test';
import type { ReplayPlan, ReplayResult } from '../src/core/chaos/replay.ts';
import { exportRepro } from '../src/core/export/repro.ts';
import type { ReproBundle } from '../src/core/export/repro.ts';
import { HTTP_RESPONSE_LIMIT } from '../src/core/http/response.ts';
import { probeInvariant } from '../src/core/invariant/probe.ts';
import type { Json, InvariantCheck } from '../src/core/invariant/probe.ts';
import { createHmacSigner } from '../src/core/signing/hmac.ts';

const runFile = promisify(execFile);
const shell = process.env.FAULTREPLAY_TEST_SHELL ?? (process.platform === 'win32' ? undefined : 'sh');

test('contract diff reports escaped regressions and honors exact ignored subtrees', async () => {
  const { diffContract } = await import('../src/core/diff/contract.ts');
  assert.deepEqual(diffContract({ n: 1 }, { n: 1 }), { verdict: 'pass', diffs: [], status: null });
  const baseline = JSON.parse('{"a/b":{"~key":1,"ts":"yesterday","gone":true},"constructor":null,"toString":1,"__proto__":true}') as Json;
  const candidate = JSON.parse('{"a/b":{"~key":1.5,"ts":null,"id":5},"constructor":{},"__proto__":true}') as Json;
  const result = diffContract(baseline, candidate, {
    ignoredPointers: ['/a~1b/ts'],
    status: { expected: 204, actual: 500 },
  });
  assert.equal(result.verdict, 'fail');
  assert.deepEqual(result.status, { expected: 204, actual: 500 });
  assert.deepEqual(result.diffs.map(({ pointer, reason }) => [pointer, reason]), [
    ['/a~1b/gone', 'missing'], ['/a~1b/id', 'extra'], ['/a~1b/~0key', 'type'],
    ['/constructor', 'type'], ['/toString', 'missing'],
  ]);
  assert.equal(diffContract({ n: 1 }, { n: 2, extra: true }).verdict, 'pass');
  assert.equal(diffContract({ n: 1 }, { n: 2, extra: true }, { strict: true }).verdict, 'fail');
  assert.equal(diffContract(null, null, { status: { expected: 204, actual: 200 } }).verdict, 'fail');
  assert.throws(() => diffContract(null, null, { ignoredPointers: ['/invalid~2'] }), /JSON Pointer/);
});

test('array contracts compare element shapes, numeric widening, and evidence gaps', async () => {
  const { diffContract } = await import('../src/core/diff/contract.ts');
  assert.equal(diffContract([1.5, ''], ['different', 1, 2]).verdict, 'pass');
  assert.equal(diffContract([1.5, ''], ['different', 1.5, 2.5], { strict: true }).verdict, 'pass');
  assert.equal(diffContract([1.5, ''], ['different'], { strict: true }).verdict, 'fail');
  assert.equal(diffContract([1], [1.5]).diffs[0].pointer, '/0');
  assert.equal(diffContract({ array: [] }, { array: [1] }).verdict, 'inconclusive');
  assert.deepEqual(diffContract([[]], [[1]]).diffs.map(({ pointer, reason }) => [pointer, reason]),
    [['/0', 'insufficient_evidence']]);
  assert.equal(diffContract([{ id: 1 }], [{ id: null }], { ignoredPointers: ['/0/id'] }).verdict, 'pass');
});

const shellText = "'; $(exit 97); `exit 98`; ${notCode}";
const rawBodyUtf8 = '{\n  "message"   : ' + JSON.stringify('₹ ' + shellText + '\nsecond line') + '\n}\n';
const hidden = ['test-auth-token', 'test-proxy-token', 'test-cookie-token', 'test-set-cookie-token',
  'test-api-key-token', 'test-custom-token', 'test-old-signature', 'test-key-reference',
  'test-response-token', 'test-body-token', 'test-private-state', 'test-duplicate-private-token'];

const plan: ReplayPlan = {
  mode: 'scheduled', seed: 42, maxDelayMs: 1, concurrency: 2,
  signer: { provider: 'stripe', secretRefs: [hidden[7]], toleranceSeconds: 60 },
  deliveries: [{ eventIndex: 1, sequence: 1 }, { eventIndex: 0, sequence: 0 }],
  cassette: {
    version: 1, redact: { headers: ['x-custom'], jsonPointers: ['/private'] },
    events: [
      {
        eventId: 'event-1', method: 'POST', path: '/events',
        headers: {
          'content-type': 'application/json', 'x-note': shellText,
          Authorization: hidden[0], 'Proxy-Authorization': hidden[1], Cookie: hidden[2],
          'Set-Cookie': hidden[3], 'X-Api-Key': hidden[4], 'X-Custom': hidden[5],
          'Stripe-Signature': hidden[6],
        },
        rawBodyUtf8,
      },
      {
        eventId: 'event-2', method: 'POST', path: '/events', headers: {},
        rawBodyUtf8: JSON.stringify({ private: hidden[9] }),
      },
    ],
  },
};

const checks: InvariantCheck[] = [
  { probe: { kind: 'http', path: '/state' }, pointer: '/balance', compare: 'delta', expected: 500_000 },
];
const replay: ReplayResult = {
  attempts: [0, 1].map((sequence) => ({
    attemptIndex: sequence, eventId: 'event-' + (sequence + 1), sequence,
    startTimeMs: sequence, endTimeMs: sequence + 1, status: 204, failureReason: null,
    responseBody: hidden[8],
  })),
  invariants: [{
    verdict: 'fail', passed: false, expected: 500_000, actual: 1_000_000,
    reason: 'State did not match expected value',
  }],
};

test('repro renders three deterministic formats without sensitive data', async () => {
  const snapshot = structuredClone(plan);
  const bundle = exportRepro(plan, replay, checks);
  assert.deepEqual(bundle, exportRepro(plan, replay, checks));
  assert.deepEqual(plan, snapshot);
  assert.match(bundle.agentFixBriefMarkdown, /Payload redaction changed/);
  assert.match(bundle.agentFixBriefMarkdown, /1000000/);
  assert.match(bundle.agentFixBriefMarkdown, /node --test repro\.test\.mjs/);
  assert.match(bundle.curl, /'--data-binary', '@-'/);
  assert.match(bundle.curl, /<<'FAULTREPLAY_PROGRAM'/);
  for (const format of Object.values(bundle)) {
    for (const secret of hidden) assert.ok(!format.includes(secret), 'export leaked ' + secret);
    assert.match(format, /FAULTREPLAY_WEBHOOK_SECRET|Repro environment/);
    assert.match(format, /scheduled/);
    assert.match(format, /42/);
  }
  const sensitiveState = {
    ...replay, invariants: [{
      verdict: 'fail', passed: false, expected: null, actual: { Cookie: hidden[10] }, reason: hidden[10],
    }],
  } satisfies ReplayResult;
  assert.ok(!Object.values(exportRepro(plan, sensitiveState, checks)).some((value) => value.includes(hidden[10])));
  const duplicateKey = structuredClone(plan);
  duplicateKey.cassette.events[1].rawBodyUtf8 = '{"private":"' + hidden[11] + '","private":"[REDACTED]"}';
  for (const format of Object.values(exportRepro(duplicateKey, replay, checks))) {
    assert.ok(!format.includes(hidden[11]), 'discarded duplicate JSON key leaked');
  }
});

test('standalone repros emit a clean JavaScript response reader', () => {
  const { nodeTest, curl } = exportRepro(plan, replay, checks);
  const signature = 'async function readBoundedResponse(response, limit = HTTP_RESPONSE_LIMIT)';
  for (const artifact of [nodeTest, curl]) {
    assert.ok(artifact.includes(signature));
    assert.doesNotMatch(artifact, /\s{4,}[,)=]/);
  }
});

test('direct repro exports redact sensitive invariant observations and expectations', () => {
  const state = { pointer: '/access_token', expected: null, actual: 'dummy-bearer-token' };
  for (const [pointer, expected, actual] of [
    [state.pointer, state.expected, state.actual],
    ['/account/refreshToken', 'fixture-expected-token', 'fixture-actual-token'],
    ['', null, { account: { api_key: 'fixture-nested-token' } }],
  ] as const) {
    const check = { ...checks[0], compare: 'value' as const, pointer, expected };
    const result: ReplayResult = { ...replay, invariants: [{
      verdict: 'fail', passed: false, expected, actual, reason: 'State did not match expected value',
    }] };
    for (const artifact of Object.values(exportRepro(plan, result, [check]))) {
      assert.match(artifact, /\[REDACTED\]/);
      assert.doesNotMatch(artifact, /dummy-bearer-token|fixture-(?:expected|actual|nested)-token/);
    }
  }
});

test('repro rejects unsafe request metadata', async () => {
  const unsafePlan = structuredClone(plan);
  unsafePlan.cassette.events[0].path = '/events\r\nX-Injected: yes';
  assert.throws(() => exportRepro(unsafePlan, replay, checks), /Invalid cassette/);
  unsafePlan.cassette.events[0].path = '/events';
  unsafePlan.cassette.events[0].headers['x-note'] = 'safe\0bad';
  assert.throws(() => exportRepro(unsafePlan, replay, checks), /Invalid cassette/);
});

test('standalone repro preserves raw bytes, signs at runtime, and checks the business delta', async (t) => {
  const secret = 'runtime-stripe-key';
  const signer = createHmacSigner(plan.signer!, { resolveSecret: () => secret });
  const received: Buffer[] = [];
  let balance = 0;
  let fixed = true;
  const server = createServer(async (request, response) => {
    if (request.url === '/state') {
      response.end(JSON.stringify({ balance }));
      return;
    }
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(chunk as Buffer);
    const body = Buffer.concat(chunks);
    received.push(body);
    if (request.url !== '/events' || !signer.verify(body, request.headers)) {
      response.writeHead(401).end();
      return;
    }
    if (!fixed || balance === 0) balance += 500_000;
    response.writeHead(204).end();
  });
  server.listen(0, '127.0.0.1');
  t.after(() => { server.closeAllConnections(); server.close(); });
  await once(server, 'listening');
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const env: NodeJS.ProcessEnv = { ...process.env, FAULTREPLAY_TARGET: 'http://127.0.0.1:' + address.port,
    FAULTREPLAY_WEBHOOK_SECRET: secret };
  delete env.NODE_TEST_CONTEXT;
  const directory = await mkdtemp(join(tmpdir(), 'faultreplay-export-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const bundle = exportRepro(plan, replay, checks);
  const artifact = join(directory, 'repro.test.mjs');
  await writeFile(artifact, bundle.nodeTest);
  await runFile(process.execPath, ['--check', artifact]);
  await runFile(process.execPath, ['--test', artifact], { env, timeout: 10_000 });
  assert.deepEqual(received.map((body) => body.toString('utf8')).sort(),
    [rawBodyUtf8, '{"private":"[REDACTED]"}'].sort());
  fixed = false;
  balance = 0;
  await assert.rejects(runFile(process.execPath, ['--test', artifact], { env, timeout: 10_000 }),
    (error: { code: number; stdout: string }) => error.code === 1 && /Business invariant 1 failed/.test(error.stdout));
  assert.equal(balance, 1_000_000);
  if (shell) {
    fixed = true;
    balance = 0;
    received.length = 0;
    const shellArtifact = join(directory, 'repro.sh');
    await writeFile(shellArtifact, bundle.curl);
    await runFile(shell, [shellArtifact], { env, timeout: 10_000 });
    assert.deepEqual(received.map((body) => body.toString('utf8')).sort(),
      [rawBodyUtf8, '{"private":"[REDACTED]"}'].sort());
    fixed = false;
    balance = 0;
    await assert.rejects(runFile(shell, [shellArtifact], { env, timeout: 10_000 }),
      (error: { code: number; stderr: string }) => error.code === 1 && /Business invariant 1 failed/.test(error.stderr));
    assert.equal(balance, 1_000_000);
  }
});

const walletPlan: ReplayPlan = {
  mode: 'concurrent', concurrency: 3,
  deliveries: [0, 1, 2].map((sequence) => ({ eventIndex: 0, sequence })),
  cassette: {
    version: 1, redact: { headers: [], jsonPointers: [] },
    events: [{ eventId: 'credit-1', method: 'POST', path: '/events', headers: {},
      rawBodyUtf8: '{"amount":500000}' }],
  },
};
const walletReplay: ReplayResult = {
  attempts: walletPlan.deliveries.map(({ sequence }) => ({
    attemptIndex: sequence, eventId: 'credit-1', sequence, startTimeMs: 0, endTimeMs: 1,
    status: 204, failureReason: null, responseBody: '',
  })),
  invariants: [{ verdict: 'fail', passed: false, expected: 500_000, actual: 1_500_000,
    reason: 'State did not match expected value' }],
};

test('runnable repros verify state created by delivery without a value baseline', async (t) => {
  const paymentPlan: ReplayPlan = { ...walletPlan, mode: 'sequential', deliveries: [{ eventIndex: 0, sequence: 0 }] };
  const paymentReplay: ReplayResult = {
    attempts: walletReplay.attempts.slice(0, 1),
    invariants: [{ verdict: 'pass', passed: true, expected: 'paid', actual: 'paid', reason: null }],
  };
  const bundle = exportRepro(paymentPlan, paymentReplay, [{
    probe: { kind: 'http', path: '/state' }, pointer: '/status', compare: 'value', expected: 'paid',
  }]);
  const formats = [
    { name: 'Node', command: process.execPath, args: ['--test'], file: 'repro.test.mjs', source: bundle.nodeTest },
    { name: 'shell/cURL', command: shell, args: [], file: 'repro.sh', source: bundle.curl },
  ];
  for (const { name, command, args, file, source } of formats) {
    await t.test(name, { skip: !command && 'POSIX shell unavailable' }, async (t) => {
      let paid = false;
      const visits: string[] = [];
      const server = createServer((request, response) => {
        if (request.method === 'POST' && request.url === '/events') {
          request.resume();
          paid = true;
          visits.push('POST 204');
          response.writeHead(204).end();
        } else if (request.method === 'GET' && request.url === '/state') {
          visits.push(paid ? 'GET 200' : 'GET 404');
          if (paid) response.writeHead(200, { 'content-type': 'application/json' }).end('{"status":"paid"}');
          else response.writeHead(404).end();
        } else {
          response.writeHead(405).end();
        }
      }).listen(0, '127.0.0.1');
      t.after(() => { server.closeAllConnections(); server.close(); });
      await once(server, 'listening');
      const address = server.address();
      assert.ok(address && typeof address !== 'string');
      const env: NodeJS.ProcessEnv = { ...process.env, FAULTREPLAY_TARGET: 'http://127.0.0.1:' + address.port };
      delete env.NODE_TEST_CONTEXT;
      const directory = await mkdtemp(join(tmpdir(), 'faultreplay-create-state-'));
      t.after(() => rm(directory, { recursive: true, force: true }));
      const artifact = join(directory, file);
      await writeFile(artifact, source);
      await runFile(command!, [...args, artifact], { env, timeout: 10_000 });
      assert.deepEqual(visits, ['POST 204', 'GET 200']);
    });
  }
});

test('both exporters verify a fixed HTTP status by default and can reproduce an incident', async (t) => {
  const incidentPlan: ReplayPlan = {
    mode: 'sequential', cassette: plan.cassette, deliveries: [{ eventIndex: 0, sequence: 0 }],
  };
  const incident: ReplayResult = {
    attempts: [{ ...replay.attempts[0], status: 500, failureReason: 'HTTP 500' }], invariants: [],
  };
  const defaultBundle = exportRepro(incidentPlan, incident);
  const recordedBundle = exportRepro(incidentPlan, incident, [], 5_000, 'reproduce-incident');
  for (const [format, command, args, extension] of [
    ['nodeTest', process.execPath, ['--test'], '.test.mjs'],
    ['curl', shell, [], '.sh'],
  ] as const) {
    await t.test(format, { skip: !command && 'POSIX shell unavailable' }, async (t) => {
      let status = 500;
      const server = createServer((req, res) => {
        req.resume();
        req.once('end', () => res.writeHead(status).end());
      }).listen(0, '127.0.0.1');
      t.after(() => { server.closeAllConnections(); server.close(); });
      await once(server, 'listening');
      const address = server.address();
      assert(address && typeof address === 'object');
      const env: NodeJS.ProcessEnv = { ...process.env, FAULTREPLAY_TARGET: 'http://127.0.0.1:' + address.port };
      delete env.NODE_TEST_CONTEXT;
      const directory = await mkdtemp(join(tmpdir(), 'faultreplay-status-'));
      t.after(() => rm(directory, { recursive: true, force: true }));
      const verify = join(directory, 'verify' + extension);
      const reproduce = join(directory, 'reproduce' + extension);
      await writeFile(verify, defaultBundle[format]);
      await writeFile(reproduce, recordedBundle[format]);
      const run = (file: string) => runFile(command!, [...args, file], { env, timeout: 10_000 });
      await assert.rejects(run(verify), (error: { code: number; stdout: string; stderr: string }) => {
        assert.equal(error.code, 1);
        assert.match(error.stdout + error.stderr, /Expected HTTP 2xx for delivery 0, received 500/);
        return true;
      });
      await run(reproduce);
      status = 204;
      await run(verify);
      await assert.rejects(run(reproduce), (error: { code: number; stdout: string; stderr: string }) => {
        assert.equal(error.code, 1);
        assert.match(error.stdout + error.stderr, /HTTP status differed for delivery 0/);
        return true;
      });
    });
  }
});

test('state probes and standalone Node repro cancel oversized responses before EOF', { timeout: 10_000 }, async (t) => {
  const closed: Promise<void>[] = [];
  const server = createServer((request, response) => {
    if (request.method === 'POST') {
      request.resume();
      response.writeHead(204).end();
      return;
    }
    closed.push(once(response, 'close').then(() => {
      assert.equal(response.writableEnded, false);
    }));
    response.writeHead(200, { 'content-type': 'application/json' });
    response.write(Buffer.alloc(HTTP_RESPONSE_LIMIT + 65_536, ' '));
    // Leave the response open to distinguish cancellation from reading to EOF.
  }).listen(0, '127.0.0.1');
  t.after(() => { server.closeAllConnections(); server.close(); });
  await once(server, 'listening');
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const baseUrl = 'http://127.0.0.1:' + address.port;
  const check: InvariantCheck = { ...checks[0], compare: 'value' };
  const timeoutMs = 20_000;
  const result = await probeInvariant(check, { baseUrl, timeoutMs });
  assert.equal(result.verdict, 'error');
  assert.equal(result.reason, 'State HTTP request failed');

  const directory = await mkdtemp(join(tmpdir(), 'faultreplay-oversized-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const artifact = join(directory, 'repro.test.mjs');
  await writeFile(artifact, exportRepro(walletPlan, walletReplay, [check], timeoutMs).nodeTest);
  const env: NodeJS.ProcessEnv = { ...process.env, FAULTREPLAY_TARGET: baseUrl };
  delete env.NODE_TEST_CONTEXT;
  await assert.rejects(runFile(process.execPath, ['--test', artifact], { env, timeout: 7_000 }),
    (error: { code: number; stdout: string }) => error.code === 1 && /State probe 1 failed/.test(error.stdout));
  assert.equal(closed.length, 2);
  await Promise.all(closed);
});

async function assertIncompleteRepros(t: TestContext, bundle: ReproBundle, reasons: RegExp[], state?: Json) {
  const formats = [
    { name: 'Node', command: process.execPath, args: ['--test'], file: 'repro.test.mjs', source: bundle.nodeTest },
    { name: 'shell/cURL', command: shell, args: [], file: 'repro.sh', source: bundle.curl },
  ];
  for (const { name, command, args, file, source } of formats) {
    await t.test(name, { skip: !command && 'POSIX shell unavailable' }, async (t) => {
      const requests: string[] = [];
      const server = createServer(async (request, response) => {
        if (request.method === 'GET' && request.url === '/state' && state !== undefined) {
          response.end(JSON.stringify(state));
          return;
        }
        request.setEncoding('utf8');
        let body = '';
        for await (const chunk of request) body += chunk;
        requests.push(request.method + ' ' + request.url + ' ' + body);
        response.writeHead(204).end();
      });
      server.listen(0, '127.0.0.1');
      t.after(() => { server.closeAllConnections(); server.close(); });
      await once(server, 'listening');
      const address = server.address();
      assert.ok(address && typeof address !== 'string');
      const env: NodeJS.ProcessEnv = { ...process.env, FAULTREPLAY_TARGET: 'http://127.0.0.1:' + address.port };
      delete env.NODE_TEST_CONTEXT;
      const directory = await mkdtemp(join(tmpdir(), 'faultreplay-incomplete-'));
      t.after(() => rm(directory, { recursive: true, force: true }));
      const artifact = join(directory, file);
      await writeFile(artifact, source);
      await assert.rejects(runFile(command!, [...args, artifact], { env, timeout: 10_000 }),
        (error: { code: number; stdout: string; stderr: string }) => {
          assert.equal(error.code, 1);
          const output = error.stdout + error.stderr;
          assert.match(output, /Incomplete invariant verification/i);
          assert.match(output, /HTTP status alone is insufficient/);
          for (const reason of reasons) assert.match(output, reason);
          assert.doesNotMatch(output, /^(?:ok\b|✔).*FaultReplay business invariant/m);
          return true;
        });
      assert.deepEqual(requests, Array<string>(3).fill('POST /events {"amount":500000}'));
    });
  }
}

test('repros fail after delivering the wallet burst when the recorded check is omitted', async (t) => {
  await assertIncompleteRepros(t, exportRepro(walletPlan, walletReplay), [/check 1.*no check supplied/i]);
});

test('repros fail after dispatch for excluded predicate, hook, and sensitive checks', async (t) => {
  const sentinel = 'sensitive-expected-value-sentinel';
  const excluded: InvariantCheck[] = [
    { ...checks[0], predicate: () => false },
    { ...checks[0], probe: { kind: 'cli-hook', hookId: 'wallet-check' } },
    { ...checks[0], pointer: '/password', compare: 'value', expected: sentinel },
  ];
  const recorded: ReplayResult = {
    ...walletReplay,
    invariants: [
      { verdict: 'fail', passed: false, expected: 500_000, actual: 1_500_000, reason: 'State did not satisfy predicate' },
      { verdict: 'error', passed: false, expected: 500_000, actual: null, reason: 'State probe requires an HTTP endpoint' },
      { verdict: 'pass', passed: true, expected: sentinel, actual: sentinel, reason: null },
    ],
  };
  const bundle = exportRepro(walletPlan, recorded, excluded);
  await assertIncompleteRepros(t, bundle,
    [/check 1.*predicate/i, /check 2.*hook/i, /check 3.*(?:sensitive|redacted)/i]);
  for (const format of Object.values(bundle)) assert.ok(!format.includes(sentinel));
});

test('repros fail when a supplied check mismatches one recorded check and another is missing', async (t) => {
  const recorded: ReplayResult = {
    ...walletReplay, invariants: [...walletReplay.invariants, { verdict: 'pass', passed: true,
      expected: 2, actual: 2, reason: null }],
  };
  const replacement: InvariantCheck = { ...checks[0], compare: 'value', expected: 1 };
  await assertIncompleteRepros(t, exportRepro(walletPlan, recorded, [replacement]),
    [/check 1.*does not match/i, /check 2.*no check supplied/i], { balance: 1 });
});
