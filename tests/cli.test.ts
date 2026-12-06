import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import type { RequestListener } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execPath } from 'node:process';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { runCli } from '../src/cli/index.ts';
import { HTTP_RESPONSE_LIMIT } from '../src/core/http/response.ts';
import { createHmacSigner } from '../src/core/signing/hmac.ts';

const exec = promisify(execFile);
const entrypoint = fileURLToPath(new URL('../src/cli/index.ts', import.meta.url));

function capture(signal?: AbortSignal) {
  const output = { stdout: '', stderr: '' };
  return {
    output,
    io: {
      stdout: (chunk: string) => { output.stdout += chunk; },
      stderr: (chunk: string) => { output.stderr += chunk; },
      env: {},
      signal,
    },
  };
}

async function directory(t: TestContext) {
  const path = await mkdtemp(join(tmpdir(), 'faultreplay-cli-'));
  t.after(() => rm(path, { recursive: true, force: true }));
  return path;
}

async function listen(t: TestContext, handler: RequestListener) {
  const server = createServer(handler);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise<void>((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
    server.closeAllConnections();
  }));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  return 'http://127.0.0.1:' + address.port;
}

test('CLI help, version, and invalid usage keep diagnostics actionable and omit argument values', async () => {
  const help = capture();
  assert.equal(await runCli(['--help'], help.io), 0);
  assert.match(help.output.stdout, /Usage: faultreplay/);
  assert.match(help.output.stdout, /record/);
  assert.match(help.output.stdout, /diff/);
  assert.match(help.output.stdout, /replay/);
  assert.match(help.output.stdout, /export/);
  assert.equal(help.output.stderr, '');

  const version = capture();
  const metadata = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
  assert.equal(await runCli(['--version'], version.io), 0);
  assert.equal(version.output.stdout.trim(), metadata.version);

  for (const [argv, pattern] of [
    [['unknown-command'], /Unknown command/],
    [['record'], /--target is required/],
    [['record', '--private-option=fixture-secret'], /Unknown option/],
  ] as const) {
    const invalid = capture();
    assert.equal(await runCli([...argv], invalid.io), 2);
    assert.match(invalid.output.stderr, pattern);
    assert.match(invalid.output.stderr, /--help/);
    assert.doesNotMatch(invalid.output.stdout + invalid.output.stderr, /fixture-secret/);
  }
});

test('record forwards a live request and saves a redacted cassette on programmatic stop', { timeout: 10_000 }, async (t) => {
  const authorization = 'Bearer fixture-authorization';
  const custom = 'fixture-private-header';
  let forwarded: string | undefined;
  const target = await listen(t, (request, response) => {
    forwarded = request.headers.authorization;
    request.resume();
    request.on('end', () => response.writeHead(204).end());
  });
  const cassette = join(await directory(t), 'capture.json');
  const stop = new AbortController();
  const { output, io } = capture(stop.signal);
  const { promise: ready, resolve } = Promise.withResolvers<string>();
  const recording = runCli(['record', '--target', target, '--out', cassette, '--redact-header', 'x-private',
    '--max-captured-bytes', '1048576', '--max-recorded-events', '1', '--max-in-flight-requests', '2'], {
    ...io,
    stdout(chunk) {
      io.stdout(chunk);
      const url = /http:\/\/127\.0\.0\.1:\d+/.exec(chunk)?.[0];
      if (url) resolve(url);
    },
  });
  const body = '{ "amount": 500000 }';
  try {
    const endpoint = await Promise.race([ready, recording.then((code) => {
      throw new Error(`Recorder exited before listening (${code})`);
    })]);
    const response = await fetch(endpoint + '/payments?token=fixture-query', {
      method: 'POST',
      headers: { authorization, 'x-private': custom, 'content-type': 'application/json' },
      body,
    });
    assert.equal(response.status, 204);
    assert.equal(forwarded, authorization);
    const limited = await fetch(endpoint + '/payments', {
      method: 'POST', headers: { 'content-type': 'application/json' }, body,
    });
    assert.equal(limited.status, 507);
    assert.deepEqual(await limited.json(), { error: 'Recorder event limit reached' });
  } finally {
    stop.abort();
    assert.equal(await recording, 0);
  }
  const saved = await readFile(cassette, 'utf8');
  const { events } = JSON.parse(saved);
  assert.equal(events.length, 1);
  assert.equal(events[0].path, '/payments');
  assert.equal(events[0].rawBodyUtf8, body);
  assert.equal(events[0].headers.authorization, '[REDACTED]');
  assert.equal(events[0].headers['x-private'], '[REDACTED]');
  assert.match(output.stdout, /Captured 1 event/);
  assert.doesNotMatch(saved + output.stdout + output.stderr, /fixture-authorization|fixture-private-header|fixture-query/);
});

test('diff handles additions, strict mode, escaped pointers, ignored fields and inconclusive evidence', async (t) => {
  const work = await directory(t);
  const baseline = join(work, 'baseline.json');
  const candidate = join(work, 'candidate.json');
  const args = ['diff', '--baseline', baseline, '--candidate', candidate];
  await writeFile(baseline, '{"a/b":{"x~y":1},"name":"wallet"}');
  await writeFile(candidate, '{"a/b":{"x~y":1},"name":"wallet","added":true}');
  assert.equal(await runCli(args, capture().io), 0);
  assert.equal(await runCli([...args, '--strict'], capture().io), 1);

  await writeFile(candidate, '{"a/b":{"x~y":"1"}}');
  const broken = capture();
  assert.equal(await runCli([...args, '--json'], broken.io), 1);
  const { verdict, diffs } = JSON.parse(broken.output.stdout);
  assert.equal(verdict, 'fail');
  assert.deepEqual(diffs.map(({ pointer, reason }: { pointer: string; reason: string }) => [pointer, reason]), [
    ['/a~1b/x~0y', 'type'], ['/name', 'missing'],
  ]);
  assert.equal(await runCli([...args, '--ignore', '/a~1b/x~0y', '--ignore', '/name'], capture().io), 0);

  await writeFile(baseline, '[]');
  await writeFile(candidate, '[1]');
  const inconclusive = capture();
  assert.equal(await runCli(args, inconclusive.io), 3);
  assert.match(inconclusive.output.stdout, /inconclusive/);
});

test('diff cancels oversized HTTP input before EOF and reports an input error', { timeout: 4_000 }, async (t) => {
  const closed = Promise.withResolvers<void>();
  const target = await listen(t, (request, response) => {
    if (request.url === '/baseline') return response.end('{}');
    response.once('close', () => {
      assert.equal(response.writableEnded, false);
      closed.resolve();
    });
    response.write(Buffer.alloc(HTTP_RESPONSE_LIMIT + 65_536, ' '));
  });
  const { output, io } = capture();
  assert.equal(await runCli(['diff', '--baseline', target + '/baseline', '--candidate', target + '/candidate'], io), 2);
  assert.match(output.stderr, /Could not read the --candidate JSON input/);
  await closed.promise;
});

test('diff reports changed HTTP response status separately from matching JSON', async (t) => {
  const origin = await listen(t, (request, response) => {
    response.writeHead(request.url === '/baseline' ? 200 : 202, { 'content-type': 'application/json' });
    response.end('{"accepted":true}');
  });
  const { io, output } = capture();
  assert.equal(await runCli(['diff', '--baseline', origin + '/baseline', '--candidate', origin + '/candidate', '--json'], io), 1);
  const result = JSON.parse(output.stdout);
  assert.deepEqual(result.diffs, []);
  assert.deepEqual(result.status, { expected: 200, actual: 202 });
});

test('the native TypeScript CLI exits cleanly in real help and breaking diff subprocesses', async (t) => {
  const options = { timeout: 5_000 };
  const help = await exec(execPath, [entrypoint, '--help'], options);
  assert.match(help.stdout, /Usage: faultreplay/);
  assert.equal(help.stderr, '');

  const work = await directory(t);
  const baseline = join(work, 'baseline.json');
  const candidate = join(work, 'candidate.json');
  await writeFile(baseline, '{"field":1}');
  await writeFile(candidate, '{}');
  await assert.rejects(exec(execPath, [entrypoint, 'diff', '--baseline', baseline, '--candidate', candidate], options), {
    code: 1, stdout: /\/field.*missing/, stderr: '',
  });
});

test('recorded duplicate deliveries fail signed replay until deduplication is enabled and export the same check',
  { timeout: 15_000 }, async (t) => {
    const secret = 'whsec_' + Buffer.from('fixture-test-signing-key').toString('base64');
    const secretRef = 'CLI_TEST_WEBHOOK_KEY';
    const verifier = createHmacSigner({ provider: 'standard-webhooks', secretRefs: [secretRef], toleranceSeconds: 300 }, {
      resolveSecret: () => secret,
    });
    const seen = new Set<string>();
    let processedCount = 0;
    let verify = false;
    let deduplicate = false;
    const target = await listen(t, async (request, response) => {
      if (request.method === 'GET' && request.url === '/state') {
        response.end(JSON.stringify({ processedCount }));
        return;
      }
      if (request.method !== 'POST' || !request.url?.startsWith('/webhooks/events')) {
        response.writeHead(404).end();
        return;
      }
      const chunks: Buffer[] = [];
      for await (const chunk of request) chunks.push(chunk);
      const id = request.headers['webhook-id'];
      if (typeof id !== 'string' || (verify && !verifier.verify(Buffer.concat(chunks), request.headers))) {
        response.writeHead(401).end();
        return;
      }
      if (!deduplicate || !seen.has(id)) processedCount++;
      seen.add(id);
      response.writeHead(200).end(JSON.stringify({ token: secret, echoedSignature: request.headers['webhook-signature'] }));
    });
    const work = await directory(t);
    const cassette = join(work, 'cassette.json');
    const report = join(work, 'failed-replay.json');
    const out = join(work, 'artifacts');
    const stop = new AbortController();
    const recording = capture(stop.signal);
    const { promise: ready, resolve } = Promise.withResolvers<string>();
    const record = runCli(['record', '--target', target, '--out', cassette, '--json'], {
      ...recording.io,
      stdout(chunk) {
        recording.io.stdout(chunk);
        const event = JSON.parse(chunk);
        if (event.event === 'listening') resolve(event.url);
      },
    });
    try {
      const proxy = await Promise.race([ready, record.then((code) => {
        throw new Error(`Recorder exited before listening (${code})`);
      })]);
      for (let delivery = 0; delivery < 2; delivery++) {
        const response = await fetch(proxy + '/webhooks/events?token=fixture-query-secret', {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'webhook-id': 'fixture-provider-id',
            'webhook-signature': 'fixture-captured-signature', authorization: 'Bearer fixture-captured-credential' },
          body: '{ "type": "event.created" }',
        });
        assert.equal(response.status, 200);
        await response.text();
      }
    } finally {
      stop.abort();
      assert.equal(await record, 0);
    }
    const saved = await readFile(cassette, 'utf8');
    const { events } = JSON.parse(saved);
    assert.equal(events.length, 2);
    assert.equal(events[0].eventId, events[1].eventId);
    assert.equal(events[0].headers.authorization, '[REDACTED]');
    assert.equal(events[0].headers['webhook-signature'], '[REDACTED]');
    assert.doesNotMatch(saved, /fixture-provider-id|fixture-captured|fixture-query-secret/);

    verify = true;
    const replay = ['replay', '--cassette', cassette, '--target', target, '--mode', 'scheduled', '--seed', '42',
      '--max-delay-ms', '0', '--concurrency', '2', '--signing-provider', 'standard-webhooks', '--signing-secret-env', secretRef,
      '--state-path', '/state', '--state-pointer', '/processedCount', '--state-compare', 'delta', '--state-expected', '1', '--json'];
    const unsafeCassette = join(work, 'unsafe-cassette.json');
    const unsafeCapture = JSON.parse(saved);
    unsafeCapture.events[0].rawBodyUtf8 = JSON.stringify({ echoed: secret });
    await writeFile(unsafeCassette, JSON.stringify(unsafeCapture));
    const unsafe = capture();
    const unsafeReplay = [...replay];
    unsafeReplay[2] = unsafeCassette;
    assert.equal(await runCli([...unsafeReplay, '--report', report], { ...unsafe.io, env: { [secretRef]: secret } }), 2);
    assert.match(unsafe.output.stderr, /signing key.*cassette/i);
    assert.ok(!unsafe.output.stderr.includes(secret));
    assert.equal(unsafe.output.stdout, '');
    await assert.rejects(readFile(report), { code: 'ENOENT' });

    const failed = capture();
    assert.equal(await runCli([...replay, '--report', report], { ...failed.io, env: { [secretRef]: secret } }), 1,
      failed.output.stderr);
    const reportText = await readFile(report, 'utf8');
    const result = JSON.parse(reportText);
    assert.deepEqual(JSON.parse(failed.output.stdout), result);
    assert.deepEqual(result.attempts.map(({ status }: { status: number }) => status), [200, 200]);
    assert.equal(result.invariants[0].verdict, 'fail');
    assert.equal(result.invariants[0].actual, 2);
    assert.equal(result.invariants[0].expected, 1);
    assert.ok(!`${failed.output.stdout}${failed.output.stderr}${reportText}`.includes(secret));
    assert.doesNotMatch(reportText, /echoedSignature|fixture-captured/);

    deduplicate = true;
    seen.clear();
    const fixed = capture();
    assert.equal(await runCli(replay, { ...fixed.io, env: { [secretRef]: secret } }), 0, fixed.output.stderr);
    assert.equal(JSON.parse(fixed.output.stdout).invariants[0].actual, 1);
    assert.ok(!`${fixed.output.stdout}${fixed.output.stderr}`.includes(secret));

    const exported = capture();
    const exportArgs = ['export', '--cassette', cassette, '--report', report];
    assert.equal(await runCli([...exportArgs, '--out-dir', out], exported.io), 0, exported.output.stderr);
    const files = ['repro.md', 'repro.sh', 'repro.test.mjs'];
    assert.deepEqual((await readdir(out)).sort(), files);
    for (const file of files) {
      const artifact = await readFile(join(out, file), 'utf8');
      assert.ok(artifact.trim());
      assert.ok(!artifact.includes(secret));
      assert.doesNotMatch(artifact, /fixture-captured|fixture-query-secret|echoedSignature/);
    }
    const markdown = capture();
    assert.equal(await runCli([...exportArgs, '--format', 'md'], markdown.io), 0, markdown.output.stderr);
    assert.equal(markdown.output.stdout, await readFile(join(out, 'repro.md'), 'utf8'));

    const env: NodeJS.ProcessEnv = { ...process.env, FAULTREPLAY_TARGET: target, FAULTREPLAY_WEBHOOK_SECRET: secret };
    delete env.NODE_TEST_CONTEXT;
    const runExport = () => {
      seen.clear();
      return exec(execPath, ['--test', join(out, 'repro.test.mjs')], { env, timeout: 5_000 });
    };
    deduplicate = false;
    await assert.rejects(runExport(), { code: 1, stdout: /Business invariant 1 failed/i });
    deduplicate = true;
    await runExport();

    const checksFile = join(work, 'checks.json');
    const reportWithoutChecks = join(work, 'report-without-checks.json');
    const { checks, ...withoutChecks } = result;
    await writeFile(checksFile, JSON.stringify(checks));
    await writeFile(reportWithoutChecks, JSON.stringify(withoutChecks));
    const fromSeparateFiles = ['export', '--cassette', cassette, '--report', reportWithoutChecks, '--format', 'node'];
    const supplied = capture();
    assert.equal(await runCli([...fromSeparateFiles, '--checks', checksFile], supplied.io), 0, supplied.output.stderr);
    assert.equal(supplied.output.stdout, await readFile(join(out, 'repro.test.mjs'), 'utf8'));

    const incomplete = capture();
    assert.equal(await runCli(fromSeparateFiles, incomplete.io), 0, incomplete.output.stderr);
    await writeFile(join(out, 'repro.test.mjs'), incomplete.output.stdout);
    await assert.rejects(runExport(), { code: 1, stdout: /Incomplete invariant verification/ });

    const changed = JSON.parse(saved);
    changed.events.pop();
    await writeFile(cassette, JSON.stringify(changed));
    const mismatch = capture();
    assert.equal(await runCli([...exportArgs, '--format', 'node'], mismatch.io), 2);
    assert.match(mismatch.output.stderr, /valid replay report for this cassette/);
    assert.equal(mismatch.output.stdout, '');
  });

test('replay verifies state created by delivery and still requires a baseline for deltas', async (t) => {
  let paid = false;
  const visits: string[] = [];
  const target = await listen(t, (request, response) => {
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
  });
  const cassette = join(await directory(t), 'cassette.json');
  await writeFile(cassette, JSON.stringify({
    version: 1, redact: { headers: [], jsonPointers: [] },
    events: [{ eventId: 'payment-1', method: 'POST', path: '/events', headers: {}, rawBodyUtf8: '{}' }],
  }));
  const replay = ['replay', '--cassette', cassette, '--target', target,
    '--state-path', '/state', '--state-pointer', '/status', '--json'];

  const delta = capture();
  assert.equal(await runCli([...replay, '--state-compare', 'delta', '--state-expected', '1'], delta.io), 1);
  assert.deepEqual(JSON.parse(delta.output.stdout).invariants, [{
    verdict: 'error', passed: false, actual: null, expected: 1, reason: 'State endpoint returned HTTP 404',
  }]);
  assert.deepEqual(visits, ['GET 404', 'POST 204', 'GET 200']);

  paid = false;
  visits.length = 0;
  const value = capture();
  assert.equal(await runCli([...replay, '--state-compare', 'value', '--state-expected', '"paid"'], value.io), 0,
    value.output.stderr || value.output.stdout);
  assert.deepEqual(JSON.parse(value.output.stdout).invariants, [{
    verdict: 'pass', passed: true, actual: 'paid', expected: 'paid', reason: null,
  }]);
  assert.deepEqual(visits, ['POST 204', 'GET 200']);
});

test('CLI exports a 500 incident in fix verification and recorded status modes', async (t) => {
  let status = 500;
  let paid = false;
  const target = await listen(t, (req, res) => {
    if (req.method === 'GET') {
      res.end(JSON.stringify({ paid }));
      return;
    }
    req.resume();
    req.once('end', () => {
      paid = true;
      res.writeHead(status).end();
    });
  });
  const dir = await directory(t);
  const cassette = join(dir, 'cassette.json');
  const report = join(dir, 'report.json');
  await writeFile(cassette, JSON.stringify({
    version: 1, redact: { headers: [], jsonPointers: [] },
    events: [{ eventId: 'payment-1', method: 'POST', path: '/events', headers: {}, rawBodyUtf8: '{}' }],
  }));
  const incident = capture();
  assert.equal(await runCli(['replay', '--cassette', cassette, '--target', target, '--report', report,
    '--state-path', '/state', '--state-pointer', '/paid', '--state-expected', 'true'], incident.io), 1);
  const evidence = JSON.parse(await readFile(report, 'utf8'));
  assert.equal(evidence.attempts[0].status, 500);
  assert.equal(evidence.invariants[0].passed, true);

  const env: NodeJS.ProcessEnv = { ...process.env, FAULTREPLAY_TARGET: target };
  delete env.NODE_TEST_CONTEXT;
  const shell = process.env.FAULTREPLAY_TEST_SHELL ?? (process.platform === 'win32' ? undefined : 'sh');
  for (const [format, command, args, extension] of [
    ['node', execPath, ['--test'], '.test.mjs'],
    ['sh', shell, [], '.sh'],
  ] as const) {
    await t.test(format, { skip: !command && 'POSIX shell unavailable' }, async () => {
      const base = ['export', '--cassette', cassette, '--report', report, '--format', format];
      const verify = capture();
      const recorded = capture();
      assert.equal(await runCli(base, verify.io), 0, verify.output.stderr);
      assert.equal(await runCli([...base, '--mode', 'reproduce-incident'], recorded.io), 0, recorded.output.stderr);
      const verifyFile = join(dir, 'verify' + extension);
      const recordedFile = join(dir, 'recorded' + extension);
      await writeFile(verifyFile, verify.output.stdout);
      await writeFile(recordedFile, recorded.output.stdout);
      const run = (file: string) => {
        paid = false;
        return exec(command!, [...args, file], { env, timeout: 10_000 });
      };
      status = 500;
      await assert.rejects(run(verifyFile), (error: { code: number; stdout: string; stderr: string }) => {
        assert.equal(error.code, 1);
        assert.match(error.stdout + error.stderr, /Expected HTTP 2xx for delivery 0, received 500/);
        return true;
      });
      await run(recordedFile);
      status = 204;
      await run(verifyFile);
      await assert.rejects(run(recordedFile), (error: { code: number; stdout: string; stderr: string }) => {
        assert.equal(error.code, 1);
        assert.match(error.stdout + error.stderr, /HTTP status differed for delivery 0/);
        return true;
      });
    });
  }
});

test('replay and export reject invalid usage before dispatch or output', async () => {
  for (const [args, diagnostic] of [
    [['replay'], /--cassette is required/],
    [['replay', '--cassette', 'unused.json'], /--target is required/],
    [['replay', '--cassette', 'unused.json', '--target', 'https://example.test'], /--allow-non-loopback/],
    [['replay', '--cassette', 'unused.json', '--target', 'http://user:private@127.0.0.1'], /without credentials/],
    [['replay', '--cassette', 'unused.json', '--target', 'http://127.0.0.1', '--timeout-ms', '0'], /--timeout-ms/],
    [['export'], /--cassette is required/],
    [['export', '--cassette', 'unused.json'], /--report is required/],
    [['export', '--cassette', 'unused.json', '--report', 'unused.json'], /--out-dir or --format/],
    [['export', '--cassette', 'unused.json', '--report', 'unused.json', '--format', 'node', '--mode', 'invalid'],
      /--mode must be verify-fix or reproduce-incident/],
  ] as const) {
    const invalid = capture();
    assert.equal(await runCli([...args], invalid.io), 2);
    assert.match(invalid.output.stderr, diagnostic);
    assert.match(invalid.output.stderr, new RegExp(`faultreplay ${args[0]} --help`));
    assert.doesNotMatch(invalid.output.stderr, /user:private/);
    assert.equal(invalid.output.stdout, '');
  }
});
