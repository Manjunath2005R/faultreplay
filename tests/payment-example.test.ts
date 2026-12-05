import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { startPaymentReceiver } from '../examples/payment-webhook/server.ts';
import type { ReplayReport } from '../src/cli/replay-report.ts';
import { loadCassette } from '../src/core/cassette/store.ts';

const exec = promisify(execFile);
const cli = fileURLToPath(new URL('../src/cli/index.ts', import.meta.url));
const fixture = new URL('../examples/payment-webhook/', import.meta.url);
const cassette = fileURLToPath(new URL('cassette.json', fixture));
const checks = fileURLToPath(new URL('invariants.json', fixture));
const secret = 'payment-example-test-key';
const execOptions = { timeout: 8_000, env: { ...process.env, PAYMENT_WEBHOOK_SECRET: secret } };

async function receiver(t: TestContext, options: Parameters<typeof startPaymentReceiver>[0] = {}) {
  const instance = await startPaymentReceiver({ ...options, port: 0, secret });
  t.after(() => new Promise<void>((resolve, reject) => {
    instance.server.close((error) => error ? reject(error) : resolve());
    instance.server.closeAllConnections();
  }));
  return instance;
}

for (const mode of ['buggy', 'fixed'] as const) {
  test('payment replay verifies both ledger invariants in ' + mode + ' mode', { timeout: 15_000 }, async (t) => {
    const writeGate = Promise.withResolvers<void>();
    let writes = 0;
    const { origin, server } = await receiver(t, { mode, waitForLedgerWrite() {
      writes += 1;
      if (mode === 'buggy' && writes === 3) writeGate.resolve();
      return writeGate.promise;
    } });
    t.after(() => writeGate.resolve());

    // In fixed mode, both duplicates must finish while the first write is pending.
    if (mode === 'fixed') {
      let duplicates = 0;
      server.on('request', (request, response) => {
        if (request.method === 'POST' && request.url === '/webhooks/payments') {
          response.once('finish', () => {
            if (response.statusCode === 200 && ++duplicates === 2) writeGate.resolve();
          });
        }
      });
    }

    const work = await mkdtemp(join(tmpdir(), 'faultreplay-payment-'));
    t.after(() => rm(work, { recursive: true, force: true }));
    const reportFile = join(work, 'report.json');
    const replay = exec(process.execPath, [cli, 'replay', '--cassette', cassette, '--target', origin,
      '--mode', 'concurrent', '--concurrency', '3', '--signing-provider', 'stripe',
      '--signing-secret-env', 'PAYMENT_WEBHOOK_SECRET', '--checks', checks, '--report', reportFile], execOptions);
    if (mode === 'buggy') {
      await assert.rejects(replay, { code: 1, stderr: '', stdout: /3 deliveries \(0 failed\), 2 state checks \(2 failed\)/ });
    } else {
      assert.match((await replay).stdout, /3 deliveries \(0 failed\), 2 state checks \(0 failed\)/);
    }

    const report: ReplayReport = JSON.parse(await readFile(reportFile, 'utf8'));
    assert.deepEqual(report.attempts.map(({ status }) => status), [200, 200, 200]);
    assert.deepEqual(report.checks, JSON.parse(await readFile(checks, 'utf8')));
    const expectedBalance = mode === 'buggy' ? 750000 : 250000;
    const expectedCount = mode === 'buggy' ? 3 : 1;
    assert.equal(writes, expectedCount);
    assert.deepEqual(report.invariants.map(({ actual, passed }) => [actual, passed]), [
      [expectedBalance, mode === 'fixed'], [expectedCount, mode === 'fixed'],
    ]);
    const ledger = await fetch(origin + '/ledger/cust_demo_1');
    assert.equal(ledger.status, 200);
    assert.deepEqual(await ledger.json(), { balance_paise: expectedBalance, credited_count: expectedCount });

    if (mode === 'buggy') {
      const repro = join(work, 'repro');
      await exec(process.execPath, [cli, 'export', '--cassette', cassette, '--report', reportFile, '--out-dir', repro],
        execOptions);
      assert.deepEqual((await readdir(repro)).sort(), ['repro.md', 'repro.sh', 'repro.test.mjs']);
      for (const file of ['repro.md', 'repro.sh', 'repro.test.mjs']) {
        const source = await readFile(join(repro, file), 'utf8');
        assert.match(source, /\/balance_paise/);
        assert.match(source, /\/credited_count/);
        assert.ok(!source.includes(secret));
      }
    }
  });
}

test('payment receiver rejects invalid HMACs and oversized bodies without crediting the ledger',
  { timeout: 5_000 }, async (t) => {
    const { origin } = await receiver(t);
    const health = await fetch(origin + '/health');
    assert.equal(health.status, 200);
    assert.deepEqual(await health.json(), { status: 'ok' });

    const [event] = (await loadCassette(cassette)).events;
    const invalid = await fetch(origin + event.path, {
      method: 'POST',
      headers: { 'content-type': 'application/json',
        'stripe-signature': 't=' + Math.floor(Date.now() / 1000) + ',v1=' + '0'.repeat(64) },
      body: event.rawBodyUtf8,
    });
    assert.equal(invalid.status, 401);
    assert.deepEqual(await invalid.json(), { error: 'Invalid signature' });

    const oversized = await fetch(origin + event.path, { method: 'POST', body: ' '.repeat(1024 * 1024 + 1) });
    assert.equal(oversized.status, 413);
    assert.deepEqual(await oversized.json(), { error: 'Request body exceeds 1 MiB' });

    const ledger = await fetch(origin + '/ledger/cust_demo_1');
    assert.deepEqual(await ledger.json(), { balance_paise: 0, credited_count: 0 });
  });
