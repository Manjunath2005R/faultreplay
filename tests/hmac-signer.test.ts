import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { runReplay } from '../src/core/chaos/replay.ts';
import type { ReplayPlan } from '../src/core/chaos/replay.ts';
import { createHmacSigner } from '../src/core/signing/hmac.ts';
import type { SignerConfig } from '../src/core/signing/hmac.ts';

const timestamp = 1_730_000_000;
const body = Buffer.from('{  "total": "\u20b942",\n "ok": true }\n', 'utf8');
const standardSignature = 'v1,CzjvgJNk6l8YQ2duaYS3DL6oTjmMdbrN45HqeLLnr5A=';
const stripeSignature = 't=1730000000,v1=555367a79877f6278a63a7ff4e3618c87865ca8b6c3e7301313eadc667b1775f';
const secrets: Readonly<Record<string, string>> = {
  standard: 'whsec_Zmlyc3QtdGVzdC1rZXk=',
  standardOld: 'whsec_c2Vjb25kLXRlc3Qta2V5',
  stripe: 'whsec_test_literal',
  stripeOld: 'whsec_old_stripe_test_key',
  generic: 'generic-test-key',
  genericOld: 'old-generic-test-key',
};
const resolveSecret = (ref: string) => Object.hasOwn(secrets, ref) ? secrets[ref] : undefined;
const nowSeconds = () => timestamp;
const config = (provider: SignerConfig['provider'], ...refs: [string, ...string[]]): SignerConfig => ({
  provider, secretRefs: refs, toleranceSeconds: 30,
});
const runtime = { resolveSecret, nowSeconds };
const identity = { webhookId: 'evt_rupee' };

test('replay replaces mixed-case signing headers and sends the exact signed bytes', { timeout: 5_000 }, async (t) => {
  const received: { body: Buffer; headers: string[]; signature?: string | string[]; timestamp?: string | string[] }[] = [];
  const server = createServer(async (request, response) => {
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(chunk);
    received.push({
      body: Buffer.concat(chunks), headers: request.rawHeaders,
      signature: request.headers['webhook-signature'], timestamp: request.headers['webhook-timestamp'],
    });
    const valid = request.headers['webhook-signature'] === standardSignature &&
      request.headers['webhook-timestamp'] === String(timestamp) &&
      request.headers['webhook-id'] === 'evt_rupee' &&
      received.at(-1)?.body.equals(body);
    response.writeHead(valid ? 204 : 401).end();
  }).listen(0, '127.0.0.1');
  t.after(() => {
    const closed = new Promise<void>((resolve) => server.close(() => resolve()));
    server.closeAllConnections();
    return closed;
  });
  await once(server, 'listening');
  const address = server.address();
  assert.ok(address && typeof address !== 'string');

  const headers = Object.freeze({
    'WebHook-ID': 'stale-id',
    'WEBHOOK-Timestamp': '1',
    'Webhook-Signature': 'v1,stale',
    'webhook-signature': 'v1,other-stale',
    'Stripe-Signature': 't=1,v1=stale',
    'X-Hub-Signature': 'sha1=stale',
    'Content-Type': 'application/json',
  });
  const event = Object.freeze({
    eventId: 'evt_rupee', method: 'POST' as const, path: '/webhook', headers, rawBodyUtf8: body.toString('utf8'),
  });
  const plan: ReplayPlan = {
    mode: 'sequential',
    cassette: { version: 1, redact: { headers: [], jsonPointers: [] }, events: [event] },
    deliveries: [{ eventIndex: 0, sequence: 0 }, { eventIndex: 0, sequence: 1 }],
    signer: { provider: 'standard-webhooks', secretRefs: ['standard'], toleranceSeconds: 30 },
  };
  const result = await runReplay(plan, {
    baseUrl: `http://127.0.0.1:${address.port}`, resolveSecret, nowSeconds, signal: t.signal,
  });

  assert.deepEqual(result.attempts.map(({ status, failureReason }) => [status, failureReason]), [[204, null], [204, null]]);
  assert.equal(received.length, 2);
  for (const request of received) {
    assert.deepEqual(request.body, body);
    const names = request.headers.filter((_, index) => index % 2 === 0).map((name) => name.toLowerCase());
    assert.deepEqual(names.filter((name) => name.startsWith('webhook-')).sort(), [
      'webhook-id', 'webhook-signature', 'webhook-timestamp',
    ]);
    assert.equal(names.includes('stripe-signature'), false);
    assert.equal(names.includes('x-hub-signature'), false);
    assert.equal(names.includes('content-type'), true);
  }
  assert.equal(event.headers['Webhook-Signature'], 'v1,stale');
  assert.equal(event.rawBodyUtf8, body.toString('utf8'));
  for (const value of [secrets.standard, 'first-test-key', standardSignature, 'standard']) {
    assert.ok(!JSON.stringify(result).includes(value));
  }

  const stale = await runReplay({ ...plan, deliveries: plan.deliveries.slice(0, 1) }, {
    baseUrl: `http://127.0.0.1:${address.port}`, resolveSecret, nowSeconds, signal: t.signal,
    signingTimestampSeconds: timestamp - 31,
  });
  assert.equal(stale.attempts[0].status, 401);
  assert.equal(received.at(-1)?.timestamp, '1729999969');
  assert.equal(received.at(-1)?.signature, 'v1,muXIc2teLz15ebvKe+isIwxVDw6H8UQOl7UC4Tc82mg=');
});

test('matches the upstream Standard Webhooks signing vector and Stripe fixture', () => {
  // https://github.com/standard-webhooks/standard-webhooks/blob/main/libraries/php/tests/WebhookTest.php
  const standard = createHmacSigner(config('standard-webhooks', 'fixture'), {
    resolveSecret: () => 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw',
    nowSeconds: () => 1_614_265_330,
  });
  const standardBody = Buffer.from('{"test": 2432232314}');
  const standardHeaders = {
    'webhook-id': 'msg_p5jXN8AQM9LWM0D4loKWxJek',
    'webhook-timestamp': '1614265330',
    'webhook-signature': 'v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=',
  };
  assert.deepEqual(standard.sign(standardBody, { webhookId: standardHeaders['webhook-id'] }), standardHeaders);
  assert.equal(standard.verify(standardBody, standardHeaders), true);

  // https://github.com/stripe/stripe-java/blob/master/src/test/java/com/stripe/net/WebhookTest.java
  // The Stripe fixture uses the test clock above and an independently calculated digest.
  const stripe = createHmacSigner(config('stripe', 'fixture'), { resolveSecret: () => 'whsec_test_secret', nowSeconds });
  const stripeBody = Buffer.from('{\n "id": "evt_test_webhook",\n "object": "event"\n}');
  const stripeHeaders = {
    'stripe-signature': 't=1730000000,v1=5a8356b50765764cb44ce4ec15a9a5e23520baecb4edcb4b4618fb75293f9aa8',
  };
  assert.deepEqual(stripe.sign(stripeBody), stripeHeaders);
  assert.equal(stripe.verify(stripeBody, stripeHeaders), true);
});

// The expected digests were calculated independently with Python's hmac module.
const vectors = [
  {
    signer: config('standard-webhooks', 'standard'), header: 'webhook-signature',
    headers: { 'webhook-id': 'evt_rupee', 'webhook-timestamp': '1730000000', 'webhook-signature': standardSignature },
    short: 'v1,YQ==', malformed: standardSignature + '=', version: 'v1a,',
  },
  {
    signer: config('stripe', 'stripe'), header: 'stripe-signature',
    headers: { 'stripe-signature': stripeSignature },
    short: 't=1730000000,v1=ab', malformed: stripeSignature + 'zz', version: 'v0=',
  },
  {
    signer: config('hmac-sha256', 'generic'), header: 'x-webhook-signature',
    headers: {
      'x-webhook-timestamp': '1730000000',
      'x-webhook-signature': '2275bd86a909c86004ba5aee94645c347bb96846d691b823e2edf4df038fc0fc',
    },
    short: 'ab', malformed: '2275bd86a909c86004ba5aee94645c347bb96846d691b823e2edf4df038fc0fczz',
  },
] as const;

for (const vector of vectors) {
  const { provider } = vector.signer;
  test(`${provider} matches a raw UTF-8 known-answer vector and rejects tampering`, () => {
    const signer = createHmacSigner(vector.signer, runtime);
    const bytes = Uint8Array.from(body);
    assert.deepEqual(signer.sign(bytes, identity), vector.headers);
    assert.equal(signer.verify(bytes, vector.headers), true);
    const tampered = Buffer.from(body);
    tampered[tampered.indexOf(0x34)] = 0x35;
    assert.equal(signer.verify(tampered, vector.headers), false);
    assert.equal(signer.verify(Buffer.from(body.toString().replace('  ', ' ')), vector.headers), false);
    assert.equal(signer.verify(bytes, { ...vector.headers, [vector.header]: vector.short }), false);
    assert.equal(signer.verify(bytes, { ...vector.headers, [vector.header]: vector.malformed }), false);
    assert.equal(signer.verify(bytes, {}), false);
    assert.equal(signer.verify(bytes, { ...vector.headers, [vector.header.toUpperCase()]: vector.short }), false);
  });

  test(`${provider} accepts inclusive skew and lets signing override the clock`, () => {
    const signer = createHmacSigner(vector.signer, runtime);
    for (const [skew, valid] of [[-30, true], [30, true], [-31, false], [31, false]] as const) {
      const headers = signer.sign(body, { ...identity, timestampSeconds: timestamp + skew });
      assert.match(Object.values(headers).join(' '), new RegExp(String(timestamp + skew)));
      assert.equal(signer.verify(body, headers), valid);
    }
    assert.throws(() => signer.sign(body, { ...identity, timestampSeconds: NaN }), /timestamp/i);
    assert.throws(() => signer.sign(body, { ...identity, timestampSeconds: 1.5 }), /timestamp/i);
    assert.throws(() => signer.sign(body, { ...identity, timestampSeconds: -1 }), /timestamp/i);
  });
}

test('key rotation accepts the secondary key and ignores unsupported signature versions', () => {
  for (const [provider, primary, secondary, header, delimiter, preamble, version] of [
    ['standard-webhooks', 'standard', 'standardOld', 'webhook-signature', ' ', '', 'v1,'],
    ['stripe', 'stripe', 'stripeOld', 'stripe-signature', ',', 't=1730000000,', 'v1='],
    ['hmac-sha256', 'generic', 'genericOld', 'x-webhook-signature', ',', '', ''],
  ] as const) {
    const sender = createHmacSigner(config(provider, primary, secondary), runtime);
    const receiver = createHmacSigner(config(provider, secondary), runtime);
    const headers = sender.sign(body, identity);
    const signatures = headers[header].slice(preamble.length).split(delimiter);
    assert.equal(signatures.length, 2);
    assert.notEqual(signatures[0], signatures[1]);
    assert.equal(receiver.verify(body, headers), true);
    assert.equal(receiver.verify(body, { ...headers, [header]: preamble + signatures[0] }), false);

    if (provider !== 'hmac-sha256') {
      const unknown = (provider === 'stripe' ? 'v0=' : 'v1a,') + signatures[1].slice(version.length);
      assert.equal(receiver.verify(body, { ...headers, [header]: preamble + unknown }), false);
      assert.equal(receiver.verify(body, {
        ...headers, [header]: preamble + [unknown, version + 'broken', signatures[1]].join(delimiter),
      }), true);
    }
  }
});

test('generic signing supports custom headers, a byte template, and a body-only signature', () => {
  const custom = createHmacSigner({
    ...config('hmac-sha256', 'generic'),
    provider: 'hmac-sha256',
    headerName: 'X-Custom-Signature',
    prefix: 'sha256=',
    encoding: 'base64',
    timestampHeader: 'X-Custom-Time',
    template: 't={timestamp}&body={body}!',
  }, runtime);
  const headers = {
    'X-Custom-Signature': 'sha256=k5vlRpm3ivCtb4a1pnHO6w5WOPuCycX4rcE91yf4m+U=',
    'X-Custom-Time': '1730000000',
  };
  assert.deepEqual(custom.sign(body), {
    'x-custom-signature': headers['X-Custom-Signature'], 'x-custom-time': headers['X-Custom-Time'],
  });
  assert.equal(custom.verify(body, headers), true);
  assert.equal(custom.verify(body, { 'X-Custom-Signature': headers['X-Custom-Signature'] }), false);
  assert.equal(custom.verify(body, { ...headers, 'X-Custom-Time': '1730000001' }), false);

  const bodyOnly = createHmacSigner({
    ...config('hmac-sha256', 'generic'),
    provider: 'hmac-sha256',
    headerName: 'x-hub-signature-256',
    prefix: 'sha256=',
    timestampHeader: null,
  }, { resolveSecret, nowSeconds: () => NaN });
  const bodyOnlyHeaders = {
    'x-hub-signature-256': 'sha256=54da37d9af4adc0744afd63cf519c4d30ad7903c42f44ee93d67d37df93af49b',
  };
  assert.deepEqual(bodyOnly.sign(body), bodyOnlyHeaders);
  assert.equal(bodyOnly.verify(body, bodyOnlyHeaders), true);
});

test('verification rejects invalid or ambiguous signing metadata', () => {
  const standard = createHmacSigner(config('standard-webhooks', 'standard'), runtime);
  const standardHeaders = vectors[0].headers;
  for (const invalid of ['', '01730000000', '1730000000.0', '1730000000x', '9007199254740992']) {
    assert.equal(standard.verify(body, { ...standardHeaders, 'webhook-timestamp': invalid }), false);
  }
  assert.equal(standard.verify(body, { ...standardHeaders, 'webhook-id': 'evt.rupee' }), false);
  assert.equal(standard.verify(body, {
    'webhook-signature': standardSignature, 'webhook-timestamp': String(timestamp),
  }), false);
  assert.throws(() => standard.sign(body, { webhookId: 'evt.rupee' }), /webhook ID/i);

  const stripe = createHmacSigner(config('stripe', 'stripe'), runtime);
  assert.equal(stripe.verify(body, { 'stripe-signature': `t=1730000000,${stripeSignature}` }), false);
  assert.equal(stripe.verify(body, { 'stripe-signature': stripeSignature.split(',')[1] }), false);
  assert.throws(() => createHmacSigner(config('stripe', 'stripe'), {
    ...runtime, nowSeconds: () => NaN,
  }).verify(body, vectors[1].headers), /timestamp/i);
});

test('invalid signing configuration and resolver failures hide secret values', () => {
  const sensitive = 'whsec_this-secret-must-stay-private';
  const standard = config('standard-webhooks', 'standard');
  const generic = config('hmac-sha256', 'generic');
  const sanitized = (error: unknown) => error instanceof Error &&
    !String(error.stack).includes(sensitive) && error.cause === undefined;
  for (const bad of [
    { ...standard, provider: sensitive },
    { ...standard, secretRefs: [] },
    { ...standard, secretRefs: [''] },
    { ...standard, secretRefs: ['standard', 'standard'] },
    { ...standard, secretRefs: [sensitive] },
    { ...standard, toleranceSeconds: -1 },
    { ...standard, toleranceSeconds: 0.5 },
    { ...standard, toleranceSeconds: NaN },
    { ...standard, unexpected: sensitive },
    { ...generic, headerName: null },
    { ...generic, headerName: `bad header ${sensitive}` },
    { ...generic, timestampHeader: 'bad\r\nname' },
    { ...generic, timestampHeader: 'X-Webhook-Signature' },
    { ...generic, prefix: 'sha256=,' },
    { ...generic, encoding: sensitive },
    { ...generic, template: '{body}' },
    { ...generic, template: '{timestamp}{body}' },
    { ...generic, timestampHeader: null, template: '{timestamp}.{body}' },
  ]) {
    assert.throws(() => createHmacSigner(bad as SignerConfig, runtime), sanitized);
  }
  for (const value of ['', 'whsec_', sensitive, 'whsec_YR==', 'YQ==']) {
    assert.throws(() => createHmacSigner(standard, { resolveSecret: () => value }), sanitized);
  }
  assert.throws(() => createHmacSigner(config('stripe', 'stripe'), { resolveSecret: () => '' }), sanitized);
  assert.throws(() => createHmacSigner(standard, {
    resolveSecret: () => { throw new Error(sensitive); },
  }), sanitized);
});
