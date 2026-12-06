import { HTTP_RESPONSE_LIMIT } from '../http/response.ts';

// These templates run on plain Node.js without a FaultReplay checkout. The test
// and shell variants share the same scheduling, signing, and invariant checks.
const fetchDelivery = `async function send(url, headers, body) {
  const response = await fetch(url, {
    method: 'POST', headers, body, redirect: 'manual', signal: AbortSignal.timeout(data.timeoutMs),
  });
  if (response.body) {
    for await (const chunk of response.body) { /* Drain before the attempt settles. */ }
  }
  return response.status;
}`;

const curlDelivery = `function send(url, headers, body) {
  return new Promise((resolve, reject) => {
    const args = ['--disable', '--globoff', '--silent', '--noproxy', '*',
      '--data-binary', '@-', '--max-time', String(data.timeoutMs / 1000),
      '--write-out', '%{http_code}', '--url', url.href];
    for (const [name, value] of Object.entries(headers)) {
      args.push('--header', value === '' ? name + ';' : name + ': ' + value);
    }
    if (!Object.hasOwn(headers, 'content-type')) args.push('--header', 'content-type:');
    const env = { ...process.env };
    for (const ref of data.signer?.secretRefs ?? []) delete env[ref];
    const child = spawn('curl', args, { env, stdio: ['pipe', 'pipe', 'ignore'] });
    let status = '';
    child.stdout.setEncoding('latin1');
    child.stdout.on('data', (chunk) => { status = (status + chunk).slice(-3); });
    child.stdin.on('error', () => {});
    child.on('error', () => reject(new Error('Unable to start cURL')));
    child.on('close', (code) => resolve(code === 0 ? Number(status) : null));
    child.stdin.end(body);
  });
}`;

// Keep the standalone reader in sync with ../http/response.ts.
const responseReader = `const HTTP_RESPONSE_LIMIT = ${HTTP_RESPONSE_LIMIT};

async function readBoundedResponse(response, limit = HTTP_RESPONSE_LIMIT) {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  const parts = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) {
        void reader.cancel().catch(() => {});
        throw new Error('HTTP response exceeded the size limit');
      }
      parts.push(decoder.decode(value, { stream: true }));
    }
    parts.push(decoder.decode());
    return parts.join('');
  } finally {
    reader.releaseLock();
  }
}`;

const runtime = String.raw`
function signingHeaders(signer, keys, body, id) {
  if (!signer) return {};
  const time = String(Math.floor(Date.now() / 1000));
  const standard = signer.provider === 'standard-webhooks';
  if (standard && (!/^[\x21-\x7e]+$/.test(id) || /[.,]/.test(id))) {
    throw new Error('Invalid Standard Webhooks event ID');
  }
  const generic = signer.provider === 'hmac-sha256';
  const timestampHeader = signer.timestampHeader === undefined ? 'x-webhook-timestamp' : signer.timestampHeader;
  const template = generic ? signer.template ?? (timestampHeader ? '{timestamp}.{body}' : '{body}') :
    '{timestamp}.{body}';
  const [before, after] = template.split('{body}');
  const prefix = (standard ? id + '.' : '') + before.replace('{timestamp}', time);
  const suffix = after.replace('{timestamp}', time);
  const encoding = standard ? 'base64' : signer.encoding ?? 'hex';
  const signatures = keys.map((key) => createHmac('sha256', key)
    .update(prefix).update(body).update(suffix).digest(encoding));
  if (standard) {
    return { 'webhook-id': id, 'webhook-timestamp': time,
      'webhook-signature': signatures.map((signature) => 'v1,' + signature).join(' ') };
  }
  if (!generic) {
    return { 'stripe-signature': ['t=' + time, ...signatures.map((signature) => 'v1=' + signature)].join(',') };
  }
  const headers = { [(signer.headerName ?? 'x-webhook-signature').toLowerCase()]:
    signatures.map((signature) => (signer.prefix ?? '') + signature).join(',') };
  if (timestampHeader !== null) headers[timestampHeader.toLowerCase()] = time;
  return headers;
}

function loadKeys(signer) {
  return (signer?.secretRefs ?? []).map((name) => {
    const secret = process.env[name];
    if (!secret?.trim()) throw new Error('Set runtime signing key ' + name);
    if (signer.provider !== 'standard-webhooks') return Buffer.from(secret, 'utf8');
    const encoded = secret.slice(6);
    const key = Buffer.from(encoded, 'base64');
    const canonical = key.toString('base64');
    assert(secret.startsWith('whsec_') && key.length > 0 &&
      (encoded === canonical || encoded === canonical.replace(/=+$/, '')), 'Invalid runtime key ' + name);
    return key;
  });
}

function target() {
  const value = process.env.FAULTREPLAY_TARGET;
  let url;
  if (value && !/[\x00-\x20\x7f]/.test(value)) {
    try { url = new URL(value); } catch { /* Use the generic error below. */ }
  }
  assert(url && (url.protocol === 'http:' || url.protocol === 'https:') &&
    !url.username && !url.password && url.href === url.origin + '/', 'Set FAULTREPLAY_TARGET to an HTTP(S) origin');
  return url;
}

async function readState(base, { path, pointer }, index) {
  try {
    const response = await fetch(new URL(path, base), {
      redirect: 'manual', signal: AbortSignal.timeout(data.timeoutMs),
    });
    if (!response.ok) {
      await response.body?.cancel();
      assert.fail('Unexpected state response status');
    }
    const body = await readBoundedResponse(response);
    let value = JSON.parse(body);
    for (const token of pointer === '' ? [] : pointer.slice(1).split('/')) {
      const key = token.replaceAll('~1', '/').replaceAll('~0', '~');
      assert(value !== null && typeof value === 'object' && Object.hasOwn(value, key));
      assert(!Array.isArray(value) || /^(0|[1-9][0-9]*)$/.test(key));
      value = value[key];
    }
    return { value };
  } catch {
    return { error: 'State probe ' + (index + 1) + ' failed' };
  }
}

function deadlines({ mode, seed, maxDelayMs, deliveries }) {
  let offset = 0;
  return deliveries.map(() => {
    if (mode === 'scheduled') {
      // Mulberry32 matches the replay engine. Accumulate gaps in sequence order.
      seed = (seed + 0x6d2b79f5) >>> 0;
      let value = Math.imul(seed ^ (seed >>> 15), seed | 1);
      value ^= value + Math.imul(value ^ (value >>> 7), value | 61);
      const random = ((value ^ (value >>> 14)) >>> 0) / 0x1_0000_0000;
      offset += Math.floor(random * (maxDelayMs + 1));
    }
    return offset;
  });
}

async function reproduce() {
  const base = target();
  const keys = loadKeys(data.signer);
  const before = await Promise.all(data.assertions.map((check) =>
    check.compare === 'delta' ? readState(base, check, check.index) : undefined));
  const expected = new Map(data.attempts.map(({ sequence, status }) => [sequence, status]));
  const active = new Set();
  const observed = [];
  const schedule = deadlines(data.scenario);
  const start = performance.now();
  for (const { eventIndex, sequence } of data.scenario.deliveries) {
    if (active.size === data.scenario.concurrency) await Promise.race(active);
    const wait = schedule[sequence] - (performance.now() - start);
    if (wait > 0) await sleep(Math.ceil(wait));
    const event = data.cassette.events[eventIndex];
    const body = Buffer.from(event.rawBodyUtf8, 'utf8');
    const headers = { ...event.headers, ...signingHeaders(data.signer, keys, body, event.eventId) };
    const pending = Promise.resolve().then(() => send(new URL(event.path, base), headers, body))
      .then((status) => { observed[sequence] = status; }, () => { observed[sequence] = null; })
      .finally(() => active.delete(pending));
    active.add(pending);
  }
  await Promise.all(active);
  if (data.incompleteInvariant) throw new Error(data.incompleteInvariant);
  const after = await Promise.all(data.assertions.map((check) => readState(base, check, check.index)));
  if (data.mode === 'reproduce-incident') {
    for (const [sequence, status] of expected) {
      assert(observed[sequence] === status, 'HTTP status differed for delivery ' + sequence);
    }
  } else {
    for (const { sequence } of data.scenario.deliveries) {
      const status = observed[sequence];
      assert(status >= 200 && status < 300,
        'Expected HTTP 2xx for delivery ' + sequence + ', received ' + (status ?? 'no response'));
    }
  }
  for (const [index, check] of data.assertions.entries()) {
    const baselineError = before[index]?.error;
    assert(!baselineError && !after[index].error, baselineError ?? after[index].error);
    let value = after[index].value;
    if (check.compare === 'delta') {
      const baseline = before[index].value;
      assert(typeof baseline === 'number' && typeof value === 'number' && Number.isFinite(value - baseline),
        'Business invariant ' + (check.index + 1) + ' requires a finite numeric delta');
      value -= baseline;
    }
    assert(isDeepStrictEqual(value, check.expected), 'Business invariant ' + (check.index + 1) + ' failed');
  }
}
`;

export function renderReproProgram(data: object, useCurl: boolean): string {
  const imports = [
    "import assert from 'node:assert/strict';",
    "import { createHmac } from 'node:crypto';",
    "import { setTimeout as sleep } from 'node:timers/promises';",
    "import { isDeepStrictEqual } from 'node:util';",
    useCurl ? "import { spawn } from 'node:child_process';" : "import test from 'node:test';",
  ];
  // Parse a JSON string instead of treating JSON object keys as JS properties.
  const input = 'const data = JSON.parse(' + JSON.stringify(JSON.stringify(data)) + ');';
  const run = useCurl ? 'await reproduce();' : "test('FaultReplay business invariant', reproduce);";
  return [...imports, '', input, '', responseReader, useCurl ? curlDelivery : fetchDelivery, runtime, run, ''].join('\n');
}
