import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { runReplay } from '../core/chaos/replay.ts';
import type { Cassette, ReplayPlan } from '../core/chaos/replay.ts';
import { diffContract } from '../core/diff/contract.ts';
import { exportRepro } from '../core/export/repro.ts';
import { probeInvariant } from '../core/invariant/probe.ts';
import type { InvariantCheck, Json } from '../core/invariant/probe.ts';
import { createHmacSigner } from '../core/signing/hmac.ts';
import type { SignerConfig } from '../core/signing/hmac.ts';
import { RECEIVER_HOST, receiverOrigin, requireDirectTransport, validateSandboxTarget } from './ssrf.ts';

const PAYMENT_PATH = '/webhooks/payment';
const ORDER_PATH = '/webhooks/order';
const STALE_PATH = '/webhooks/payment/skewed-clock';
const STATE_PATH = '/state';
const TOLERANCE_SECONDS = 300;
const SKEW_SECONDS = 600;
const REQUEST_TIMEOUT_MS = 2_000;

export const scenarios = {
  'duplicate-delivery': { targetId: 'payment', title: 'Duplicate Delivery Idempotency', mode: 'concurrent' },
  'out-of-order': { targetId: 'order', title: 'Out-of-Order Delivery', mode: 'scheduled' },
  'signature-timestamp': { targetId: 'payment', title: 'Signature & Timestamp Skew Check', mode: 'sequential' },
} as const;

type ScenarioId = keyof typeof scenarios;
type RunInput = {
  scenario: ScenarioId;
  receiver: 'buggy' | 'fixed';
  mode: ReplayPlan['mode'];
  seed: number;
  concurrency: number;
  deliveries: number;
};

function boundedInteger(value: unknown, min: number, max: number, field: string): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw new TypeError(`${field} must be an integer between ${min} and ${max}`);
  }
  return value;
}

function readFields(value: unknown, fields: readonly string[]): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new TypeError('Expected a JSON object');
  if (Object.keys(value).some((field) => !fields.includes(field))) throw new TypeError('Unknown run field');
  return value as Record<string, unknown>;
}

export function parseRunInput(value: unknown): RunInput {
  const { scenario, targetId, receiver, mode, seed = 42, concurrency, deliveries } = readFields(value,
    ['scenario', 'targetId', 'receiver', 'mode', 'seed', 'concurrency', 'deliveries']);
  if (typeof scenario !== 'string' || !Object.hasOwn(scenarios, scenario)) throw new TypeError('Unknown scenario');
  const id = scenario as ScenarioId;
  const fixture = scenarios[id];
  if (targetId !== undefined && validateSandboxTarget(targetId) !== fixture.targetId) {
    throw new TypeError('Bundled target does not match the scenario');
  }
  if (receiver !== 'buggy' && receiver !== 'fixed') throw new TypeError('receiver must be buggy or fixed');
  const replayMode = mode === undefined ? fixture.mode : mode;
  if (replayMode !== 'sequential' && replayMode !== 'concurrent' && replayMode !== 'scheduled') {
    throw new TypeError('Unknown replay mode');
  }
  if (id === 'out-of-order' && replayMode !== 'scheduled') throw new TypeError('Out-of-order requires scheduled mode');
  const maxConcurrency = id === 'out-of-order' || replayMode === 'sequential' ? 1 : 3;
  const defaultConcurrency = replayMode === 'concurrent' ? 3 : 1;
  const duplicate = id === 'duplicate-delivery';
  return {
    scenario: id, receiver, mode: replayMode, seed: boundedInteger(seed, 0, 0xffff_ffff, 'seed'),
    concurrency: boundedInteger(concurrency === undefined ? defaultConcurrency : concurrency, 1,
      maxConcurrency, 'concurrency'),
    deliveries: boundedInteger(deliveries === undefined ? (duplicate ? 3 : 2) : deliveries,
      2, duplicate ? 10 : 2, 'deliveries'),
  };
}

export function parseCompareInput(value: unknown): RunInput {
  const { scenario, deliveryMode } = readFields(value, ['scenario', 'deliveryMode']);
  return parseRunInput({ scenario, mode: deliveryMode, receiver: 'buggy' });
}

export function runRequestCost(input: RunInput): number {
  return input.deliveries + (input.scenario === 'duplicate-delivery' ? 2 : 1);
}

function event(eventId: string, path: string, rawBodyUtf8: string): Cassette['events'][number] {
  return { eventId, path, method: 'POST', headers: { 'content-type': 'application/json' }, rawBodyUtf8 };
}

const orderUpdate = {
  newer: { version: 2, status: 'shipped' },
  older: { version: 1, status: 'pending' },
};
const skewRejection = { accepted: false, reason: 'Signature or timestamp rejected' };
const checkProbe = { kind: 'http', path: STATE_PATH } as const;

function makePlan(input: RunInput, signer: SignerConfig): { plan: ReplayPlan; check: InvariantCheck } {
  const paymentBody = '{\n  "note": "Crédit", "amountPaise": 500000\n}';
  let events: Cassette['events'];
  let check: InvariantCheck;
  switch (input.scenario) {
    case 'duplicate-delivery':
      events = [event('payment-1', PAYMENT_PATH, paymentBody)];
      check = { probe: checkProbe, pointer: '/balancePaise', compare: 'delta', expected: 500_000 };
      break;
    case 'out-of-order':
      events = [event('order-v2', ORDER_PATH, JSON.stringify(orderUpdate.newer)),
        event('order-v1', ORDER_PATH, JSON.stringify(orderUpdate.older))];
      check = { probe: checkProbe, pointer: '/status', compare: 'value', expected: 'shipped' };
      break;
    case 'signature-timestamp':
      // The fixture route advances the receiver's clock while replay signs normally.
      // The exported repro can exercise the same skew with runtime signing keys.
      events = [event('fresh-payment', PAYMENT_PATH, paymentBody), event('stale-payment', STALE_PATH, paymentBody)];
      check = { probe: checkProbe, pointer: '/acceptedEvents', compare: 'value', expected: 1 };
      break;
  }
  const common = {
    cassette: { version: 1 as const, redact: { headers: [], jsonPointers: [] }, events },
    deliveries: Array.from({ length: input.deliveries }, (_, sequence) => ({ sequence, eventIndex: events.length === 1 ? 0 : sequence })),
    signer,
  };
  const { mode, concurrency, seed } = input;
  if (mode === 'scheduled') return { plan: { ...common, mode, concurrency, seed, maxDelayMs: 60 }, check };
  if (mode === 'concurrent') return { plan: { ...common, mode, concurrency }, check };
  return { plan: { ...common, mode }, check };
}

export async function runScenario(input: RunInput, signal: AbortSignal) {
  requireDirectTransport();
  signal.throwIfAborted();
  const secret = 'whsec_' + randomBytes(32).toString('base64');
  const signer: SignerConfig = { provider: 'standard-webhooks', secretRefs: ['SANDBOX_SIGNING_KEY'],
    toleranceSeconds: TOLERANCE_SECONDS };
  const nowSeconds = () => Math.floor(Date.now() / 1_000);
  const resolveSecret = (ref: string) => ref === signer.secretRefs[0] ? secret : undefined;
  const verify = createHmacSigner(signer, { resolveSecret, nowSeconds });
  const fixed = input.receiver === 'fixed';
  const verifySkewed = createHmacSigner({ ...signer, toleranceSeconds: fixed ? TOLERANCE_SECONDS : 900 }, {
    resolveSecret, nowSeconds: () => nowSeconds() + SKEW_SECONDS,
  });
  const { plan, check } = makePlan(input, signer);
  const paths = new Set(plan.cassette.events.map(({ path }) => path));
  const seen = new Set<string>();
  const state = { balancePaise: 0, version: 0, status: 'created', acceptedEvents: 0 };
  const receiver = createServer(async (request, response) => {
    try {
      if (request.method === 'GET' && request.url === STATE_PATH) {
        response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(state));
        return;
      }
      if (request.method !== 'POST' || !request.url || !paths.has(request.url)) {
        response.writeHead(404).end();
        return;
      }
      const chunks: Buffer[] = [];
      let size = 0;
      for await (const chunk of request.iterator({ destroyOnReturn: false }) as AsyncIterable<Buffer>) {
        size += chunk.length;
        if (size > 1024) {
          response.writeHead(413, { connection: 'close' }).end();
          return;
        }
        chunks.push(chunk);
      }
      const bytes = Buffer.concat(chunks, size);
      const verifier = request.url === STALE_PATH ? verifySkewed : verify;
      if (!verifier.verify(bytes, request.headers)) {
        response.writeHead(401, { 'content-type': 'application/json' }).end(JSON.stringify(skewRejection));
        return;
      }
      const payload = JSON.parse(bytes.toString('utf8'));
      if (input.scenario === 'signature-timestamp') {
        state.acceptedEvents++;
        response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ accepted: true }));
        return;
      }
      if (input.scenario === 'duplicate-delivery') {
        const id = request.headers['webhook-id'] as string;
        if (!fixed || !seen.has(id)) state.balancePaise += payload.amountPaise;
        seen.add(id);
      } else if (!fixed || payload.version > state.version) {
        state.version = payload.version;
        state.status = payload.status;
      }
      response.writeHead(204).end();
    } catch {
      response.writeHead(400).end();
    }
  });

  receiver.listen(0, RECEIVER_HOST);
  await once(receiver, 'listening');
  try {
    const options = { baseUrl: receiverOrigin(receiver), signal, timeoutMs: REQUEST_TIMEOUT_MS };
    const replay = await runReplay(plan, { ...options, resolveSecret, nowSeconds,
      invariants: check.compare === 'delta' ? [check] : [] });
    if (check.compare === 'value') replay.invariants.push(await probeInvariant(check, options));
    const stale = input.scenario === 'signature-timestamp' ? replay.attempts.find(({ sequence }) => sequence === 1) : undefined;
    const contractDiff = stale ? diffContract(skewRejection,
      stale.responseBody ? JSON.parse(stale.responseBody) as Json : null,
      { status: { expected: 401, actual: stale.status } }) : null;
    const repro = exportRepro(plan, replay, [check], REQUEST_TIMEOUT_MS);
    return {
      scenario: input.scenario, targetId: scenarios[input.scenario].targetId, receiver: input.receiver,
      mode: input.mode, seed: input.mode === 'scheduled' ? input.seed : null,
      attempts: replay.attempts.map(({ responseBody: _body, ...attempt }) => attempt),
      invariants: replay.invariants, contractDiff, repro,
    };
  } finally {
    const closed = new Promise<void>((resolve) => receiver.close(() => resolve()));
    receiver.closeAllConnections();
    await closed;
  }
}
