import { once } from 'node:events';
import { createServer } from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { setTimeout as delay } from 'node:timers/promises';
import { parseArgs } from 'node:util';
import { createHmacSigner } from '../../src/core/signing/hmac.ts';

const DEMO_SECRET = 'demo_local_payment_secret'; // Local demo only.
const BODY_LIMIT = 1024 * 1024;
type Mode = 'buggy' | 'fixed';

function send(response: ServerResponse, status: number, body: object) {
  response.writeHead(status, { 'content-type': 'application/json' });
  response.end(JSON.stringify(body));
}

async function readBody(request: IncomingMessage): Promise<Buffer | undefined> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request.iterator({ destroyOnReturn: false }) as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > BODY_LIMIT) return undefined;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, size);
}

function parsePayment(body: Buffer) {
  let event: unknown;
  try {
    event = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body));
  } catch {
    return undefined;
  }
  if (typeof event !== 'object' || event === null) return undefined;
  const { type, customer_id, currency, event_id, amount_paise } = event as Record<string, unknown>;
  if (type !== 'payment.captured' || customer_id !== 'cust_demo_1' || currency !== 'INR' ||
      typeof event_id !== 'string' || !event_id.trim() ||
      typeof amount_paise !== 'number' || !Number.isSafeInteger(amount_paise) || amount_paise <= 0) {
    return undefined;
  }
  return { eventId: event_id, amountPaise: amount_paise };
}

export async function startPaymentReceiver({
  mode = 'buggy',
  port = 4100,
  secret = process.env.PAYMENT_WEBHOOK_SECRET ?? DEMO_SECRET,
  waitForLedgerWrite = () => delay(100),
}: {
  mode?: Mode;
  port?: number;
  secret?: string;
  waitForLedgerWrite?: () => Promise<void>;
} = {}) {
  const verifier = createHmacSigner({
    provider: 'stripe', toleranceSeconds: 300, secretRefs: ['PAYMENT_WEBHOOK_SECRET'],
  }, { resolveSecret: () => secret });
  const processedEventIds = new Set<string>();
  let balancePaise = 0;
  let creditedCount = 0;

  async function handle(request: IncomingMessage, response: ServerResponse) {
    if (request.method === 'GET' && request.url === '/health') {
      return send(response, 200, { status: 'ok' });
    }
    if (request.method === 'GET' && request.url === '/ledger/cust_demo_1') {
      return send(response, 200, { balance_paise: balancePaise, credited_count: creditedCount });
    }
    if (request.method !== 'POST' || request.url !== '/webhooks/payments') {
      return send(response, 404, { error: 'Not found' });
    }

    const body = await readBody(request);
    if (!body) {
      response.setHeader('connection', 'close');
      return send(response, 413, { error: 'Request body exceeds 1 MiB' });
    }
    if (!verifier.verify(body, request.headers)) return send(response, 401, { error: 'Invalid signature' });

    const payment = parsePayment(body);
    if (!payment) return send(response, 400, { error: 'Invalid payment event' });
    const { eventId, amountPaise } = payment;
    if (processedEventIds.has(eventId)) return send(response, 200, { received: true, duplicate: true });

    // Claim synchronously before the simulated write yields to another delivery.
    if (mode === 'fixed') processedEventIds.add(eventId);
    await waitForLedgerWrite();
    balancePaise += amountPaise;
    creditedCount += 1;
    if (mode === 'buggy') processedEventIds.add(eventId);
    return send(response, 200, { received: true });
  }

  const server = createServer((request, response) => {
    void handle(request, response).catch(() => {
      if (!response.destroyed) send(response, 500, { error: 'Could not process payment' });
    });
  });
  server.listen(port, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Expected a TCP listener');
  return { server, origin: 'http://127.0.0.1:' + address.port };
}

if (import.meta.main) {
  try {
    const { values } = parseArgs({ options: { mode: { type: 'string' }, port: { type: 'string' } } });
    const mode = values.mode ?? 'buggy';
    const portText = values.port ?? '4100';
    const port = Number(portText);
    if (mode !== 'buggy' && mode !== 'fixed') throw new Error('--mode must be buggy or fixed.');
    if (!/^\d+$/.test(portText) || port > 65_535) throw new Error('--port must be an integer from 0 to 65535.');
    const { origin } = await startPaymentReceiver({ mode, port });
    console.log('Payment webhook receiver (' + mode + ') listening at ' + origin);
  } catch (error) {
    console.error(error instanceof Error ? error.message : 'Could not start payment webhook receiver.');
    process.exitCode = 1;
  }
}
