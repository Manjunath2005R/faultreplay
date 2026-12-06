import { createServer, request, validateHeaderName } from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { finished } from 'node:stream/promises';
import { decodeJsonBody, isCassettePath, redactHeaders } from '../cassette/store.ts';
import type { Cassette } from '../cassette/store.ts';

export interface RecorderResponse {
  path: string;
  status: number;
  headers: Record<string, string>;
  redactedHeaders: string[];
  startTimeMs: number;
  endTimeMs: number;
}

export interface RecorderOptions {
  upstream: string | URL;
  port?: number;
  maxRequestBytes?: number;
  maxResponseBytes?: number;
  maxCapturedBytes?: number;
  maxRecordedEvents?: number;
  maxInFlightRequests?: number;
  timeoutMs?: number;
  sensitiveHeaders?: readonly string[];
  onResponse?: (response: RecorderResponse) => void;
}

export const recorderCaptureDefaults = {
  maxCapturedBytes: 10 * 1024 * 1024,
  maxRecordedEvents: 200,
  maxInFlightRequests: 16,
};

const hopByHopHeaders = [
  'connection', 'keep-alive', 'proxy-connection', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade',
];

function forwardHeaders(message: IncomingMessage): string[] {
  const connection = message.headers.connection?.split(',').map((name) => name.trim().toLowerCase()) ?? [];
  const excluded = new Set([...hopByHopHeaders, ...connection]);
  const headers: string[] = [];
  for (let i = 0; i < message.rawHeaders.length; i += 2) {
    const name = message.rawHeaders[i];
    if (!excluded.has(name.toLowerCase())) headers.push(name, message.rawHeaders[i + 1]);
  }
  return headers;
}

function recordedHeaders(raw: string[]): Record<string, string> {
  const headers = new Map<string, string>();
  for (let i = 0; i < raw.length; i += 2) {
    const name = raw[i].toLowerCase();
    const previous = headers.get(name);
    headers.set(name, previous === undefined ? raw[i + 1] : previous + ', ' + raw[i + 1]);
  }
  return Object.fromEntries(headers);
}

async function readBounded(message: IncomingMessage, limit: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of message) {
    size += chunk.length;
    if (size > limit) throw new RangeError('Body exceeds configured size limit');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, size);
}

function positiveInteger(value: number, name: string, max = Number.MAX_SAFE_INTEGER): number {
  if (!Number.isSafeInteger(value) || value <= 0 || value > max) throw new RangeError('Invalid ' + name);
  return value;
}

function rejectRequest(response: ServerResponse, status: number, reason: string): void {
  if (response.destroyed) return;
  response.writeHead(status, { 'content-type': 'text/plain; charset=utf-8', connection: 'close' }).end(reason);
}

function rejectCapacity(response: ServerResponse, status: number, error: string): void {
  response.writeHead(status, { 'content-type': 'application/json; charset=utf-8', connection: 'close' })
    .end(JSON.stringify({ error }));
}

export function createRecorder(options: RecorderOptions) {
  const upstream = new URL(options.upstream);
  if (upstream.protocol !== 'http:' || upstream.username || upstream.password ||
    upstream.pathname !== '/' || upstream.search || upstream.hash) {
    throw new TypeError('Recorder upstream must be an HTTP origin without credentials');
  }
  const port = options.port ?? 0;
  if (!Number.isInteger(port) || port < 0 || port > 65_535) throw new RangeError('Invalid recorder port');
  const requestLimit = positiveInteger(options.maxRequestBytes ?? 1024 * 1024, 'maxRequestBytes');
  const responseLimit = positiveInteger(options.maxResponseBytes ?? 1024 * 1024, 'maxResponseBytes');
  const byteLimit = positiveInteger(options.maxCapturedBytes ?? recorderCaptureDefaults.maxCapturedBytes, 'maxCapturedBytes');
  const eventLimit = positiveInteger(options.maxRecordedEvents ?? recorderCaptureDefaults.maxRecordedEvents, 'maxRecordedEvents');
  const concurrencyLimit = positiveInteger(options.maxInFlightRequests ?? recorderCaptureDefaults.maxInFlightRequests, 'maxInFlightRequests');
  const timeoutMs = positiveInteger(options.timeoutMs ?? 5_000, 'timeoutMs', 0x7fff_ffff);
  const sensitiveHeaders = [...options.sensitiveHeaders ?? []];
  sensitiveHeaders.forEach((name) => validateHeaderName(name));
  const cassette: Cassette = { version: 1, redact: { headers: [], jsonPointers: [] }, events: [] };
  const startedAt = performance.now();
  const eventIdsByWebhookId = new Map<string, string>();
  const capturedSequences: number[] = [];
  const active = new Set<Promise<void>>();
  let capturedBytes = 0;
  let reservedBytes = 0;
  let reservedEvents = 0;
  let nextEvent = 1;
  let nextAdmissionSequence = 0;

  async function handle(client: IncomingMessage, response: ServerResponse): Promise<void> {
    const target = client.url ?? '';
    const path = target.split('?', 1)[0];
    if (client.httpVersion !== '1.1' || !isCassettePath(path) || target.includes('#')) {
      return rejectRequest(response, 400, 'Expected an HTTP/1.1 origin-form request');
    }
    if (client.method !== 'POST') return rejectRequest(response, 405, 'Expected POST');
    if (client.headers['transfer-encoding'] !== undefined) {
      return rejectRequest(response, 400, 'Streaming requests are unsupported');
    }
    if (client.headers['content-encoding'] !== undefined && client.headers['content-encoding'].toLowerCase() !== 'identity') {
      return rejectRequest(response, 415, 'Compressed requests are unsupported');
    }
    const mediaType = client.headers['content-type']?.split(';', 1)[0].trim().toLowerCase();
    if (mediaType !== 'application/json' && !/^application\/[a-z0-9!#$&^_.+-]+\+json$/.test(mediaType ?? '')) {
      return rejectRequest(response, 415, 'Expected a JSON content type');
    }
    const bodyBytes = Number(client.headers['content-length'] ?? 0);
    if (bodyBytes > requestLimit) {
      return rejectRequest(response, 413, 'Request body exceeds configured size limit');
    }

    const originalHeaders = forwardHeaders(client);
    const sanitized = redactHeaders(recordedHeaders(originalHeaders), sensitiveHeaders);
    // Only a single unambiguous header value can identify a duplicate.
    const identity = client.headersDistinct['webhook-id'];
    const webhookId = identity?.length === 1 && !identity[0].includes(',') ? identity[0].trim() : '';
    // Count the retained body, path, serialized headers, and identity map key.
    const bytes = bodyBytes + Buffer.byteLength(path) + Buffer.byteLength(JSON.stringify(sanitized.headers)) +
      Buffer.byteLength(webhookId);
    if (cassette.events.length + reservedEvents >= eventLimit) {
      return rejectCapacity(response, 507, 'Recorder event limit reached');
    }
    if (bytes > byteLimit - capturedBytes - reservedBytes) {
      return rejectCapacity(response, 507, 'Recorder capture byte limit reached');
    }
    reservedEvents++;
    reservedBytes += bytes;
    const sequence = nextAdmissionSequence++;
    try {
      let body: Buffer;
      try {
        body = await readBounded(client, bodyBytes);
      } catch (error) {
        if (error instanceof RangeError) rejectRequest(response, 413, 'Request body exceeds configured size limit');
        return;
      }
      let rawBodyUtf8: string;
      try {
        rawBodyUtf8 = decodeJsonBody(body);
      } catch (error) {
        return rejectRequest(response, 400, (error as Error).message);
      }
      if (!response.destroyed) {
        await forwardAndCapture(response, target, path, body, rawBodyUtf8, originalHeaders, sanitized, webhookId, bytes, sequence);
      }
    } finally {
      reservedEvents--;
      reservedBytes -= bytes;
    }
  }

  async function forwardAndCapture(
    response: ServerResponse, target: string, path: string, body: Buffer, rawBodyUtf8: string,
    originalHeaders: string[], sanitized: ReturnType<typeof redactHeaders>, webhookId: string, bytes: number,
    sequence: number,
  ): Promise<void> {
    const startTimeMs = performance.now() - startedAt;
    const controller = new AbortController();
    const abort = () => controller.abort('client_aborted');
    const timer = setTimeout(() => controller.abort('timeout'), timeoutMs);
    response.once('close', abort);
    let connected = false;
    let upstreamStatus: number | null = null;
    let incoming: IncomingMessage;
    let responseBody: Buffer;

    function capture(upstream: NonNullable<Cassette['events'][number]['upstream']>) {
      const existingId = webhookId ? eventIdsByWebhookId.get(webhookId) : undefined;
      const eventId = existingId ?? 'event-' + nextEvent++;
      if (webhookId && existingId === undefined) eventIdsByWebhookId.set(webhookId, eventId);
      // Insert completed events in admission order without waiting for gaps to fill.
      const index = capturedSequences.findLastIndex((captured) => captured < sequence) + 1;
      capturedSequences.splice(index, 0, sequence);
      cassette.events.splice(index, 0, { eventId, method: 'POST', path, headers: sanitized.headers, rawBodyUtf8, upstream });
      capturedBytes += bytes;
      cassette.redact.headers = [...new Set([...cassette.redact.headers, ...sanitized.redacted])].sort();
    }

    try {
      const headers: string[] = [];
      for (let i = 0; i < originalHeaders.length; i += 2) {
        if (originalHeaders[i].toLowerCase() !== 'expect') headers.push(originalHeaders[i], originalHeaders[i + 1]);
      }
      if (!Object.hasOwn(recordedHeaders(headers), 'content-length')) headers.push('Content-Length', String(body.length));
      incoming = await new Promise<IncomingMessage>((resolve, reject) => {
        const outbound = request(upstream, {
          method: 'POST', path: target, headers, agent: false, signal: controller.signal,
        }, resolve);
        outbound.once('socket', (socket) => {
          if (socket.connecting) socket.once('connect', () => { connected = true; });
          else connected = true;
        });
        outbound.once('error', reject);
        outbound.once('upgrade', (message, socket) => {
          upstreamStatus = message.statusCode ?? null;
          socket.destroy();
          reject(new Error('Upstream upgrades are unsupported'));
        });
        outbound.end(body);
      });
      upstreamStatus = incoming.statusCode ?? null;
      // Responses are forwarded as bounded bytes and never decoded or persisted.
      responseBody = await readBounded(incoming, responseLimit);
    } catch {
      const reason = controller.signal.reason;
      if (connected && reason === 'timeout') {
        capture({ outcome: 'timeout', status: null });
      } else if (connected) {
        capture({ outcome: reason === 'client_aborted' ? reason : 'upstream_error', status: upstreamStatus });
      }
      if (reason === 'timeout') rejectRequest(response, 504, 'Upstream timed out');
      else rejectRequest(response, 502, 'Upstream request failed or response exceeded configured size limit');
      return;
    } finally {
      clearTimeout(timer);
      response.removeListener('close', abort);
    }

    const status = incoming.statusCode!;
    capture({ outcome: 'response', status });
    const responseHeaders = forwardHeaders(incoming);
    const recordedResponse = redactHeaders(recordedHeaders(responseHeaders), sensitiveHeaders);
    response.writeHead(status, responseHeaders).end(responseBody);
    options.onResponse?.({
      path, status, headers: recordedResponse.headers, redactedHeaders: recordedResponse.redacted,
      startTimeMs, endTimeMs: performance.now() - startedAt,
    });
  }

  const server = createServer({ requestTimeout: 30_000, headersTimeout: 15_000, connectionsCheckingInterval: 1_000 },
    (client, response) => {
      if (active.size >= concurrencyLimit) return rejectCapacity(response, 429, 'Recorder concurrent request limit reached');
      const sent = finished(response, { cleanup: true }).catch(() => {});
      const pending = handle(client, response)
        .catch(() => {
          if (!response.headersSent) rejectRequest(response, 500, 'Recorder request failed');
        })
        .then(() => sent)
        .finally(() => active.delete(pending));
      active.add(pending);
    });
  let starting: Promise<URL> | undefined;
  let stopping: Promise<void> | undefined;

  function start(): Promise<URL> {
    if (stopping) return stopping.then(start);
    starting ??= new Promise<URL>((resolve, reject) => {
      const onError = (error: Error) => reject(error);
      server.once('error', onError);
      server.listen(port, '127.0.0.1', () => {
        server.removeListener('error', onError);
        const address = server.address();
        if (address && typeof address === 'object') resolve(new URL('http://127.0.0.1:' + address.port));
        else reject(new Error('Recorder did not bind a TCP port'));
      });
    }).catch((error) => {
      starting = undefined;
      throw error;
    });
    return starting;
  }

  function stop(): Promise<void> {
    if (!starting) return Promise.resolve();
    stopping ??= starting.then(() => new Promise<void>((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
      server.closeAllConnections();
    }), () => {}).then(async () => {
      await Promise.allSettled(active);
    }).finally(() => {
      starting = undefined;
      stopping = undefined;
    });
    return stopping;
  }

  return { cassette, start, stop };
}
