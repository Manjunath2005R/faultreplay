import { createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { parseCompareInput, parseRunInput, runRequestCost, runScenario } from './scenarios.ts';
import { requireDirectTransport } from './ssrf.ts';
import { sandboxCsp, sandboxHtml } from './ui.ts';

const MAX_BODY_BYTES = 4096;
const MAX_ACTIVE_RUNS = 4;
const MAX_RUN_SESSIONS = 128;
const WINDOW_MS = 60_000;
const SESSION_REQUEST_LIMIT = 30;
const SESSION_COOKIE = 'faultreplay_session';

type Session = { charges: { at: number; cost: number }[]; running: boolean; expiry?: NodeJS.Timeout };

function json(response: ServerResponse, status: number, value: unknown) {
  const body = JSON.stringify(value);
  response.writeHead(status, {
    'content-type': 'application/json; charset=utf-8', 'content-length': Buffer.byteLength(body),
  }).end(body);
}

async function readBody(request: IncomingMessage): Promise<string | null> {
  if (Number(request.headers['content-length']) > MAX_BODY_BYTES) return null;
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request.iterator({ destroyOnReturn: false }) as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) return null;
    chunks.push(chunk);
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, size));
}

function withStatusCounts(result: Awaited<ReturnType<typeof runScenario>>) {
  const statusCounts: Record<string, number> = {};
  for (const { status } of result.attempts) {
    if (status !== null) statusCounts[status] = (statusCounts[status] ?? 0) + 1;
  }
  return { ...result, statusCounts };
}

async function runComparison(input: ReturnType<typeof parseCompareInput>, signal: AbortSignal) {
  const [buggy, fixed] = await Promise.allSettled([
    runScenario(input, signal), runScenario({ ...input, receiver: 'fixed' }, signal),
  ]);
  // Keep both receiver slots reserved until both fixtures finish cleanup.
  if (buggy.status === 'rejected') throw buggy.reason;
  if (fixed.status === 'rejected') throw fixed.reason;
  const { repro: _repro, ...fixedResult } = withStatusCounts(fixed.value);
  return { buggy: withStatusCounts(buggy.value), fixed: fixedResult };
}

export function createSandboxServer({ now = () => performance.now() } = {}) {
  requireDirectTransport();
  const sessionKey = randomBytes(32);
  const sessions = new Map<string, Session>();
  const admissions: number[] = [];
  const activeRuns = new Set<Promise<void>>();
  let activeReceivers = 0;
  let closing: Promise<void> | undefined;

  function signSessionId(id: string) {
    return createHmac('sha256', sessionKey).update(id).digest();
  }

  function getSessionId(request: IncomingMessage, response: ServerResponse) {
    const cookie = request.headers.cookie?.split(';').map((part) => part.trim())
      .find((part) => part.startsWith(SESSION_COOKIE + '='));
    const parts = cookie?.slice(SESSION_COOKIE.length + 1).match(/^([0-9a-f-]{36})\.([0-9a-f]{64})$/);
    if (parts && timingSafeEqual(signSessionId(parts[1]), Buffer.from(parts[2], 'hex'))) return parts[1];

    const id = randomUUID();
    const signature = signSessionId(id).toString('hex');
    const secure = request.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
    response.setHeader('set-cookie', `${SESSION_COOKIE}=${id}.${signature}; Path=/; HttpOnly; SameSite=Strict${secure}`);
    return id;
  }

  function getRunSession(id: string, time: number) {
    for (const [sessionId, session] of sessions) {
      const lastCharge = session.charges.at(-1);
      if (!session.running && (!lastCharge || time - lastCharge.at >= WINDOW_MS)) {
        clearTimeout(session.expiry);
        sessions.delete(sessionId);
      }
    }
    const existing = sessions.get(id);
    if (existing) return existing;
    while (admissions.length && time - admissions[0] >= WINDOW_MS) admissions.shift();
    if (sessions.size >= MAX_RUN_SESSIONS || admissions.length >= MAX_RUN_SESSIONS) return undefined;
    const session: Session = { charges: [], running: false };
    sessions.set(id, session);
    admissions.push(time);
    return session;
  }

  async function handleRun(request: IncomingMessage, response: ServerResponse, compare: boolean) {
    const mediaType = request.headers['content-type']?.split(';', 1)[0].trim().toLowerCase();
    if (mediaType !== 'application/json' || request.headers['content-encoding'] !== undefined) {
      response.setHeader('connection', 'close');
      json(response, 400, { error: 'Expected an uncompressed application/json body' });
      return;
    }
    let input: ReturnType<typeof parseRunInput>;
    try {
      const body = await readBody(request);
      if (body === null) {
        response.setHeader('connection', 'close');
        json(response, 413, { error: 'Request body is too large' });
        return;
      }
      let data: unknown;
      try { data = JSON.parse(body); } catch { throw new TypeError('Malformed JSON body'); }
      input = compare ? parseCompareInput(data) : parseRunInput(data);
    } catch (error) {
      if (!response.destroyed) json(response, 400, { error: error instanceof TypeError ? error.message : 'Invalid request body' });
      return;
    }
    if (closing || response.destroyed) return;
    const receiverCount = compare ? 2 : 1;
    if (activeReceivers + receiverCount > MAX_ACTIVE_RUNS) {
      json(response, 429, { error: 'Sandbox is at its concurrent run limit' });
      return;
    }
    const time = now();
    const id = getSessionId(request, response);
    const session = getRunSession(id, time);
    const cost = receiverCount * runRequestCost(input);
    if (!session || session.running) {
      json(response, 429, { error: 'Session limit reached' });
      return;
    }
    session.charges = session.charges.filter(({ at }) => time - at < WINDOW_MS);
    if (session.charges.reduce((sum, charge) => sum + charge.cost, cost) > SESSION_REQUEST_LIMIT) {
      json(response, 429, { error: 'Session request budget exceeded' });
      return;
    }
    session.charges.push({ at: time, cost });
    session.running = true;
    activeReceivers += receiverCount;
    clearTimeout(session.expiry);

    const abort = new AbortController();
    const cancelRun = () => abort.abort();
    response.once('close', cancelRun);
    const execute = compare ? runComparison : runScenario;
    const run = execute(input, abort.signal).then((result) => {
      if (!response.destroyed) json(response, 200, result);
    }, () => {
      if (!response.destroyed) json(response, 500, { error: 'Sandbox run failed' });
    }).finally(() => {
      response.off('close', cancelRun);
      session.running = false;
      const expire = () => {
        const remaining = WINDOW_MS - (now() - time);
        if (remaining <= 0) sessions.delete(id);
        else session.expiry = setTimeout(expire, Math.ceil(remaining)).unref();
      };
      expire();
      activeReceivers -= receiverCount;
      activeRuns.delete(run);
    });
    activeRuns.add(run);
    await run;
  }

  const server = createServer({ requestTimeout: 10_000, headersTimeout: 5_000, connectionsCheckingInterval: 1000 },
    (request, response) => {
      response.setHeader('content-security-policy', sandboxCsp);
      response.setHeader('x-content-type-options', 'nosniff');
      response.setHeader('referrer-policy', 'no-referrer');
      response.setHeader('x-frame-options', 'DENY');
      response.setHeader('cache-control', 'no-store');
      if (closing) {
        response.setHeader('connection', 'close');
        json(response, 503, { error: 'Sandbox is shutting down' });
      } else if ((request.method === 'GET' || request.method === 'HEAD') && request.url === '/health') {
        json(response, 200, { status: 'ok' });
      } else if ((request.method === 'GET' || request.method === 'HEAD') && request.url === '/') {
        if (request.method === 'GET') getSessionId(request, response);
        response.writeHead(200, {
          'content-type': 'text/html; charset=utf-8', 'content-length': Buffer.byteLength(sandboxHtml),
        }).end(sandboxHtml);
      } else if (request.method === 'POST' && (request.url === '/api/run' || request.url === '/api/compare')) {
        void handleRun(request, response, request.url === '/api/compare');
      } else {
        response.setHeader('connection', 'close');
        json(response, 404, { error: 'Route not found' });
      }
    });
  server.maxConnections = 128;

  function close(): Promise<void> {
    closing ??= (async () => {
      const closed = new Promise<void>((resolve, reject) => server.close((error) => {
        if (error && (error as NodeJS.ErrnoException).code !== 'ERR_SERVER_NOT_RUNNING') reject(error);
        else resolve();
      }));
      server.closeAllConnections();
      await closed;
      await Promise.allSettled(activeRuns);
      for (const session of sessions.values()) clearTimeout(session.expiry);
      sessions.clear();
    })();
    return closing;
  }

  return { server, close };
}

export async function startSandboxServer(options: { host?: string; port?: number; now?: () => number } = {}) {
  const host = options.host ?? process.env.HOST ?? '127.0.0.1';
  const configuredPort = process.env.PORT;
  const port = options.port ?? (configuredPort === undefined ? 0 : /^\d+$/.test(configuredPort) ? Number(configuredPort) : NaN);
  if (!host || !Number.isInteger(port) || port < 0 || port > 65535) throw new TypeError('Invalid sandbox bind settings');
  const sandbox = createSandboxServer(options);
  sandbox.server.listen(port, host);
  await once(sandbox.server, 'listening');
  const address = sandbox.server.address();
  if (!address || typeof address === 'string') {
    await sandbox.close();
    throw new Error('Sandbox did not bind a TCP address');
  }
  const ip = address.family === 'IPv6' ? `[${address.address}]` : address.address;
  return { ...sandbox, url: new URL(`http://${ip}:${address.port}/`) };
}

if (import.meta.main) {
  try {
    const { url, close } = await startSandboxServer();
    console.log(`FaultReplay sandbox listening on port ${url.port}`);
    const stop = () => { void close().catch(() => { process.exitCode = 1; }); };
    process.once('SIGINT', stop);
    process.once('SIGTERM', stop);
  } catch {
    console.error('Unable to start FaultReplay sandbox');
    process.exitCode = 1;
  }
}
