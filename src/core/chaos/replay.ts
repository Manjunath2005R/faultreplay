import { setTimeout as sleepTimer } from 'node:timers/promises';
import { prepareInvariant } from '../invariant/probe.ts';
import type { InvariantCheck, InvariantResult, ProbeOptions } from '../invariant/probe.ts';
import { createHmacSigner, providerSigningHeaders } from '../signing/hmac.ts';
import type { SignerConfig, SignerRuntime } from '../signing/hmac.ts';

export interface Cassette {
  version: 1;
  redact: { headers: string[]; jsonPointers: string[] };
  events: {
    eventId: string;
    method: 'POST';
    path: string;
    headers: Record<string, string>;
    rawBodyUtf8: string;
    upstream?:
      | { outcome: 'response'; status: number }
      | { outcome: 'timeout'; status: null }
      | { outcome: 'upstream_error' | 'client_aborted'; status: number | null };
  }[];
}

export type Delivery = { eventIndex: number; sequence: number };

export type ReplayPlan = { cassette: Cassette; deliveries: Delivery[]; signer?: SignerConfig } & (
  | { mode: 'sequential' }
  | { mode: 'concurrent'; concurrency: number }
  | { mode: 'scheduled'; seed: number; maxDelayMs: number; concurrency: number }
);

export interface Attempt {
  attemptIndex: number;
  eventId: string;
  sequence: number;
  startTimeMs: number;
  endTimeMs: number;
  status: number | null;
  failureReason: string | null;
  responseBody: string | null;
}

export interface ReplayResult {
  attempts: Attempt[];
  invariants: InvariantResult[];
}

export interface ReplayOptions extends ProbeOptions {
  now?: () => number;
  sleep?: (delayMs: number, signal?: AbortSignal) => Promise<void>;
  invariants?: readonly InvariantCheck[];
  resolveSecret?: SignerRuntime['resolveSecret'];
  /** Unix clock for signatures, independent of the monotonic scheduling clock. */
  nowSeconds?: SignerRuntime['nowSeconds'];
  /** Reuse an explicit timestamp for every delivery to test receiver tolerance. */
  signingTimestampSeconds?: number;
}

type ScheduledDelivery = {
  event: Cassette['events'][number];
  url: URL;
  sequence: number;
  deadlineMs: number;
};

const MAX_TIMER_MS = 0x7fff_ffff;
const MAX_RESPONSE_BYTES = 64 * 1024;

function mulberry32(seed: number) {
  return () => {
    seed = (seed + 0x6d2b79f5) >>> 0;
    let value = Math.imul(seed ^ (seed >>> 15), seed | 1);
    value ^= value + Math.imul(value ^ (value >>> 7), value | 61);
    return ((value ^ (value >>> 14)) >>> 0) / 0x1_0000_0000;
  };
}

function schedule(plan: ReplayPlan, base: URL): ScheduledDelivery[] {
  if (plan.mode === 'scheduled') {
    if (!Number.isInteger(plan.seed) || plan.seed < 0 || plan.seed > 0xffff_ffff) {
      throw new RangeError('seed must be a uint32');
    }
    if (!Number.isInteger(plan.maxDelayMs) || plan.maxDelayMs < 0 || plan.maxDelayMs > MAX_TIMER_MS) {
      throw new RangeError('maxDelayMs must be a nonnegative timer interval');
    }
  }
  const random = plan.mode === 'scheduled' ? mulberry32(plan.seed) : null;
  let deadlineMs = 0;
  return [...plan.deliveries].sort((a, b) => a.sequence - b.sequence).map(({ eventIndex, sequence }, index) => {
    if (sequence !== index) throw new RangeError('Deliveries require unique zero-based sequence values');
    if (!Number.isInteger(eventIndex) || eventIndex < 0 || eventIndex >= plan.cassette.events.length) {
      throw new RangeError('Delivery eventIndex is outside the cassette');
    }
    const event = plan.cassette.events[eventIndex];
    const url = new URL(event.path, base);
    if (!event.path.startsWith('/') || url.origin !== base.origin || url.username || url.password) {
      throw new TypeError('Delivery path must resolve to the target origin');
    }
    if (plan.mode === 'scheduled' && random) {
      deadlineMs += Math.floor(random() * (plan.maxDelayMs + 1));
    }
    return { event, url, sequence, deadlineMs };
  });
}

async function readResponse(response: Response): Promise<string> {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let remaining = MAX_RESPONSE_BYTES;
  let text = '';
  let truncated = false;
  try {
    // Fetch keeps the request signal active while the body drains to EOF.
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value.byteLength > remaining) truncated = true;
      if (remaining === 0) continue;
      const chunk = value.subarray(0, remaining);
      text += decoder.decode(chunk, { stream: true });
      remaining -= chunk.byteLength;
    }
    // Flushing after truncation would replace a cut UTF-8 character with U+FFFD.
    return truncated ? text : text + decoder.decode();
  } finally {
    reader.releaseLock();
  }
}

async function sendAttempt(
  { event, url, sequence }: ScheduledDelivery,
  body: Buffer<ArrayBuffer>,
  headers: Record<string, string>,
  attemptIndex: number,
  elapsed: () => number,
  timeoutMs: number,
  runSignal?: AbortSignal,
): Promise<Attempt> {
  const startTimeMs = elapsed();
  const timeout = AbortSignal.timeout(timeoutMs);
  const signal = runSignal ? AbortSignal.any([runSignal, timeout]) : timeout;
  let status: number | null = null;
  let responseBody: string | null = null;
  let failureReason: string | null = null;
  try {
    const response = await fetch(url, {
      method: event.method,
      headers,
      body,
      redirect: 'manual',
      signal,
    });
    responseBody = await readResponse(response);
    status = response.status;
    if (!response.ok) failureReason = `HTTP ${status}`;
  } catch {
    if (signal.aborted) {
      failureReason = signal.reason === timeout.reason ? 'Request timed out' : 'Request aborted';
    } else {
      failureReason = 'HTTP request failed';
    }
  }

  return {
    attemptIndex, eventId: event.eventId, sequence, startTimeMs, endTimeMs: elapsed(),
    status, failureReason, responseBody,
  };
}

export async function runReplay(plan: ReplayPlan, options: ReplayOptions): Promise<ReplayResult> {
  const concurrency = plan.mode === 'sequential' ? 1 : plan.concurrency;
  if (!Number.isSafeInteger(concurrency) || concurrency <= 0) {
    throw new RangeError('concurrency must be a positive integer');
  }
  const timeoutMs = options.timeoutMs ?? 5_000;
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > MAX_TIMER_MS) {
    throw new RangeError('timeoutMs must be a positive timer interval');
  }
  const base = new URL(options.baseUrl);
  if (base.username || base.password || (base.protocol !== 'http:' && base.protocol !== 'https:')) {
    throw new TypeError('Replay requires an HTTP or HTTPS target without URL credentials');
  }
  const deliveries = schedule(plan, base);
  const signer = plan.signer && createHmacSigner(plan.signer, {
    resolveSecret: options.resolveSecret ?? (() => undefined),
    nowSeconds: options.nowSeconds,
  });
  const finishChecks = await Promise.all((options.invariants ?? []).map((check) => prepareInvariant(check, options)));
  const now = options.now ?? (() => performance.now());
  const sleep = options.sleep ?? ((delayMs, signal) => sleepTimer(Math.ceil(delayMs), undefined, { signal }));
  const startedAt = now();
  const elapsed = () => now() - startedAt;
  const attempts: Attempt[] = [];
  const active = new Set<Promise<void>>();
  let attemptIndex = 0;
  try {
    for (const delivery of deliveries) {
      if (active.size === concurrency) await Promise.race(active);
      const delayMs = delivery.deadlineMs - elapsed();
      if (options.signal?.aborted) break;
      if (delayMs > 0) {
        await sleep(delayMs, options.signal);
        if (options.signal?.aborted) break;
      }
      const body = Buffer.from(delivery.event.rawBodyUtf8, 'utf8');
      let headers = delivery.event.headers;
      if (signer) {
        const signed = signer.sign(body, {
          webhookId: delivery.event.eventId,
          timestampSeconds: options.signingTimestampSeconds,
        });
        const replace = new Set([...providerSigningHeaders, ...Object.keys(signed)]);
        headers = Object.fromEntries([
          ...Object.entries(headers).filter(([name]) => !replace.has(name.toLowerCase())),
          ...Object.entries(signed),
        ]);
      }
      const index = attemptIndex++;
      const pending = sendAttempt(delivery, body, headers, index, elapsed, timeoutMs, options.signal)
        .then((attempt) => { attempts[index] = attempt; })
        .finally(() => { active.delete(pending); });
      active.add(pending);
    }
  } catch (error) {
    if (!options.signal?.aborted) throw error;
  } finally {
    await Promise.all(active);
  }
  const invariants = await Promise.all(finishChecks.map((finish) => finish()));
  return { attempts, invariants };
}

interface BurstOptions {
  url: string | URL;
  body: Buffer;
  headers: Record<string, string>;
  copies: number;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export async function runBurst({ url, body, headers, copies, timeoutMs, signal }: BurstOptions) {
  if (!Number.isSafeInteger(copies) || copies <= 0) throw new RangeError('copies must be a positive integer');
  const target = new URL(url);
  const rawBodyUtf8 = body.toString('utf8');
  if (!body.equals(Buffer.from(rawBodyUtf8, 'utf8'))) throw new TypeError('Burst body must be valid UTF-8');
  const { attempts } = await runReplay({
    cassette: {
      version: 1,
      redact: { headers: [], jsonPointers: [] },
      events: [{ eventId: 'burst', method: 'POST', path: target.pathname + target.search, headers, rawBodyUtf8 }],
    },
    deliveries: Array.from({ length: copies }, (_, sequence) => ({ eventIndex: 0, sequence })),
    mode: 'concurrent',
    concurrency: copies,
  }, { baseUrl: target, timeoutMs, signal });
  return attempts.map((attempt) => ({
    ...attempt,
    startedAtMs: attempt.startTimeMs,
    durationMs: attempt.endTimeMs - attempt.startTimeMs,
  }));
}
