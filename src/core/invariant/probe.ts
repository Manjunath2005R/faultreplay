import { isDeepStrictEqual } from 'node:util';
import { readBoundedResponse } from '../http/response.ts';

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

export interface InvariantCheck {
  probe: { kind: 'http'; path: string } | { kind: 'cli-hook'; hookId: string };
  pointer: string;
  compare: 'value' | 'delta';
  expected: Json;
  predicate?: (actual: Json) => boolean;
}

export type InvariantResult = { expected: Json } & (
  | { verdict: 'pass'; passed: true; actual: Json; reason: null }
  | { verdict: 'fail'; passed: false; actual: Json; reason: string }
  | { verdict: 'error'; passed: false; actual: null; reason: string }
);

export interface ProbeOptions {
  baseUrl: string | URL;
  timeoutMs?: number;
  signal?: AbortSignal;
}

type Observation = { value: Json } | { reason: string };

function atPointer(value: Json, pointer: string): Observation {
  if (pointer === '') return { value };
  if (!pointer.startsWith('/') || /~(?![01])/.test(pointer)) {
    return { reason: 'Invalid state JSON Pointer' };
  }
  for (const token of pointer.slice(1).split('/')) {
    const key = token.replaceAll('~1', '/').replaceAll('~0', '~');
    if (value === null || typeof value !== 'object' || !Object.hasOwn(value, key) ||
        (Array.isArray(value) && !/^(0|[1-9][0-9]*)$/.test(key))) {
      return { reason: 'State JSON Pointer was not found' };
    }
    value = (value as Record<string, Json>)[key];
  }
  return { value };
}

async function readState(check: InvariantCheck, options: ProbeOptions): Promise<Observation> {
  if (check.probe.kind !== 'http') return { reason: 'State probe requires an HTTP endpoint' };

  let url: URL;
  try {
    const base = new URL(options.baseUrl);
    url = new URL(check.probe.path, base);
    if (!check.probe.path.startsWith('/') || url.origin !== base.origin || url.username || url.password ||
        (url.protocol !== 'http:' && url.protocol !== 'https:')) {
      return { reason: 'Invalid state endpoint' };
    }
  } catch {
    return { reason: 'Invalid state endpoint' };
  }

  const timeoutMs = options.timeoutMs ?? 5_000;
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > 0x7fff_ffff) {
    return { reason: 'Invalid state request timeout' };
  }
  const timeout = AbortSignal.timeout(timeoutMs);
  const signal = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout;
  let body: string;
  try {
    const response = await fetch(url, { redirect: 'manual', signal });
    if (!response.ok) {
      await response.body?.cancel();
      return { reason: `State endpoint returned HTTP ${response.status}` };
    }
    body = await readBoundedResponse(response);
  } catch {
    if (signal.aborted) {
      return { reason: signal.reason === timeout.reason ? 'State request timed out' : 'State request aborted' };
    }
    return { reason: 'State HTTP request failed' };
  }

  try {
    return { value: JSON.parse(body) as Json };
  } catch {
    return { reason: 'State endpoint returned invalid JSON' };
  }
}

function errorResult(expected: Json, reason: string): InvariantResult {
  return { verdict: 'error', passed: false, expected, actual: null, reason };
}

function compareState(check: InvariantCheck, after: Observation, before?: Observation): InvariantResult {
  const { expected, pointer } = check;
  if (before && 'reason' in before) return errorResult(expected, before.reason);
  if ('reason' in after) return errorResult(expected, after.reason);
  const observed = atPointer(after.value, pointer);
  if ('reason' in observed) return errorResult(expected, observed.reason);

  let actual = observed.value;
  if (check.compare === 'delta') {
    if (!before) return errorResult(expected, 'Delta comparison requires a baseline');
    const baseline = atPointer(before.value, pointer);
    if ('reason' in baseline) return errorResult(expected, baseline.reason);
    if (typeof actual !== 'number' || typeof baseline.value !== 'number' ||
        !Number.isFinite(actual - baseline.value)) {
      return errorResult(expected, 'Delta comparison requires finite numeric values');
    }
    actual -= baseline.value;
  }

  try {
    const passed = check.predicate ? check.predicate(actual) === true : isDeepStrictEqual(actual, expected);
    if (passed) return { verdict: 'pass', passed: true, expected, actual, reason: null };
    const reason = check.predicate ? 'State did not satisfy predicate' : 'State did not match expected value';
    return { verdict: 'fail', passed: false, expected, actual, reason };
  } catch {
    return errorResult(expected, 'State predicate threw an error');
  }
}

export async function probeInvariant(check: InvariantCheck, options: ProbeOptions): Promise<InvariantResult> {
  return compareState(check, await readState(check, options));
}

/** Read a baseline for delta checks and return a check to run after deliveries settle. */
export async function prepareInvariant(check: InvariantCheck, options: ProbeOptions) {
  const before = check.compare === 'delta' ? await readState(check, options) : undefined;
  return async (): Promise<InvariantResult> => compareState(check, await readState(check, options), before);
}
