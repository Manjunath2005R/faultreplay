import { createHash } from 'node:crypto';
import { isCassettePath } from '../core/cassette/store.ts';
import type { Cassette, ReplayResult } from '../core/chaos/replay.ts';
import type { InvariantCheck, Json } from '../core/invariant/probe.ts';
import { providerSigningHeaders } from '../core/signing/hmac.ts';
import type { SignerConfig } from '../core/signing/hmac.ts';

export const timerMax = 0x7fff_ffff;
const redacted = '[REDACTED]';

export type ReplayScenario = { mode: 'sequential' } |
  { mode: 'concurrent'; concurrency: number } |
  { mode: 'scheduled'; concurrency: number; seed: number; maxDelayMs: number };

export interface ReplayReport extends ReplayResult {
  version: 1;
  cassetteDigest: string;
  scenario: ReplayScenario;
  timeoutMs: number;
  signing: Pick<SignerConfig, 'provider' | 'toleranceSeconds'> | null;
  checks?: InvariantCheck[];
}

export function cassetteDigest(cassette: Cassette): string {
  return createHash('sha256').update(JSON.stringify(cassette)).digest('hex');
}

export function isPointer(pointer: string): boolean {
  return pointer === '' || (pointer.startsWith('/') && !/~(?![01])/.test(pointer));
}

export function isProvider(value: unknown): value is SignerConfig['provider'] {
  return value === 'standard-webhooks' || value === 'stripe' || value === 'hmac-sha256';
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isJson(value: unknown): value is Json {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return true;
  if (typeof value === 'number') return Number.isFinite(value);
  if (Array.isArray(value)) return value.every(isJson);
  return isObject(value) && Object.values(value).every(isJson);
}

export function isCheckList(value: unknown): value is InvariantCheck[] {
  return Array.isArray(value) && value.every((check: unknown) => isObject(check) &&
    !Object.hasOwn(check, 'predicate') && isObject(check.probe) && check.probe.kind === 'http' &&
    typeof check.probe.path === 'string' && isCassettePath(check.probe.path) &&
    typeof check.pointer === 'string' && isPointer(check.pointer) &&
    (check.compare === 'value' || check.compare === 'delta') && isJson(check.expected));
}

function integer(value: unknown, min: number, max = Number.MAX_SAFE_INTEGER): boolean {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max;
}

function isScenario(value: unknown): value is ReplayScenario {
  if (!isObject(value)) return false;
  if (value.mode === 'sequential') return true;
  if (!integer(value.concurrency, 1)) return false;
  return value.mode === 'concurrent' || (value.mode === 'scheduled' &&
    integer(value.seed, 0, 0xffff_ffff) && integer(value.maxDelayMs, 0, timerMax));
}

export function isReplayReport(value: unknown, cassette: Cassette): value is ReplayReport {
  return isObject(value) && value.version === 1 && value.cassetteDigest === cassetteDigest(cassette) &&
    isScenario(value.scenario) && integer(value.timeoutMs, 1, timerMax) &&
    (value.signing === null || (isObject(value.signing) && isProvider(value.signing.provider) &&
      integer(value.signing.toleranceSeconds, 0))) &&
    Array.isArray(value.attempts) && value.attempts.length === cassette.events.length &&
    value.attempts.every((attempt: unknown, index) => isObject(attempt) && attempt.attemptIndex === index &&
      integer(attempt.sequence, 0, cassette.events.length - 1) && typeof attempt.eventId === 'string' &&
      typeof attempt.startTimeMs === 'number' && Number.isFinite(attempt.startTimeMs) &&
      typeof attempt.endTimeMs === 'number' && Number.isFinite(attempt.endTimeMs) &&
      (attempt.status === null || integer(attempt.status, 100, 599)) &&
      (attempt.failureReason === null || typeof attempt.failureReason === 'string') && attempt.responseBody === null) &&
    new Set(value.attempts.map((attempt) => attempt.sequence)).size === value.attempts.length &&
    Array.isArray(value.invariants) && value.invariants.every((result: unknown) => isObject(result) &&
      isJson(result.expected) && isJson(result.actual) && (
        (result.verdict === 'pass' && result.passed === true && result.reason === null) ||
        (result.verdict === 'fail' && result.passed === false && typeof result.reason === 'string') ||
        (result.verdict === 'error' && result.passed === false && result.actual === null && typeof result.reason === 'string')
      )) && (value.checks === undefined || (isCheckList(value.checks) && value.checks.length <= value.invariants.length));
}

export function safeReplayResult(
  result: ReplayResult, checks: InvariantCheck[], cassette: Cassette, signingSecret?: string,
): Pick<ReplayReport, 'attempts' | 'invariants' | 'checks'> {
  const sensitiveKeys = new Set([...providerSigningHeaders, ...cassette.redact.headers, 'authorization',
    'proxy-authorization', 'cookie', 'set-cookie', 'x-api-key', 'secret', 'signingsecret', 'token', 'password',
    'apikey', 'api_key', 'accesstoken', 'access_token', 'refreshtoken', 'refresh_token', 'credentials']);
  const sensitivePointer = (pointer: string) => cassette.redact.jsonPointers.some((path) =>
    pointer === path || pointer.startsWith(path + '/')) || pointer.slice(1).split('/').some((key) =>
    sensitiveKeys.has(key.replaceAll('~1', '/').replaceAll('~0', '~').toLowerCase()));

  function sensitive(value: Json, pointer: string, includeStrings: boolean): boolean {
    if (sensitivePointer(pointer)) return true;
    if (typeof value === 'string') return includeStrings || Boolean(signingSecret && value.includes(signingSecret));
    if (value === null || typeof value !== 'object') return false;
    return Object.entries(value).some(([key, child]) =>
      Boolean(signingSecret && key.includes(signingSecret)) ||
      sensitive(child, pointer + '/' + key.replaceAll('~', '~0').replaceAll('/', '~1'), includeStrings));
  }

  const safeChecks = checks.map((check) => sensitive(check.expected, check.pointer, false) ?
    { ...check, expected: redacted } : check);
  return {
    checks: safeChecks,
    // The receiver can reflect request credentials in any response field.
    attempts: result.attempts.map((attempt) => ({ ...attempt,
      eventId: signingSecret && attempt.eventId.includes(signingSecret) ? redacted : attempt.eventId,
      responseBody: null,
    })),
    invariants: result.invariants.map((invariant, index) => {
      const { expected, pointer } = safeChecks[index];
      if (invariant.verdict === 'error') return { ...invariant, expected };
      const actual = sensitive(invariant.actual, pointer, !invariant.passed) ? redacted : invariant.actual;
      return { ...invariant, expected, actual };
    }),
  };
}
