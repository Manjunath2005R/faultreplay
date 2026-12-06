import { isDeepStrictEqual } from 'node:util';
import { isCassettePath, toReplayPlan } from '../cassette/store.ts';
import type { ReplayPlan, ReplayResult } from '../chaos/replay.ts';
import type { InvariantCheck, InvariantResult, Json } from '../invariant/probe.ts';
import { createInvariantRedactor, escapePointer, REDACTED } from '../redaction.ts';
import { createHmacSigner } from '../signing/hmac.ts';
import type { SignerConfig } from '../signing/hmac.ts';
import { renderReproProgram } from './program.ts';

export interface ReproBundle {
  nodeTest: string;
  curl: string;
  agentFixBriefMarkdown: string;
}

export type ReproMode = 'verify-fix' | 'reproduce-incident';

const SECRET = 'FAULTREPLAY_WEBHOOK_SECRET';
const TIMER_MAX = 0x7fff_ffff;

function validPointer(pointer: string): boolean {
  return pointer === '' || (pointer.startsWith('/') && !/~(?![01])/.test(pointer));
}

// The store has validated the JSON. Visit each source member, including
// duplicate keys, and replace only the selected value spans.
function redactBody(body: string, pointers: ReadonlySet<string>): string {
  if (pointers.size === 0) return body;
  const whitespace = /[ \t\r\n]*/y;
  const token = /"(?:\\.|[^"\\])*"|[^\s,:\[\]{}]+/y;
  const chunks: string[] = [];
  let cursor = 0;
  let copied = 0;

  function skipSpace() {
    whitespace.lastIndex = cursor;
    whitespace.exec(body);
    cursor = whitespace.lastIndex;
  }

  function readToken(): string {
    token.lastIndex = cursor;
    const value = token.exec(body)![0];
    cursor = token.lastIndex;
    return value;
  }

  function visit(pointer: string, collect: boolean) {
    skipSpace();
    const start = cursor;
    const replace = collect && pointers.has(pointer);
    const open = body[cursor];
    if (open === '{' || open === '[') {
      const close = open === '{' ? '}' : ']';
      cursor++;
      skipSpace();
      let index = 0;
      while (body[cursor] !== close) {
        let key = String(index++);
        if (open === '{') {
          key = JSON.parse(readToken()) as string;
          skipSpace();
          cursor++;
        }
        visit(pointer + '/' + escapePointer(key), collect && !replace);
        skipSpace();
        if (body[cursor] !== ',') break;
        cursor++;
        skipSpace();
      }
      cursor++;
    } else {
      readToken();
    }
    if (replace) {
      chunks.push(body.slice(copied, start), JSON.stringify(REDACTED));
      copied = cursor;
    }
  }

  visit('', true);
  chunks.push(body.slice(copied));
  return chunks.join('');
}

function exportSigner(signer: SignerConfig | undefined): SignerConfig | undefined {
  if (!signer) return undefined;
  createHmacSigner(signer, { resolveSecret: () => signer.provider === 'standard-webhooks' ? 'whsec_dGVzdA==' : 'test' });
  const secretRefs = signer.secretRefs.map((_, index) => index === 0 ? SECRET : SECRET + '_' + (index + 1));
  return { ...signer, secretRefs: [secretRefs[0], ...secretRefs.slice(1)] };
}

function markdownJson(value: unknown): string {
  return JSON.stringify(value, null, 2).replaceAll('`', '\\u0060').replaceAll('<', '\\u003c');
}

/** Render redacted artifacts. Supply the original invariant checks in replay order. */
export function exportRepro(
  plan: ReplayPlan,
  replay: ReplayResult,
  checks: readonly InvariantCheck[] = [],
  timeoutMs = 5_000,
  mode: ReproMode = 'verify-fix',
): ReproBundle {
  const concurrency = plan.mode === 'sequential' ? 1 : plan.concurrency;
  if (!Number.isSafeInteger(concurrency) || concurrency < 1) throw new RangeError('Invalid repro concurrency');
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > TIMER_MAX) throw new RangeError('Invalid repro timeout');
  if (plan.mode === 'scheduled' &&
      (!Number.isInteger(plan.seed) || plan.seed < 0 || plan.seed > 0xffff_ffff ||
       !Number.isInteger(plan.maxDelayMs) || plan.maxDelayMs < 0 || plan.maxDelayMs > TIMER_MAX)) {
    throw new RangeError('Invalid repro schedule');
  }

  const signer = exportSigner(plan.signer);
  const signingHeaders = signer?.provider === 'hmac-sha256' ?
    [signer.headerName, signer.timestampHeader].filter((name): name is string => typeof name === 'string') : [];
  const cassette = toReplayPlan({
    ...plan.cassette,
    redact: { ...plan.cassette.redact, headers: [...plan.cassette.redact.headers, ...signingHeaders] },
  }).cassette;
  const pointers = new Set(cassette.redact.jsonPointers);
  const changedPayloads: number[] = [];
  cassette.events = cassette.events.map((event, index) => {
    const rawBodyUtf8 = redactBody(event.rawBodyUtf8, pointers);
    if (rawBodyUtf8 === event.rawBodyUtf8) return event;
    changedPayloads.push(index);
    return { ...event, rawBodyUtf8 };
  });

  const deliveries = [...plan.deliveries].sort((a, b) => a.sequence - b.sequence)
    .map(({ eventIndex, sequence }, index) => {
      if (sequence !== index || !Number.isInteger(eventIndex) || eventIndex < 0 || eventIndex >= cassette.events.length) {
        throw new RangeError('Invalid repro delivery');
      }
      return { eventIndex, sequence };
    });
  const outcomes = new Map(replay.attempts.map((attempt) => [attempt.sequence, attempt]));
  const attempts = deliveries.flatMap(({ eventIndex, sequence }) => {
    const result = outcomes.get(sequence);
    if (!result) return [];
    const { eventId, path } = cassette.events[eventIndex];
    const { attemptIndex, startTimeMs, endTimeMs, status, failureReason } = result;
    return [{
      attemptIndex, eventId, sequence, path, startTimeMs, endTimeMs, status,
      failure: failureReason === null ? null : status === null ? 'Transport failure' : 'HTTP ' + status,
    }];
  });

  const sensitive = createInvariantRedactor(cassette.redact.headers, cassette.redact.jsonPointers);

  function omissionReason(check: InvariantCheck | undefined, result: InvariantResult | undefined) {
    if (!check) return 'no check supplied';
    const { probe, predicate, pointer, compare, expected } = check;
    if (probe.kind !== 'http' || result?.reason === 'State probe requires an HTTP endpoint') {
      return 'custom hook is not portable';
    }
    if (predicate || result?.reason === 'State did not satisfy predicate' || result?.reason === 'State predicate threw an error') {
      return 'predicate is not portable';
    }
    if (!isCassettePath(probe.path) || !validPointer(pointer) || (compare !== 'value' && compare !== 'delta')) {
      throw new TypeError('Invalid HTTP invariant in repro');
    }
    if (sensitive(expected, pointer)) return 'expected state is sensitive or redacted';
    if (result && (!isDeepStrictEqual(expected, result.expected) ||
        (result.verdict !== 'error' && result.passed !== isDeepStrictEqual(expected, result.actual)))) {
      return 'supplied check does not match the recorded outcome';
    }
    return null;
  }

  const omissions: string[] = [];
  const assertions: { index: number; path: string; pointer: string; compare: InvariantCheck['compare']; expected: Json }[] = [];
  for (let index = 0; index < Math.max(checks.length, replay.invariants.length); index++) {
    const check = checks[index];
    const reason = omissionReason(check, replay.invariants[index]);
    if (reason) omissions.push(`check ${index + 1} (${reason})`);
    else if (check.probe.kind === 'http') {
      assertions.push({ index, path: check.probe.path, pointer: check.pointer, compare: check.compare, expected: check.expected });
    }
  }
  const incompleteInvariant = omissions.length ?
    'Incomplete invariant verification. Could not verify ' + omissions.join(', ') +
    ' portably. HTTP status alone is insufficient to verify business state.' : null;
  const byIndex = new Map(assertions.map((check) => [check.index, check]));
  const invariants = replay.invariants.map(({ verdict, expected, actual, reason }, index) => {
    const check = byIndex.get(index);
    return {
      index,
      verdict,
      expected: check && !sensitive(expected, check.pointer) ? expected : REDACTED,
      actual: check && !sensitive(actual, check.pointer) ? actual : REDACTED,
      reason: reason === 'State did not match expected value' || reason === 'State did not satisfy predicate' ?
        reason : verdict === 'error' ? 'State probe or comparison failed' : verdict === 'fail' ? 'State assertion failed' : null,
      check: check ? { path: check.path, pointer: check.pointer, compare: check.compare } : null,
    };
  });

  const scenario = {
    mode: plan.mode,
    concurrency,
    seed: plan.mode === 'scheduled' ? plan.seed : null,
    maxDelayMs: plan.mode === 'scheduled' ? plan.maxDelayMs : 0,
    deliveries,
    changedPayloads,
  };
  const metadata = { scenario, attempts, invariants };
  const program = { ...metadata, cassette, signer, assertions, timeoutMs, incompleteInvariant, mode };
  const nodeTest = renderReproProgram(program, false);
  // A quoted delimiter disables shell expansion. The input JSON is encoded on
  // one source line, so payload text cannot create a closing delimiter.
  const curl = "node --input-type=module <<'FAULTREPLAY_PROGRAM'\n" +
    renderReproProgram(program, true) + 'FAULTREPLAY_PROGRAM\n';
  const lines = [
    '# Agent Fix Brief', '', '## Rerun', '',
    'Set `FAULTREPLAY_TARGET` to the test receiver origin.',
    mode === 'verify-fix' ? 'The repro requires HTTP `2xx` for every delivery.' :
      'The repro checks the exact delivery statuses in the replay report.',
    ...(signer ? ['Repro environment requires runtime signing keys in ' +
      signer.secretRefs.map((ref) => '`' + ref + '`').join(', ') + '.'] : []),
    'Save the Node export as `repro.test.mjs` and run `node --test repro.test.mjs`. ' +
      'The cURL export runs the same schedule from a POSIX shell with Node.js and cURL.',
    ...(changedPayloads.length ? ['', 'Payload redaction changed the bodies at the listed cassette indices. ' +
      'The repro signs the sanitized bytes.'] : []),
    ...(incompleteInvariant ? ['', incompleteInvariant] : []),
    '', '## Scenario and observed outcome', '', '```json', markdownJson(metadata), '```', '',
  ];
  return { nodeTest, curl, agentFixBriefMarkdown: lines.join('\n') };
}
