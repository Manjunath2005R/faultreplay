import { isCassettePath, toReplayPlan } from '../cassette/store.ts';
import type { ReplayPlan, ReplayResult } from '../chaos/replay.ts';
import type { InvariantCheck, Json } from '../invariant/probe.ts';
import { createHmacSigner, providerSigningHeaders } from '../signing/hmac.ts';
import type { SignerConfig } from '../signing/hmac.ts';
import { renderReproProgram } from './program.ts';

export interface ReproBundle {
  nodeTest: string;
  curl: string;
  agentFixBriefMarkdown: string;
}

const REDACTED = '[REDACTED]';
const SECRET = 'FAULTREPLAY_WEBHOOK_SECRET';
const TIMER_MAX = 0x7fff_ffff;

function validPointer(pointer: string): boolean {
  return pointer === '' || (pointer.startsWith('/') && !/~(?![01])/.test(pointer));
}

function escapePointer(key: string): string {
  return key.replaceAll('~', '~0').replaceAll('/', '~1');
}

function redactJson(value: Json, selected: (pointer: string, key: string) => boolean, root = '') {
  let changed = false;
  function visit(current: Json, pointer: string, key: string): Json {
    if (selected(pointer, key)) {
      changed ||= current !== REDACTED;
      return REDACTED;
    }
    if (Array.isArray(current)) return current.map((item, index) => visit(item, pointer + '/' + index, String(index)));
    if (current !== null && typeof current === 'object') {
      return Object.fromEntries(Object.entries(current).map(([name, item]) =>
        [name, visit(item, pointer + '/' + escapePointer(name), name)]));
    }
    return current;
  }
  const sanitized = visit(value, root, '');
  return { value: sanitized, changed };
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

/** Render portable artifacts using a redacted cassette and runtime-only signing keys. */
export function exportRepro(
  plan: ReplayPlan,
  replay: ReplayResult,
  checks: readonly InvariantCheck[] = [],
  timeoutMs = 5_000,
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

  const sensitiveNames = new Set([
    'authorization', 'proxy-authorization', 'cookie', 'set-cookie', 'x-api-key', ...providerSigningHeaders,
    ...cassette.redact.headers, 'secret', 'signingsecret', 'token', 'password',
  ]);
  const sensitivePaths = [...pointers];
  const redactState = (value: Json, root = '') => {
    const sensitiveRoot = root.slice(1).split('/').some((key) =>
      sensitiveNames.has(key.replaceAll('~1', '/').replaceAll('~0', '~').toLowerCase()));
    return redactJson(value, (pointer, key) => sensitiveRoot || sensitiveNames.has(key.toLowerCase()) ||
      sensitivePaths.some((path) => pointer === path || pointer.startsWith(path + '/')), root);
  };

  const assertions = checks.flatMap(({ probe, pointer, compare, expected, predicate }, index) => {
    if (probe.kind !== 'http' || predicate) return [];
    if (!isCassettePath(probe.path) || !validPointer(pointer) || (compare !== 'value' && compare !== 'delta')) {
      throw new TypeError('Invalid HTTP invariant in repro');
    }
    if (redactState(expected, pointer).changed) return [];
    return [{ index, path: probe.path, pointer, compare, expected }];
  });
  const byIndex = new Map(assertions.map((check) => [check.index, check]));
  const invariants = replay.invariants.map(({ verdict, expected, actual, reason }, index) => {
    const pointer = checks[index]?.pointer ?? '';
    const check = byIndex.get(index);
    return {
      index,
      verdict,
      expected: redactState(expected, pointer).value,
      actual: redactState(actual, pointer).value,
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
  const program = { ...metadata, cassette, signer, assertions, timeoutMs };
  const nodeTest = renderReproProgram(program, false);
  // A quoted delimiter disables shell expansion. The input JSON is encoded on
  // one source line, so payload text cannot create a closing delimiter.
  const curl = "node --input-type=module <<'FAULTREPLAY_PROGRAM'\n" +
    renderReproProgram(program, true) + 'FAULTREPLAY_PROGRAM\n';
  const lines = [
    '# Agent Fix Brief', '', '## Rerun', '',
    'Set `FAULTREPLAY_TARGET` to the test receiver origin.',
    ...(signer ? ['Repro environment requires runtime signing keys in ' +
      signer.secretRefs.map((ref) => '`' + ref + '`').join(', ') + '.'] : []),
    'Save the Node export as `repro.test.mjs` and run `node --test repro.test.mjs`. ' +
      'The cURL export runs the same schedule from a POSIX shell with Node.js and cURL.',
    ...(changedPayloads.length ? ['', 'Payload redaction changed the bodies at the listed cassette indices. ' +
      'The repro signs the sanitized bytes.'] : []),
    ...(invariants.some(({ check }) => !check) ? ['', 'Some recorded invariants lack a portable assertion.'] : []),
    '', '## Scenario and observed outcome', '', '```json', markdownJson(metadata), '```', '',
  ];
  return { nodeTest, curl, agentFixBriefMarkdown: lines.join('\n') };
}
