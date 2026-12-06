import { randomUUID } from 'node:crypto';
import { readFile, rename, unlink, writeFile } from 'node:fs/promises';
import { validateHeaderName, validateHeaderValue } from 'node:http';
import { basename, dirname, join } from 'node:path';
import type { Cassette, ReplayPlan } from '../chaos/replay.ts';
import { additionalWebhookHeaders, defaultSensitiveHeaders, REDACTED } from '../redaction.ts';
import type { SignerConfig } from '../signing/hmac.ts';

export type { Cassette } from '../chaos/replay.ts';

const replayFramingHeaders = new Set([
  'host', 'content-length', 'connection', 'keep-alive', 'proxy-connection', 'te', 'trailer',
  'transfer-encoding', 'upgrade', 'expect',
]);

export function redactHeaders(headers: Record<string, string>, sensitiveHeaders: readonly string[]) {
  const sensitive = new Set([...defaultSensitiveHeaders, ...sensitiveHeaders.map((name) => name.toLowerCase())]);
  const redacted: string[] = [];
  const sanitized = Object.fromEntries(Object.entries(headers).map(([name, value]) => {
    const lowerName = name.toLowerCase();
    if (!sensitive.has(lowerName)) return [lowerName, value];
    redacted.push(lowerName);
    return [lowerName, REDACTED];
  }));
  return { headers: sanitized, redacted: [...new Set(redacted)].sort() };
}

export function isCassettePath(path: string): boolean {
  if (!path.startsWith('/') || path.startsWith('//') || /[?#\\\s\u0000-\u001f\u007f]/.test(path)) return false;
  return new URL(path, 'http://localhost').pathname === path;
}

export function decodeJsonBody(bytes: Uint8Array): string {
  const body = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const text = body.toString('utf8');
  if (!body.equals(Buffer.from(text, 'utf8'))) throw new TypeError('Body must be valid UTF-8');
  try {
    JSON.parse(text);
  } catch {
    throw new TypeError('Body must be valid JSON');
  }
  return text;
}

function invalid(field: string): never {
  throw new TypeError('Invalid cassette ' + field);
}

function object(value: unknown, keys: string[] | null, field: string): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) invalid(field);
  const record = value as Record<string, unknown>;
  if (keys && (Object.keys(record).length !== keys.length || keys.some((key) => !Object.hasOwn(record, key)))) {
    invalid(field + ' fields');
  }
  return record;
}

function validateCassette(value: unknown, sanitize: boolean): Cassette {
  const root = object(value, ['version', 'redact', 'events'], 'root');
  if (root.version !== 1) invalid('version (expected 1)');
  const redact = object(root.redact, ['headers', 'jsonPointers'], 'redact');
  if (!Array.isArray(redact.headers) || !Array.isArray(redact.jsonPointers)) invalid('redact lists');
  const sensitive = new Set<string>();
  for (const name of redact.headers) {
    if (typeof name !== 'string') invalid('redact.headers');
    try {
      validateHeaderName(name);
    } catch {
      invalid('redact.headers');
    }
    sensitive.add(name.toLowerCase());
  }
  const jsonPointers: string[] = [];
  for (const pointer of redact.jsonPointers) {
    if (typeof pointer !== 'string' || (pointer !== '' && !/^\/(?:[^~]|~[01])*$/.test(pointer))) {
      invalid('redact.jsonPointers');
    }
    jsonPointers.push(pointer);
  }
  if (!Array.isArray(root.events)) invalid('events');
  const events = Array.from(root.events, (value, index): Cassette['events'][number] => {
    const field = 'events[' + index + ']';
    const keys = ['eventId', 'method', 'path', 'headers', 'rawBodyUtf8'];
    const event = object(value, null, field);
    const hasUpstream = Object.hasOwn(event, 'upstream');
    object(event, hasUpstream ? [...keys, 'upstream'] : keys, field);
    const { eventId, method, path, rawBodyUtf8 } = event;
    if (typeof eventId !== 'string' || !eventId.trim() || /[\s\u0000-\u001f\u007f]/.test(eventId)) invalid(field + '.eventId');
    if (method !== 'POST') invalid(field + '.method (expected POST)');
    if (typeof path !== 'string' || !isCassettePath(path)) invalid(field + '.path');
    if (typeof rawBodyUtf8 !== 'string' || !rawBodyUtf8.isWellFormed()) invalid(field + '.rawBodyUtf8');
    try {
      JSON.parse(rawBodyUtf8);
    } catch {
      invalid(field + '.rawBodyUtf8 (expected JSON)');
    }

    const headerEntries: [string, string][] = [];
    const headerNames = new Set<string>();
    for (const [name, header] of Object.entries(object(event.headers, null, field + '.headers'))) {
      if (typeof header !== 'string') invalid(field + '.headers');
      try {
        validateHeaderName(name);
        validateHeaderValue(name, header);
      } catch {
        invalid(field + '.headers');
      }
      const lowerName = name.toLowerCase();
      if (headerNames.has(lowerName)) invalid(field + '.headers (duplicate header name)');
      headerNames.add(lowerName);
      headerEntries.push([lowerName, header]);
    }
    const headers = Object.fromEntries(headerEntries);
    const result = redactHeaders(headers, [...sensitive]);
    for (const name of result.redacted) {
      // Older v1 files could carry these newly defaulted headers. Scrub them on load.
      if (!sanitize && !additionalWebhookHeaders.includes(name) &&
          (headers[name] !== REDACTED || !sensitive.has(name))) {
        invalid(field + '.headers (unredacted sensitive header or missing redaction entry)');
      }
      sensitive.add(name);
    }
    const delivery: Cassette['events'][number] = { eventId, method, path, headers: result.headers, rawBodyUtf8 };
    if (!hasUpstream) return delivery;
    const { outcome, status } = object(event.upstream, ['outcome', 'status'], field + '.upstream');
    const isHttpStatus = typeof status === 'number' && Number.isInteger(status) && status >= 100 && status <= 999;
    if (outcome === 'response' && isHttpStatus) {
      return { ...delivery, upstream: { outcome, status } };
    }
    if (outcome === 'timeout' && status === null) {
      return { ...delivery, upstream: { outcome, status } };
    }
    if ((outcome === 'upstream_error' || outcome === 'client_aborted') && (status === null || isHttpStatus)) {
      return { ...delivery, upstream: { outcome, status } };
    }
    return invalid(field + '.upstream outcome or status');
  });
  return { version: 1, redact: { headers: [...sensitive].sort(), jsonPointers }, events };
}

export async function saveCassette(path: string, cassette: Cassette): Promise<void> {
  const json = JSON.stringify(validateCassette(cassette, true), null, 2) + '\n';
  const temporary = join(dirname(path), '.' + basename(path) + '.' + randomUUID() + '.tmp');
  await writeFile(temporary, json, { encoding: 'utf8', flag: 'wx', mode: 0o600 }).catch(async (error) => {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') await unlink(temporary).catch(() => {});
    throw error;
  });
  try {
    await rename(temporary, path);
  } catch (error) {
    await unlink(temporary).catch(() => {});
    throw error;
  }
}

export async function loadCassette(path: string): Promise<Cassette> {
  const bytes = await readFile(path);
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    throw new TypeError('Cassette file must contain valid UTF-8 JSON');
  }
  return validateCassette(value, false);
}

export function toReplayPlan(cassette: Cassette, signer?: SignerConfig): ReplayPlan {
  const safe = validateCassette(cassette, true);
  const excluded = new Set([...replayFramingHeaders, ...safe.redact.headers]);
  return {
    mode: 'sequential',
    cassette: {
      ...safe,
      events: safe.events.map((event) => ({
        ...event,
        headers: Object.fromEntries(Object.entries(event.headers).filter(([name]) => !excluded.has(name))),
      })),
    },
    deliveries: safe.events.map((_, eventIndex) => ({ eventIndex, sequence: eventIndex })),
    signer,
  };
}
