import { createHmac, timingSafeEqual } from 'node:crypto';

type Encoding = 'hex' | 'base64';

export type SignerConfig = {
  secretRefs: readonly [string, ...string[]];
  toleranceSeconds: number;
} & (
  | { provider: 'standard-webhooks' | 'stripe' }
  | {
    provider: 'hmac-sha256';
    headerName?: string;
    prefix?: string;
    encoding?: Encoding;
    /** Defaults to x-webhook-timestamp. Use null for body-only signing. */
    timestampHeader?: string | null;
    /** Use {body} once and {timestamp} once when timestamped. */
    template?: string;
  }
);

export interface SignerRuntime {
  resolveSecret: (reference: string) => string | undefined;
  nowSeconds?: () => number;
}

interface SigningMetadata {
  webhookId?: string;
  timestampSeconds?: number;
}

type Headers = Readonly<Record<string, string | string[] | undefined>>;

const DEFAULT_SIGNATURE_HEADER = 'x-webhook-signature';
const DEFAULT_TIMESTAMP_HEADER = 'x-webhook-timestamp';
const commonConfigKeys = ['provider', 'secretRefs', 'toleranceSeconds'];
const genericConfigKeys = ['headerName', 'prefix', 'encoding', 'timestampHeader', 'template'];

export const legacyGitHubSignatureHeader = 'x-hub-signature';
export const providerSigningHeaders: readonly string[] = [
  'webhook-id', 'webhook-timestamp', 'webhook-signature', 'stripe-signature',
  DEFAULT_SIGNATURE_HEADER, DEFAULT_TIMESTAMP_HEADER, legacyGitHubSignatureHeader, 'x-hub-signature-256',
];

function base64Bytes(value: string): Buffer | null {
  if (!value || /[^A-Za-z0-9+/=]/.test(value)) return null;
  const bytes = Buffer.from(value, 'base64');
  const canonical = bytes.toString('base64');
  return value === canonical || value === canonical.replace(/=+$/, '') ? bytes : null;
}

function resolveKey(provider: SignerConfig['provider'], reference: string, resolveSecret: SignerRuntime['resolveSecret']) {
  let secret: string | undefined;
  try {
    secret = resolveSecret(reference);
  } catch {
    throw new TypeError('Unable to resolve signing secret');
  }
  if (typeof secret !== 'string' || !secret.trim()) throw new TypeError('Missing or empty signing secret');
  if (provider !== 'standard-webhooks') return Buffer.from(secret, 'utf8');
  const key = secret.startsWith('whsec_') ? base64Bytes(secret.slice('whsec_'.length)) : null;
  if (!key?.length) throw new TypeError('Invalid Standard Webhooks signing secret');
  return key;
}

function headerName(name: string): string {
  if (typeof name !== 'string' || !name || /[^!#$%&'*+.^_\x60|~0-9A-Za-z-]/.test(name)) {
    throw new TypeError('Invalid signing header name');
  }
  return name.toLowerCase();
}

function configureGeneric(config: Extract<SignerConfig, { provider: 'hmac-sha256' }>) {
  const { headerName: signatureName = DEFAULT_SIGNATURE_HEADER, timestampHeader: timestampName = DEFAULT_TIMESTAMP_HEADER } = config;
  const signatureHeader = headerName(signatureName);
  const timestampHeader = timestampName === null ? null : headerName(timestampName);
  if (signatureHeader === timestampHeader) throw new TypeError('Signing headers must have distinct names');

  const { prefix = '', encoding = 'hex', template = timestampHeader ? '{timestamp}.{body}' : '{body}' } = config;
  if (typeof prefix !== 'string' || /[^\x21-\x7e]|,/.test(prefix)) {
    throw new TypeError('Invalid signature prefix');
  }
  if (encoding !== 'hex' && encoding !== 'base64') throw new TypeError('Invalid signature encoding');
  if (typeof template !== 'string') throw new TypeError('Invalid signing template');
  const parts = template.split(/(\{body\}|\{timestamp\})/);
  const bodyIndex = parts.indexOf('{body}');
  const timeIndex = parts.indexOf('{timestamp}');
  // A delimiter prevents moving digits between the timestamp and the raw body.
  const separator = parts.slice(Math.min(bodyIndex, timeIndex) + 1, Math.max(bodyIndex, timeIndex)).join('');
  if (bodyIndex === -1 || bodyIndex !== parts.lastIndexOf('{body}') ||
      (timestampHeader && (timeIndex === -1 || timeIndex !== parts.lastIndexOf('{timestamp}') ||
        !/\D/.test(separator))) ||
      (!timestampHeader && timeIndex !== -1) ||
      parts.some((part, index) => index % 2 === 0 && /[{}]/.test(part))) {
    throw new TypeError('Invalid signing template');
  }
  const beforeBody = parts.slice(0, bodyIndex).join('');
  const afterBody = parts.slice(bodyIndex + 1).join('');
  return { signatureHeader, timestampHeader, prefix, encoding, beforeBody, afterBody };
}

function checkedTimestamp(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new TypeError('Signing timestamp must be a nonnegative integer Unix second');
  }
  return value;
}

function parseTimestamp(value: string | undefined): number | undefined {
  if (value === undefined) return undefined;
  const seconds = Number(value);
  return Number.isSafeInteger(seconds) && seconds >= 0 && String(seconds) === value ? seconds : undefined;
}

function validWebhookId(id: unknown): id is string {
  return typeof id === 'string' && id.length > 0 && !/[^\x21-\x7e]|[.,]/.test(id);
}

function readHeader(headers: Headers, name: string): string | undefined {
  const entries = Object.entries(headers).filter(([key]) => key.toLowerCase() === name);
  const value = entries[0]?.[1];
  return entries.length === 1 && typeof value === 'string' ? value : undefined;
}

function digestBytes(value: string, encoding: Encoding): Buffer | null {
  if (encoding === 'hex') {
    return value.length === 64 && !/[^0-9a-f]/i.test(value) ? Buffer.from(value, 'hex') : null;
  }
  return value.length === 43 || value.length === 44 ? base64Bytes(value) : null;
}

/** Resolve runtime keys once. The returned signer exposes only signing and verification. */
export function createHmacSigner(config: SignerConfig, runtime: SignerRuntime) {
  const { provider, secretRefs, toleranceSeconds } = config;
  if (provider !== 'standard-webhooks' && provider !== 'stripe' && provider !== 'hmac-sha256') {
    throw new TypeError('Unknown signing provider');
  }
  const allowed = provider === 'hmac-sha256' ? [...commonConfigKeys, ...genericConfigKeys] : commonConfigKeys;
  if (Reflect.ownKeys(config).some((key) => typeof key !== 'string' || !allowed.includes(key))) {
    throw new TypeError('Unknown signing configuration field');
  }
  if (!Array.isArray(secretRefs) || !secretRefs.length ||
      Array.from(secretRefs).some((ref) => typeof ref !== 'string' || !ref.trim()) ||
      new Set(secretRefs).size !== secretRefs.length) {
    throw new TypeError('Signing secret references must be nonempty and unique');
  }
  if (!Number.isSafeInteger(toleranceSeconds) || toleranceSeconds < 0) {
    throw new TypeError('Signing tolerance must be a nonnegative integer');
  }
  const generic = provider === 'hmac-sha256' ? configureGeneric(config) : null;
  const { resolveSecret, nowSeconds = () => Math.floor(Date.now() / 1_000) } = runtime;
  if (typeof resolveSecret !== 'function') throw new TypeError('A signing secret resolver is required');
  if (typeof nowSeconds !== 'function') throw new TypeError('Invalid signing clock');
  const keys = secretRefs.map((ref) => resolveKey(provider, ref, resolveSecret));
  const timestamped = generic === null || generic.timestampHeader !== null;
  const encoding = generic?.encoding ?? (provider === 'standard-webhooks' ? 'base64' : 'hex');

  function clockSeconds(): number {
    let seconds: number;
    try {
      seconds = nowSeconds();
    } catch {
      throw new TypeError('Unable to read signing clock');
    }
    return checkedTimestamp(seconds);
  }

  function digests(body: Uint8Array, timestamp?: number, id?: string): Buffer[] {
    if (!(body instanceof Uint8Array)) throw new TypeError('Signing requires raw body bytes');
    const time = timestamp === undefined ? '' : String(timestamp);
    const prefix = generic ? generic.beforeBody.replace('{timestamp}', time) :
      provider === 'standard-webhooks' ? id + '.' + time + '.' : time + '.';
    const suffix = generic?.afterBody.replace('{timestamp}', time) ?? '';
    return keys.map((key) => createHmac('sha256', key).update(prefix, 'utf8').update(body).update(suffix, 'utf8').digest());
  }

  function sign(body: Uint8Array, metadata: SigningMetadata = {}): Record<string, string> {
    const { webhookId, timestampSeconds } = metadata;
    if (provider === 'standard-webhooks' && !validWebhookId(webhookId)) throw new TypeError('Invalid webhook ID');
    const timestamp = timestampSeconds !== undefined ? checkedTimestamp(timestampSeconds) :
      timestamped ? clockSeconds() : undefined;
    const signatures = digests(body, timestamp, webhookId).map((digest) => digest.toString(encoding));
    if (generic) {
      const headers = { [generic.signatureHeader]: signatures.map((signature) => generic.prefix + signature).join(',') };
      if (generic.timestampHeader) headers[generic.timestampHeader] = String(timestamp);
      return headers;
    }
    if (provider === 'stripe') {
      return { 'stripe-signature': ['t=' + timestamp, ...signatures.map((signature) => 'v1=' + signature)].join(',') };
    }
    return {
      'webhook-id': webhookId!,
      'webhook-timestamp': String(timestamp),
      'webhook-signature': signatures.map((signature) => 'v1,' + signature).join(' '),
    };
  }

  function verify(body: Uint8Array, headers: Headers): boolean {
    let timestamp: number | undefined;
    let id: string | undefined;
    let tokens: string[];
    let prefix: string;
    if (generic) {
      const header = readHeader(headers, generic.signatureHeader);
      if (!header) return false;
      tokens = header.split(',').map((token) => token.trim());
      prefix = generic.prefix;
      if (generic.timestampHeader) timestamp = parseTimestamp(readHeader(headers, generic.timestampHeader));
    } else if (provider === 'stripe') {
      const header = readHeader(headers, 'stripe-signature');
      if (!header) return false;
      tokens = header.split(',').map((token) => token.trim());
      const times = tokens.filter((token) => token.startsWith('t='));
      if (times.length !== 1) return false;
      timestamp = parseTimestamp(times[0].slice(2));
      prefix = 'v1=';
    } else {
      id = readHeader(headers, 'webhook-id');
      const header = readHeader(headers, 'webhook-signature');
      if (!validWebhookId(id) || !header) return false;
      timestamp = parseTimestamp(readHeader(headers, 'webhook-timestamp'));
      tokens = header.split(/[ \t]+/);
      prefix = 'v1,';
    }
    if (timestamped && (timestamp === undefined || Math.abs(clockSeconds() - timestamp) > toleranceSeconds)) {
      return false;
    }
    const expected = digests(body, timestamp, id);
    return tokens.some((token) => {
      if (!token.startsWith(prefix)) return false;
      const received = digestBytes(token.slice(prefix.length), encoding);
      return received !== null && expected.some((digest) =>
        received.length === digest.length && timingSafeEqual(received, digest));
    });
  }

  return { sign, verify };
}
