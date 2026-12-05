import type { Json } from './invariant/probe.ts';
import { legacyGitHubSignatureHeader, providerSigningHeaders } from './signing/hmac.ts';

export const REDACTED = '[REDACTED]';
const gitLabTokenHeader = 'x-gitlab-token';
export const additionalWebhookHeaders: readonly string[] = [gitLabTokenHeader, legacyGitHubSignatureHeader];
export const defaultSensitiveHeaders = [
  'authorization', 'proxy-authorization', 'cookie', 'set-cookie', 'x-api-key',
  gitLabTokenHeader, ...providerSigningHeaders,
];

const sensitiveFields = [
  'secret', 'signingsecret', 'clientsecret', 'token', 'password', 'apikey',
  'accesstoken', 'refreshtoken', 'authtoken', 'bearertoken', 'credentials',
];

export function escapePointer(key: string): string {
  return key.replaceAll('~', '~0').replaceAll('/', '~1');
}

export function createInvariantRedactor(
  headerNames: readonly string[],
  pointers: readonly string[],
  signingSecret?: string,
) {
  const normalize = (key: string) => key.toLowerCase().replace(/[-_]/g, '');
  const names = new Set([...defaultSensitiveHeaders, ...headerNames, ...sensitiveFields].map(normalize));
  const matchesSecret = (value: string) => Boolean(signingSecret && value.includes(signingSecret));

  function sensitive(value: Json, pointer: string, includeStrings = false): boolean {
    if (value === REDACTED || pointers.some((path) => pointer === path || pointer.startsWith(path + '/')) ||
        (pointer !== '' && pointer.slice(1).split('/').some((token) =>
          names.has(normalize(token.replaceAll('~1', '/').replaceAll('~0', '~')))))) return true;
    if (typeof value === 'string') return includeStrings || matchesSecret(value);
    if (value === null || typeof value !== 'object') return false;
    return Object.entries(value).some(([key, child]) => matchesSecret(key) ||
      sensitive(child, pointer + '/' + escapePointer(key), includeStrings));
  }
  return sensitive;
}
