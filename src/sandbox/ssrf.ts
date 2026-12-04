import type { Server } from 'node:http';

export const RECEIVER_HOST = '127.0.0.1';

/** Client input selects a fixture ID. It never represents a network location. */
export function validateSandboxTarget(target: unknown) {
  if (target === 'payment' || target === 'order') return target;
  throw new TypeError('Expected a bundled target ID (payment or order)');
}

/** The only replay origin comes directly from our newly bound receiver. */
export function receiverOrigin(receiver: Server): URL {
  const address = receiver.address();
  if (!address || typeof address === 'string' || address.family !== 'IPv4' ||
      address.address !== RECEIVER_HOST || !Number.isInteger(address.port) ||
      address.port < 1 || address.port > 65535) {
    throw new Error('Sandbox receiver is outside the permitted bind address');
  }
  return new URL(`http://${RECEIVER_HOST}:${address.port}/`);
}

export function requireDirectTransport(): void {
  // Core uses built-in fetch. Its process-wide proxy mode could reroute loopback traffic.
  const options = [...process.execArgv, process.env.NODE_OPTIONS ?? ''];
  if (process.env.NODE_USE_ENV_PROXY === '1' || options.some((option) => /--use[-_]env[-_]proxy\b/.test(option))) {
    throw new Error('Sandbox requires Node environment proxy mode to be disabled');
  }
}
