import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { validateHeaderName } from 'node:http';
import { resolve } from 'node:path';
import process from 'node:process';
import { isDeepStrictEqual, parseArgs } from 'node:util';
import type { ParseArgsConfig } from 'node:util';
import { loadCassette, saveCassette, toReplayPlan } from '../core/cassette/store.ts';
import { runReplay } from '../core/chaos/replay.ts';
import { diffContract } from '../core/diff/contract.ts';
import { exportRepro } from '../core/export/repro.ts';
import { readBoundedResponse } from '../core/http/response.ts';
import type { Json } from '../core/invariant/probe.ts';
import { createRecorder, recorderCaptureDefaults } from '../core/recorder/proxy.ts';
import { cassetteDigest, isCheckList, isPointer, isProvider, isReplayReport, safeReplayResult, timerMax } from './replay-report.ts';
import type { ReplayReport, ReplayScenario } from './replay-report.ts';

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  env: Readonly<NodeJS.ProcessEnv>;
  signal?: AbortSignal;
}

const help = {
  record: `Usage: faultreplay record --target <http-origin> --out <cassette.json> [options]

Capture JSON POSTs on loopback and save the cassette on SIGINT or SIGTERM.
  --port <number>           Listen on this port (default: 0, an ephemeral port).
  --redact-header <name>    Redact this additional header (repeatable).
  --max-captured-bytes <number>      Retained capture byte limit (default: ${recorderCaptureDefaults.maxCapturedBytes}).
  --max-recorded-events <number>     Capture event limit (default: ${recorderCaptureDefaults.maxRecordedEvents}).
  --max-in-flight-requests <number>  Concurrent request limit (default: ${recorderCaptureDefaults.maxInFlightRequests}).
  --json                    Emit one JSON object per lifecycle event.
  --help                    Show this command's help.
`,
  replay: `Usage: faultreplay replay --cassette <file> --target <http-origin> [options]

Replay captured deliveries and verify optional business state.
  --mode <mode>                 sequential (default), concurrent, or scheduled.
  --concurrency <number>        Concurrent or scheduled in-flight cap (default: 1).
  --seed <uint32>               Scheduled replay seed (default: 0).
  --max-delay-ms <number>       Maximum scheduled gap in ms (default: 0).
  --timeout-ms <number>         Timeout per delivery or state request (default: 5000).
  --allow-non-loopback          Allow an HTTP(S) origin outside loopback.
  --signing-provider <name>     standard-webhooks, stripe, or hmac-sha256.
  --signing-secret-env <name>   Read the signing key from this environment variable.
  --signing-tolerance-seconds <number>  Signing tolerance (default: 300).
  --checks <file>               Read a JSON array of HTTP invariants instead of inline state flags.
  --state-path <path>           Same-origin state endpoint path, such as /state.
  --state-pointer <pointer>     JSON Pointer (empty string selects the whole document).
  --state-compare <mode>        value (default) or delta.
  --state-expected <json>       Expected final value or numeric delta.
  --report <file>               Save a JSON replay report for export.
  --json                        Print the replay report as JSON.
  --help                        Show this command's help.

Exit codes: 0 deliveries and checks passed, 1 delivery or check failed, 2 invalid usage or input error.
`,
  diff: `Usage: faultreplay diff --baseline <file-or-url> --candidate <file-or-url> [options]

Compare JSON files or HTTP(S) responses. For two responses, compare HTTP status separately.
  --strict                  Require exact contract compatibility.
  --ignore <pointer>        Ignore this JSON Pointer (repeatable).
  --json                    Emit the JSON contract result.
  --help                    Show this command's help.

Exit codes: 0 compatible, 1 breaking, 2 invalid usage or input error, 3 inconclusive.
`,
  export: `Usage: faultreplay export --cassette <file> --report <file> (--out-dir <dir> | --format <format>) [options]

Render a deterministic repro from a cassette and its replay report.
  --out-dir <dir>               Write repro.test.mjs, repro.sh, and repro.md.
  --format <format>             Print one of node, sh, or md to stdout.
  --mode <mode>                 verify-fix requires HTTP 2xx (default).
                                reproduce-incident matches statuses in the replay report.
  --checks <file>               Read original HTTP invariant definitions as a JSON array.
  --help                        Show this command's help.

Exit codes: 0 exported, 2 invalid usage or input/output error.
`,
};

const mainHelp = `Usage: faultreplay <command> [options]

  record       Capture redacted webhook requests through a loopback proxy.
  replay       Replay captured deliveries and verify business state.
  diff         Compare baseline and candidate JSON contracts.
  export       Export a Node test, cURL script, and Markdown fix brief.
  --help       Show this help.
  --version    Print the installed version.

Run faultreplay <command> --help for command options.
`;

class CliError extends Error {}

const commonOptions = { help: { type: 'boolean' }, json: { type: 'boolean' } } as const;
const recordOptions = {
  ...commonOptions,
  target: { type: 'string' },
  out: { type: 'string' },
  port: { type: 'string' },
  'redact-header': { type: 'string', multiple: true },
  'max-captured-bytes': { type: 'string' },
  'max-recorded-events': { type: 'string' },
  'max-in-flight-requests': { type: 'string' },
} as const;
const diffOptions = {
  ...commonOptions,
  baseline: { type: 'string' },
  candidate: { type: 'string' },
  strict: { type: 'boolean' },
  ignore: { type: 'string', multiple: true },
} as const;
const replayOptions = {
  ...commonOptions,
  cassette: { type: 'string' },
  target: { type: 'string' },
  mode: { type: 'string' },
  concurrency: { type: 'string' },
  seed: { type: 'string' },
  'max-delay-ms': { type: 'string' },
  'timeout-ms': { type: 'string' },
  'allow-non-loopback': { type: 'boolean' },
  'signing-provider': { type: 'string' },
  'signing-secret-env': { type: 'string' },
  'signing-tolerance-seconds': { type: 'string' },
  checks: { type: 'string' },
  'state-path': { type: 'string' },
  'state-pointer': { type: 'string' },
  'state-compare': { type: 'string' },
  'state-expected': { type: 'string' },
  report: { type: 'string' },
} as const;
const exportOptions = {
  help: { type: 'boolean' },
  cassette: { type: 'string' },
  report: { type: 'string' },
  'out-dir': { type: 'string' },
  format: { type: 'string' },
  mode: { type: 'string' },
  checks: { type: 'string' },
} as const;

function parse<const Options extends NonNullable<ParseArgsConfig['options']>>(args: string[], options: Options) {
  try {
    return parseArgs({ args, options, strict: true, allowPositionals: false }).values;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ERR_PARSE_ARGS_UNKNOWN_OPTION') throw new CliError('Unknown option.');
    if (code === 'ERR_PARSE_ARGS_UNEXPECTED_POSITIONAL') throw new CliError('Unexpected positional argument.');
    throw new CliError('Invalid option value.');
  }
}

function required(value: string | undefined, option: string): string {
  if (!value?.trim()) throw new CliError(`--${option} is required.`);
  return value;
}

function untilAborted(signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.resolve();
  return new Promise((resolve) => signal?.addEventListener('abort', () => resolve(), { once: true }));
}

async function record(args: string[], io: CliIo): Promise<number> {
  const flags = parse(args, recordOptions);
  if (flags.help) {
    io.stdout(help.record);
    return 0;
  }
  const target = required(flags.target, 'target');
  const output = resolve(required(flags.out, 'out'));
  let upstream: URL;
  try {
    upstream = new URL(target);
  } catch {
    throw new CliError('--target must be an HTTP origin without credentials.');
  }
  if (upstream.protocol !== 'http:' || upstream.username || upstream.password || upstream.pathname !== '/' ||
      upstream.search || upstream.hash) {
    throw new CliError('--target must be an HTTP origin without credentials.');
  }
  const portText = flags.port ?? '0';
  const port = Number(portText);
  if (!/^\d+$/.test(portText) || port > 65_535) throw new CliError('--port must be an integer from 0 to 65535.');
  const sensitiveHeaders = flags['redact-header'] ?? [];
  try {
    sensitiveHeaders.forEach((name) => validateHeaderName(name));
  } catch {
    throw new CliError('--redact-header must be a valid header name.');
  }

  const recorder = createRecorder({
    upstream, port, sensitiveHeaders,
    maxCapturedBytes: numberOption(flags['max-captured-bytes'], 'max-captured-bytes',
      recorderCaptureDefaults.maxCapturedBytes, 1, Number.MAX_SAFE_INTEGER),
    maxRecordedEvents: numberOption(flags['max-recorded-events'], 'max-recorded-events',
      recorderCaptureDefaults.maxRecordedEvents, 1, Number.MAX_SAFE_INTEGER),
    maxInFlightRequests: numberOption(flags['max-in-flight-requests'], 'max-in-flight-requests',
      recorderCaptureDefaults.maxInFlightRequests, 1, Number.MAX_SAFE_INTEGER),
  });
  try {
    const url = (await recorder.start()).origin;
    io.stdout(flags.json ? JSON.stringify({ event: 'listening', url }) + '\n' : `Listening at ${url}\n`);
    await untilAborted(io.signal);
  } finally {
    await recorder.stop();
  }
  try {
    await saveCassette(output, recorder.cassette);
  } catch {
    throw new CliError('Could not save the cassette. Check the --out path and permissions.');
  }
  const count = recorder.cassette.events.length;
  io.stdout(flags.json ? JSON.stringify({ event: 'captured', count }) + '\n' :
    `Captured ${count} ${count === 1 ? 'event' : 'events'}.\n`);
  return 0;
}

async function readDiffInput(input: string, label: string, signal?: AbortSignal) {
  let text: string;
  let status: number | undefined;
  try {
    if (/^https?:\/\//i.test(input)) {
      const url = new URL(input);
      if (url.username || url.password) throw new Error();
      const timeout = AbortSignal.timeout(5_000);
      const response = await fetch(url, { redirect: 'manual', signal: signal ? AbortSignal.any([signal, timeout]) : timeout });
      status = response.status;
      text = await readBoundedResponse(response);
    } else {
      const bytes = await readFile(resolve(input), { signal });
      text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    }
  } catch {
    throw new CliError(`Could not read the --${label} JSON input. Check the path or HTTP(S) URL.`);
  }
  try {
    return { json: JSON.parse(text) as Json, status };
  } catch {
    throw new CliError(`The --${label} input must contain valid JSON.`);
  }
}

async function diff(args: string[], io: CliIo): Promise<number> {
  const flags = parse(args, diffOptions);
  if (flags.help) {
    io.stdout(help.diff);
    return 0;
  }
  const baseline = required(flags.baseline, 'baseline');
  const candidate = required(flags.candidate, 'candidate');
  if (flags.ignore?.some((pointer) => !isPointer(pointer))) {
    throw new CliError('--ignore requires a valid JSON Pointer.');
  }
  const expected = await readDiffInput(baseline, 'baseline', io.signal);
  const actual = await readDiffInput(candidate, 'candidate', io.signal);
  const status = expected.status === undefined || actual.status === undefined ? undefined :
    { expected: expected.status, actual: actual.status };
  const result = diffContract(expected.json, actual.json, { strict: flags.strict, ignoredPointers: flags.ignore, status });
  if (flags.json) {
    io.stdout(JSON.stringify(result) + '\n');
  } else {
    const lines = [`Contract ${result.verdict}`];
    for (const { pointer, reason } of result.diffs) lines.push(`${JSON.stringify(pointer)} ${reason}`);
    if (result.status) lines.push(`HTTP status expected ${result.status.expected}, received ${result.status.actual}`);
    io.stdout(lines.join('\n') + '\n');
  }
  return { pass: 0, fail: 1, inconclusive: 3 }[result.verdict];
}

function replayTarget(input: string, allowNonLoopback: boolean): URL {
  const url = URL.parse(input);
  if (!url || !['http:', 'https:'].includes(url.protocol) || url.username || url.password ||
      url.pathname !== '/' || url.search || url.hash) {
    throw new CliError('--target must be an HTTP(S) origin without credentials.');
  }
  if (!allowNonLoopback && !['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)) {
    throw new CliError('--target must be loopback unless --allow-non-loopback is specified.');
  }
  return url;
}

function numberOption(raw: string | undefined, flag: string, fallback: number, min: number, max: number): number {
  if (raw === undefined) return fallback;
  const value = Number(raw);
  if (!/^\d+$/.test(raw) || !Number.isSafeInteger(value) || value < min || value > max) {
    throw new CliError(`--${flag} must be an integer from ${min} to ${max}.`);
  }
  return value;
}

function parseScenario(flags: ReturnType<typeof parse<typeof replayOptions>>): ReplayScenario {
  const mode = flags.mode ?? 'sequential';
  if (mode !== 'sequential' && mode !== 'concurrent' && mode !== 'scheduled') {
    throw new CliError('--mode must be sequential, concurrent, or scheduled.');
  }
  if (mode !== 'scheduled' && (flags.seed !== undefined || flags['max-delay-ms'] !== undefined)) {
    throw new CliError('--seed and --max-delay-ms require --mode scheduled.');
  }
  const concurrency = numberOption(flags.concurrency, 'concurrency', 1, 1, Number.MAX_SAFE_INTEGER);
  if (mode === 'sequential') {
    if (concurrency !== 1) throw new CliError('--concurrency above 1 requires --mode concurrent or scheduled.');
    return { mode };
  }
  if (mode === 'concurrent') return { mode, concurrency };
  return { mode, concurrency, seed: numberOption(flags.seed, 'seed', 0, 0, 0xffff_ffff),
    maxDelayMs: numberOption(flags['max-delay-ms'], 'max-delay-ms', 0, 0, timerMax) };
}

async function readReplayChecks(flags: ReturnType<typeof parse<typeof replayOptions>>) {
  const { 'state-path': path, 'state-pointer': pointer, 'state-compare': compare, 'state-expected': raw } = flags;
  if (flags.checks !== undefined) {
    if ([path, pointer, compare, raw].some((value) => value !== undefined)) {
      throw new CliError('Use either --checks or inline --state-* flags.');
    }
    const checks = await readJsonFile(required(flags.checks, 'checks'), 'checks');
    if (!isCheckList(checks) || checks.length === 0 ||
        checks.some((check) => check.compare === 'delta' && typeof check.expected !== 'number')) {
      throw new CliError('--checks must contain a nonempty array of HTTP invariant definitions with numeric deltas.');
    }
    return checks;
  }
  if (path === undefined && pointer === undefined && compare === undefined && raw === undefined) return [];
  if (path === undefined || pointer === undefined || raw === undefined) {
    throw new CliError('State verification requires --state-path, --state-pointer, and --state-expected.');
  }
  let expected: unknown;
  try {
    expected = JSON.parse(raw);
  } catch {
    throw new CliError('--state-expected must contain valid JSON.');
  }
  const checks: unknown = [{ probe: { kind: 'http', path }, pointer, compare: compare ?? 'value', expected }];
  if (!isCheckList(checks)) throw new CliError('Use a path-only --state-path, valid JSON --state-pointer and --state-expected, and value or delta for --state-compare.');
  if (compare === 'delta' && typeof expected !== 'number') throw new CliError('A delta requires a numeric --state-expected.');
  return checks;
}

async function readCassette(file: string) {
  try {
    return await loadCassette(resolve(file));
  } catch {
    throw new CliError('Could not read a valid cassette from --cassette.');
  }
}

async function replay(args: string[], io: CliIo): Promise<number> {
  const flags = parse(args, replayOptions);
  if (flags.help) {
    io.stdout(help.replay);
    return 0;
  }
  const file = required(flags.cassette, 'cassette');
  const baseUrl = replayTarget(required(flags.target, 'target'), flags['allow-non-loopback'] ?? false);
  const scenario = parseScenario(flags);
  const timeoutMs = numberOption(flags['timeout-ms'], 'timeout-ms', 5_000, 1, timerMax);
  const reportFile = flags.report === undefined ? undefined : resolve(required(flags.report, 'report'));
  if (reportFile === resolve(file)) throw new CliError('--report must differ from --cassette.');
  const checks = await readReplayChecks(flags);

  const provider = flags['signing-provider'];
  const reference = flags['signing-secret-env'];
  const tolerance = flags['signing-tolerance-seconds'];
  let signing: ReplayReport['signing'] = null;
  let secret: string | undefined;
  if (provider !== undefined || reference !== undefined || tolerance !== undefined) {
    if (!isProvider(provider)) throw new CliError('--signing-provider must be standard-webhooks, stripe, or hmac-sha256.');
    if (!reference || !/^[a-z_][a-z0-9_]*$/i.test(reference)) {
      throw new CliError('--signing-secret-env requires an environment variable name.');
    }
    secret = Object.hasOwn(io.env, reference) ? io.env[reference] : undefined;
    if (!secret?.trim()) throw new CliError('--signing-secret-env must name a set, nonempty environment variable.');
    signing = { provider, toleranceSeconds: numberOption(tolerance, 'signing-tolerance-seconds', 300, 0, Number.MAX_SAFE_INTEGER) };
  }

  if (secret && checks.some((check) => check.pointer.includes(secret) ||
      (check.probe.kind === 'http' && check.probe.path.includes(secret)))) {
    throw new CliError('Keep the signing key out of the state path and JSON Pointer.');
  }
  const cassette = await readCassette(file);
  if (secret) {
    const escaped = JSON.stringify(secret).slice(1, -1);
    if (JSON.stringify(cassette).includes(escaped) || cassette.events.some(({ rawBodyUtf8 }) =>
      JSON.stringify(JSON.parse(rawBodyUtf8)).includes(escaped))) {
      throw new CliError('Remove the signing key from the cassette before replaying it.');
    }
  }
  const signer = signing && reference ? { ...signing, secretRefs: [reference] as const } : undefined;
  const plan = { ...toReplayPlan(cassette, signer), ...scenario };
  const result = await runReplay(plan, {
    baseUrl, timeoutMs, signal: io.signal, invariants: checks,
    resolveSecret: (name) => name === reference ? secret : undefined,
  }).catch(() => { throw new CliError('Could not run replay. Check the cassette and signing configuration.'); });
  if (result.attempts.length !== plan.deliveries.length) throw new CliError('Replay stopped before all deliveries completed.');
  const report: ReplayReport = { version: 1, cassetteDigest: cassetteDigest(cassette), scenario, timeoutMs, signing,
    ...safeReplayResult(result, checks, cassette, secret) };
  const json = JSON.stringify(report, null, 2) + '\n';
  if (reportFile) {
    await writeFile(reportFile, json, { mode: 0o600 }).catch(() => {
      throw new CliError('Could not save the replay report. Check the --report path and permissions.');
    });
  }
  const deliveryFailures = result.attempts.filter((attempt) => attempt.failureReason !== null).length;
  const checkFailures = result.invariants.filter((check) => !check.passed).length;
  const failed = deliveryFailures > 0 || checkFailures > 0;
  io.stdout(flags.json ? json : `Replay ${failed ? 'failed' : 'passed'}. ` +
    `${result.attempts.length} deliveries (${deliveryFailures} failed), ` +
    `${result.invariants.length} state checks (${checkFailures} failed).\n`);
  return failed ? 1 : 0;
}

async function readJsonFile(file: string, label: string): Promise<unknown> {
  try {
    const bytes = await readFile(resolve(file));
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    throw new CliError(`Could not read valid JSON from --${label}.`);
  }
}

async function exportArtifacts(args: string[], io: CliIo): Promise<number> {
  const flags = parse(args, exportOptions);
  if (flags.help) {
    io.stdout(help.export);
    return 0;
  }
  const cassetteFile = required(flags.cassette, 'cassette');
  const reportFile = required(flags.report, 'report');
  const out = flags['out-dir'] === undefined ? undefined : required(flags['out-dir'], 'out-dir');
  const format = flags.format;
  if ((out === undefined) === (format === undefined)) throw new CliError('Specify either --out-dir or --format.');
  if (format !== undefined && format !== 'node' && format !== 'sh' && format !== 'md') {
    throw new CliError('--format must be node, sh, or md.');
  }
  const mode = flags.mode ?? 'verify-fix';
  if (mode !== 'verify-fix' && mode !== 'reproduce-incident') {
    throw new CliError('--mode must be verify-fix or reproduce-incident.');
  }

  const cassette = await readCassette(cassetteFile);
  const report = await readJsonFile(reportFile, 'report');
  if (!isReplayReport(report, cassette)) throw new CliError('--report must be a valid replay report for this cassette.');
  const suppliedChecks = flags.checks === undefined ? undefined : await readJsonFile(required(flags.checks, 'checks'), 'checks');
  if (suppliedChecks !== undefined && !isCheckList(suppliedChecks)) {
    throw new CliError('--checks must contain an array of HTTP invariant definitions.');
  }
  if (suppliedChecks && report.checks?.length && !isDeepStrictEqual(suppliedChecks, report.checks)) {
    throw new CliError('--checks must match the invariant definitions saved in --report.');
  }
  const signer = report.signing ? { provider: report.signing.provider, toleranceSeconds: report.signing.toleranceSeconds,
    secretRefs: ['FAULTREPLAY_WEBHOOK_SECRET'] as const } : undefined;
  const { cassette: replayCassette, deliveries } = toReplayPlan(cassette, signer);
  const plan = { ...report.scenario, cassette: replayCassette, deliveries, signer };
  const bundle = exportRepro(plan, report, suppliedChecks ?? report.checks, report.timeoutMs, mode);
  if (format) {
    io.stdout({ node: bundle.nodeTest, sh: bundle.curl, md: bundle.agentFixBriefMarkdown }[format]);
    return 0;
  }
  if (out) {
    try {
      await mkdir(out, { recursive: true });
      await Promise.all([
        writeFile(resolve(out, 'repro.test.mjs'), bundle.nodeTest, { mode: 0o600 }),
        writeFile(resolve(out, 'repro.sh'), bundle.curl, { mode: 0o700 }),
        writeFile(resolve(out, 'repro.md'), bundle.agentFixBriefMarkdown, { mode: 0o600 }),
      ]);
    } catch {
      throw new CliError('Could not write the repro artifacts. Check the --out-dir path and permissions.');
    }
  }
  return 0;
}

export async function runCli(argv: string[], io: CliIo): Promise<number> {
  const [command, ...args] = argv;
  try {
    if (argv.length === 0 || (command === '--help' && args.length === 0)) {
      io.stdout(mainHelp);
      return 0;
    }
    if (command === '--version' && args.length === 0) {
      const { version } = JSON.parse(await readFile(new URL('../../package.json', import.meta.url), 'utf8'));
      io.stdout(version + '\n');
      return 0;
    }
    if (command === 'record') return await record(args, io);
    if (command === 'replay') return await replay(args, io);
    if (command === 'diff') return await diff(args, io);
    if (command === 'export') return await exportArtifacts(args, io);
    throw new CliError(command.startsWith('-') ? 'Unknown option or unexpected arguments.' : 'Unknown command.');
  } catch (error) {
    const helpCommand = command && Object.hasOwn(help, command) ? ` ${command}` : '';
    const message = error instanceof CliError ? error.message : 'Command failed.';
    io.stderr(`${message} Run faultreplay${helpCommand} --help for usage.\n`);
    return 2;
  }
}

if (import.meta.main) {
  const stop = new AbortController();
  const abort = () => stop.abort();
  process.on('SIGINT', abort);
  process.on('SIGTERM', abort);
  try {
    process.exitCode = await runCli(process.argv.slice(2), {
      stdout: (text) => { process.stdout.write(text); },
      stderr: (text) => { process.stderr.write(text); },
      env: process.env,
      signal: stop.signal,
    });
  } finally {
    process.off('SIGINT', abort);
    process.off('SIGTERM', abort);
  }
}
