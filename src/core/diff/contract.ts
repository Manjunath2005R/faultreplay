import type { Json } from '../invariant/probe.ts';

export type ContractSchema =
  | { kind: 'null' | 'boolean' | 'string' | 'integer' | 'float' }
  | { kind: 'object'; fields: Record<string, ContractSchema> }
  | { kind: 'array'; elements: ContractSchema[] };

export interface ContractDiff {
  pointer: string;
  reason: 'missing' | 'extra' | 'type' | 'insufficient_evidence';
  expected?: ContractSchema;
  actual?: ContractSchema;
}

type StatusComparison = { expected: number; actual: number | null };

export interface ContractOptions {
  strict?: boolean;
  ignoredPointers?: readonly string[];
  status?: StatusComparison;
}

export interface ContractResult {
  verdict: 'pass' | 'fail' | 'inconclusive';
  diffs: ContractDiff[];
  /** HTTP status differences are separate from the JSON document. */
  status: StatusComparison | null;
}

type JsonObject = Record<string, Json>;

function isObject(value: Json): value is JsonObject {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function kind(value: Json): ContractSchema['kind'] {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  if (typeof value === 'number') return Number.isInteger(value) ? 'integer' : 'float';
  if (typeof value === 'string') return 'string';
  return typeof value === 'boolean' ? 'boolean' : 'object';
}

function schema(value: Json): ContractSchema {
  if (isObject(value)) {
    return { kind: 'object', fields: Object.fromEntries(Object.keys(value).sort().map((key) => [key, schema(value[key])])) };
  }
  if (Array.isArray(value)) {
    const shapes = new Map(value.map((item) => {
      const element = schema(item);
      return [JSON.stringify(element), element] as const;
    }));
    return { kind: 'array', elements: [...shapes.keys()].sort().map((key) => shapes.get(key)!) };
  }
  return { kind: kind(value) as Exclude<ContractSchema['kind'], 'object' | 'array'> };
}

function child(pointer: string, key: string): string {
  return pointer + '/' + key.replaceAll('~', '~0').replaceAll('/', '~1');
}

export function diffContract(expected: Json, actual: Json, options: ContractOptions = {}): ContractResult {
  const { strict = false } = options;
  const ignored = new Set(options.ignoredPointers);
  for (const pointer of ignored) {
    if (pointer !== '' && (!pointer.startsWith('/') || /~(?![01])/.test(pointer))) {
      throw new TypeError('Invalid ignored JSON Pointer');
    }
  }

  function rank(diffs: ContractDiff[]): number {
    if (diffs.some(({ reason }) => reason !== 'insufficient_evidence' && (reason !== 'extra' || strict))) return 2;
    return diffs.some(({ reason }) => reason === 'insufficient_evidence') ? 1 : 0;
  }

  function compareArrays(baseline: Json[], candidate: Json[], pointer: string): ContractDiff[] {
    if (!baseline.length || !candidate.length) return [{ pointer, reason: 'insufficient_evidence' }];

    const diffs: ContractDiff[] = [];
    const witnessed = new Set<number>();
    const baselineShapes = new Map(baseline.map((value) => [JSON.stringify(schema(value)), value]));
    const shapes = [...baselineShapes.keys()].sort().map((key) => baselineShapes.get(key)!);
    for (const [index, value] of candidate.entries()) {
      const at = child(pointer, String(index));
      let best: ContractDiff[] | undefined;
      for (const [shapeIndex, shape] of shapes.entries()) {
        const changes = compare(shape, value, at);
        const severity = rank(changes);
        if (severity < 2) witnessed.add(shapeIndex);
        if (!best || severity < rank(best) || (severity === rank(best) && changes.length < best.length)) {
          best = changes;
        }
        if (!strict && best.length === 0) break;
      }
      diffs.push(...best!);
    }
    if (strict && witnessed.size !== shapes.length) {
      diffs.push({ pointer, reason: 'type', expected: schema(baseline), actual: schema(candidate) });
    }
    return diffs;
  }

  function compare(baseline: Json, candidate: Json, pointer: string): ContractDiff[] {
    if (ignored.has(pointer)) return [];
    if (isObject(baseline) && isObject(candidate)) {
      const keys = new Set([...Object.keys(baseline), ...Object.keys(candidate)]);
      const diffs: ContractDiff[] = [];
      for (const key of keys) {
        const at = child(pointer, key);
        if (ignored.has(at)) continue;
        if (!Object.hasOwn(candidate, key)) diffs.push({ pointer: at, reason: 'missing', expected: schema(baseline[key]) });
        else if (!Object.hasOwn(baseline, key)) diffs.push({ pointer: at, reason: 'extra', actual: schema(candidate[key]) });
        else diffs.push(...compare(baseline[key], candidate[key], at));
      }
      return diffs;
    }
    if (Array.isArray(baseline) && Array.isArray(candidate)) return compareArrays(baseline, candidate, pointer);
    const expectedKind = kind(baseline);
    const actualKind = kind(candidate);
    if (expectedKind === actualKind || (!strict && expectedKind === 'float' && actualKind === 'integer')) return [];
    return [{ pointer, reason: 'type', expected: schema(baseline), actual: schema(candidate) }];
  }

  const diffs = compare(expected, actual, '').sort((a, b) => a.pointer < b.pointer ? -1 : a.pointer > b.pointer ? 1 : 0);
  const status = options.status && options.status.expected !== options.status.actual ? options.status : null;
  const severity = rank(diffs);
  return { verdict: status || severity === 2 ? 'fail' : severity === 1 ? 'inconclusive' : 'pass', diffs, status };
}
