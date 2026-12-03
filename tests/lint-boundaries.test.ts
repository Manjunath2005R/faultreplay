import assert from 'node:assert/strict';
import { test } from 'node:test';
import { lintSourceText } from '../scripts/lint-boundaries.ts';

const coreFile = 'src/core/example.ts';
const boundaryReason = 'core cannot import cli or sandbox';
const sdkReason = 'AI SDK imports are forbidden in src/';

test('allows core-local and Node built-in imports', () => {
  assert.deepEqual(lintSourceText(coreFile, [
    "import { createRequire } from 'node:module';",
    "import './other.ts';",
    "export { result } from './result.ts';",
    "await import('node:fs');",
    'const req = createRequire(import.meta.url);',
    "req('node:crypto');",
    'req.resolve(`./result.ts`);',
    "createRequire(import.meta.url)('node:path');",
  ].join('\n')), []);
});

interface ImportForm {
  name: string;
  setup?: string[];
  load: (literal: string) => string;
  templates?: boolean;
}

const forms: ImportForm[] = [
  { name: 'static import', load: literal => `import ${literal};` },
  { name: 're-export', load: literal => `export * from ${literal};` },
  { name: 'dynamic import', load: literal => `import(${literal});`, templates: true },
  {
    name: 'bound named createRequire',
    setup: ["import { createRequire } from 'node:module';", 'const req = createRequire(import.meta.url);'],
    load: literal => `req(${literal});`,
    templates: true,
  },
  {
    name: 'bound aliased createRequire',
    setup: ["import { createRequire as makeReq } from 'module';", 'const req = makeReq(import.meta.url);'],
    load: literal => `req(${literal});`,
    templates: true,
  },
  {
    name: 'bound namespace createRequire',
    setup: ["import * as mod from 'node:module';", 'const req = mod.createRequire(import.meta.url);'],
    load: literal => `req(${literal});`,
    templates: true,
  },
  {
    name: 'bound default createRequire',
    setup: ["import modulePkg from 'module';", 'const req = modulePkg.createRequire(import.meta.url);'],
    load: literal => `req(${literal});`,
    templates: true,
  },
  {
    name: 'bound require.resolve',
    setup: ["import { createRequire } from 'module';", 'const req = createRequire(import.meta.url);'],
    load: literal => `req.resolve(${literal});`,
    templates: true,
  },
  {
    name: 'direct chained require',
    setup: ["import { createRequire } from 'node:module';"],
    load: literal => `createRequire(import.meta.url)(${literal});`,
    templates: true,
  },
  {
    name: 'direct chained require.resolve',
    setup: ["import * as mod from 'module';"],
    load: literal => `mod.createRequire(import.meta.url).resolve(${literal});`,
    templates: true,
  },
];

for (const { name, setup = [], load, templates } of forms) {
  test(`${name} reports boundary and SDK violations`, () => {
    const sandbox = '../sandbox/server.ts';
    const anthropic = '@anthropic-ai/sdk';
    const source = [
      ...setup,
      load("'../cli/adapter.ts'"),
      load(templates ? `\`${sandbox}\`` : `"${sandbox}"`),
      load('"openai"'),
      load(templates ? `\`${anthropic}\`` : `'${anthropic}'`),
    ].join('\n');
    assert.deepEqual(lintSourceText(coreFile, source), [
      { line: setup.length + 1, reason: boundaryReason, specifier: '../cli/adapter.ts' },
      { line: setup.length + 2, reason: boundaryReason, specifier: sandbox },
      { line: setup.length + 3, reason: sdkReason, specifier: 'openai' },
      { line: setup.length + 4, reason: sdkReason, specifier: anthropic },
    ]);
  });
}

test('checks SDK package subpaths outside core', () => {
  assert.deepEqual(lintSourceText('src/cli/example.ts', [
    "import modulePkg from 'node:module';",
    'const req = modulePkg.createRequire(import.meta.url);',
    'req.resolve(`openai/resources`);',
    "req('../sandbox/server.ts');",
    "modulePkg.createRequire(import.meta.url)('@google/genai');",
  ].join('\n')), [
    { line: 3, reason: sdkReason, specifier: 'openai/resources' },
    { line: 5, reason: sdkReason, specifier: '@google/genai' },
  ]);
});

test('ignores shadowed bindings, type-only or unrelated imports, and nonliteral requests', () => {
  assert.deepEqual(lintSourceText(coreFile, [
    "import { createRequire } from 'node:module';",
    "import * as mod from 'module';",
    "import type { createRequire as typeOnly } from 'module';",
    "import { type createRequire as typeSpecifier } from 'node:module';",
    "import { createRequire as unrelated } from './helper.ts';",
    'const req = createRequire(import.meta.url);',
    "const specifier = 'openai';",
    'req(specifier);',
    'req(`${specifier}`);',
    "unrelated(import.meta.url)('openai');",
    "typeOnly(import.meta.url)('openai');",
    "typeSpecifier(import.meta.url)('openai');",
    'function example(createRequire: any, mod: any, req: any) {',
    "  const other = createRequire(import.meta.url);",
    "  other('openai');",
    "  mod.createRequire(import.meta.url)('openai');",
    "  req.resolve('openai');",
    '}',
  ].join('\n')), []);
});
