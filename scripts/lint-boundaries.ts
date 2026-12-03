import { existsSync, readdirSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { API } from 'typescript/unstable/sync';
import type { Checker, Symbol } from 'typescript/unstable/sync';
import * as ast from 'typescript/unstable/ast';
import type { CallExpression, Identifier, Node, SourceFile } from 'typescript/unstable/ast';

const banned = ['openai', '@anthropic-ai/sdk', '@google/genai', '@google/generative-ai', 'langchain', 'ai'];
const root = resolve('src');

function slash(path: string): string {
  return path.replaceAll('\\', '/');
}

function sourcePath(file: string): string {
  const path = slash(relative(root, file));
  return process.platform === 'win32' ? path.toLowerCase() : path;
}

function violation(file: string, specifier: string): string | undefined {
  const name = slash(specifier).split(/[?#]/, 1)[0];
  if (banned.some(pkg => name === pkg || name.startsWith(pkg + '/'))) {
    return 'AI SDK imports are forbidden in src/';
  }
  if (!sourcePath(file).startsWith('core/')) return;

  const target = name.startsWith('file:') ? fileURLToPath(name)
    : name.startsWith('src/') ? resolve(name)
    : resolve(dirname(file), name);
  if (/^(cli|sandbox)(\/|$)/.test(sourcePath(target))) {
    return 'core cannot import cli or sandbox';
  }
}

function moduleSpecifier(node: Node): Node | undefined {
  if (ast.isImportDeclaration(node) || ast.isExportDeclaration(node)) return node.moduleSpecifier;
  if (ast.isCallExpression(node) && node.expression.kind === ast.SyntaxKind.ImportKeyword) {
    return node.arguments[0];
  }
  if (ast.isImportTypeNode(node) && ast.isLiteralTypeNode(node.argument)) return node.argument.literal;
  if (ast.isImportEqualsDeclaration(node) && ast.isExternalModuleReference(node.moduleReference)) {
    return node.moduleReference.expression;
  }
}

interface Violation {
  line: number;
  reason: string;
  specifier: string;
}

function inspectSource(parsed: SourceFile, checker: Checker): Violation[] {
  const factories = new Map<string, Symbol>();
  const moduleObjects = new Map<string, Symbol>();
  const requireBindings = new Map<string, Set<Symbol>>();
  const violations: Violation[] = [];

  function recordImport(bindings: Map<string, Symbol>, name: Identifier): void {
    const symbol = checker.getSymbolAtLocation(name);
    if (symbol) bindings.set(name.text, symbol);
  }

  for (const statement of parsed.statements) {
    if (!ast.isImportDeclaration(statement) || !ast.isStringLiteral(statement.moduleSpecifier)) continue;
    const { text } = statement.moduleSpecifier;
    const clause = statement.importClause;
    if ((text !== 'node:module' && text !== 'module') || !clause ||
        clause.phaseModifier === ast.SyntaxKind.TypeKeyword) continue;

    if (clause.name) recordImport(moduleObjects, clause.name);
    const bindings = clause.namedBindings;
    if (!bindings) continue;
    if (ast.isNamespaceImport(bindings)) {
      recordImport(moduleObjects, bindings.name);
      continue;
    }
    for (const binding of bindings.elements) {
      if (binding.isTypeOnly) continue;
      const importedName = (binding.propertyName ?? binding.name).text;
      if (importedName === 'createRequire') recordImport(factories, binding.name);
      if (importedName === 'default') recordImport(moduleObjects, binding.name);
    }
  }

  function isImportedBinding(node: Node, bindings: Map<string, Symbol>): boolean {
    if (!ast.isIdentifier(node)) return false;
    const symbol = bindings.get(node.text);
    return symbol !== undefined && checker.getSymbolAtLocation(node) === symbol;
  }

  function isFactoryCall(node: Node): boolean {
    if (!ast.isCallExpression(node)) return false;
    const callee = node.expression;
    return isImportedBinding(callee, factories) ||
      (ast.isPropertyAccessExpression(callee) && callee.name.text === 'createRequire' &&
        isImportedBinding(callee.expression, moduleObjects));
  }

  function collectRequireBindings(node: Node): void {
    if (ast.isVariableDeclarationList(node) && (node.flags & ast.NodeFlags.Const)) {
      for (const { name, initializer } of node.declarations) {
        if (!ast.isIdentifier(name) || !initializer || !isFactoryCall(initializer)) continue;
        const symbol = checker.getSymbolAtLocation(name);
        if (!symbol) continue;
        const bindings = requireBindings.get(name.text) ?? new Set<Symbol>();
        bindings.add(symbol);
        requireBindings.set(name.text, bindings);
      }
    }
    node.forEachChild(collectRequireBindings);
  }

  function isRequireCall(node: CallExpression): boolean {
    const callee = node.expression;
    const receiver = ast.isPropertyAccessExpression(callee) && callee.name.text === 'resolve'
      ? callee.expression : callee;
    if (isFactoryCall(receiver)) return true;
    if (!ast.isIdentifier(receiver)) return false;
    const bindings = requireBindings.get(receiver.text);
    if (!bindings) return false;
    const symbol = checker.getSymbolAtLocation(receiver);
    return symbol !== undefined && bindings.has(symbol);
  }

  function visit(node: Node): void {
    const spec = moduleSpecifier(node) ??
      (ast.isCallExpression(node) && isRequireCall(node) ? node.arguments[0] : undefined);
    if (spec && (ast.isStringLiteral(spec) || ast.isNoSubstitutionTemplateLiteral(spec))) {
      const reason = violation(parsed.fileName, spec.text);
      if (reason) {
        const { line } = parsed.getLineAndCharacterOfPosition(node.getStart(parsed));
        violations.push({ line: line + 1, reason, specifier: spec.text });
      }
    }
    node.forEachChild(visit);
  }
  if (factories.size || moduleObjects.size) parsed.forEachChild(collectRequireBindings);
  parsed.forEachChild(visit);
  return violations;
}

export function lintSourceText(file: string, source: string): Violation[] {
  const filename = resolve(file);
  const matches = (candidate: string): boolean => relative(filename, candidate) === '';
  // TypeScript 7 parses source through a Program. Overlay the source in memory.
  const api = new API({ fs: {
    fileExists: candidate => matches(candidate) ? true : undefined,
    readFile: candidate => matches(candidate) ? source : undefined,
  } });
  try {
    const snapshot = api.updateSnapshot({ openFiles: [filename] });
    const project = snapshot.getDefaultProjectForFile(filename);
    const parsed = project?.program.getSourceFile(filename);
    if (!project || !parsed) throw new Error('Cannot inspect ' + file);
    return inspectSource(parsed, project.checker);
  } finally {
    api.close();
  }
}

function main(): void {
  if (!existsSync(root)) {
    console.log('Boundary check skipped: src/ does not exist yet.');
    return;
  }
  const files = readdirSync(root, { recursive: true, withFileTypes: true })
    .filter(entry => entry.isFile() && entry.name.endsWith('.ts'))
    .map(entry => join(entry.parentPath, entry.name)).sort();
  if (!files.length) {
    console.log('Boundary check skipped: no .ts files in src/.');
    return;
  }

  const api = new API();
  try {
    const snapshot = api.updateSnapshot({ openProjects: [resolve('tsconfig.json')] });
    const { program, checker } = snapshot.getProjects()[0];
    for (const file of files) {
      const parsed = program.getSourceFile(file);
      const displayPath = slash(relative(process.cwd(), file));
      if (!parsed) throw new Error('Cannot inspect ' + displayPath);
      for (const { line, reason, specifier } of inspectSource(parsed, checker)) {
        console.error(`${displayPath}:${line}: ${reason} (${specifier})`);
        process.exitCode = 1;
      }
    }
    if (!process.exitCode) console.log('Boundary check passed for ' + files.length + ' TypeScript file(s).');
  } finally {
    api.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
