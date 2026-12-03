import { existsSync, readdirSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { API } from 'typescript/unstable/sync';
import * as ast from 'typescript/unstable/ast';
import * as ts from 'typescript/unstable/ast/factory';
import type { Node, SourceFile } from 'typescript/unstable/ast';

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

function check(parsed: SourceFile): void {
  // TS 7 parses through Program. Give the traversal a repo-relative filename
  // and keep the compiler's original line map for diagnostics.
  const file = ts.createSourceFile(parsed.statements, parsed.endOfFileToken, parsed.text,
    slash(relative(process.cwd(), parsed.fileName)), parsed.path);

  function visit(node: Node): void {
    const spec = moduleSpecifier(node);
    if (spec && (ast.isStringLiteral(spec) || ast.isNoSubstitutionTemplateLiteral(spec))) {
      const reason = violation(parsed.fileName, spec.text);
      if (reason) {
        const { line } = parsed.getLineAndCharacterOfPosition(node.getStart(parsed));
        console.error(file.fileName + ':' + (line + 1) + ': ' + reason + ' (' + spec.text + ')');
        process.exitCode = 1;
      }
    }
    node.forEachChild(visit);
  }
  file.forEachChild(visit);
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
    const { program } = snapshot.getProjects()[0];
    for (const file of files) {
      const parsed = program.getSourceFile(file);
      if (!parsed) throw new Error('Cannot inspect ' + slash(relative(process.cwd(), file)));
      check(parsed);
    }
    if (!process.exitCode) console.log('Boundary check passed for ' + files.length + ' TypeScript file(s).');
  } finally {
    api.close();
  }
}

main();
