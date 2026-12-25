import { existsSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';
import ts from 'typescript';
import type { CompiledShimRule } from '../shim/dsl.js';

export interface SpanEdit {
  file: string; // repo-relative posix path
  start: number;
  end: number;
  replacement: string;
  rationale: string;
}

export interface AstMigrationPlan {
  edits: SpanEdit[];
  filesTouched: string[];
  renamedFields: Array<{ from: string; to: string }>;
  routeRewrite: { fromPath: string; toPath: string } | null;
  untypedBoundariesFlagged: string[];
}

function extractFieldRenames(rule: CompiledShimRule): Array<{ from: string; to: string }> {
  const pairs: Array<{ from: string; to: string }> = [];
  const seen = new Set<string>();
  for (const op of rule.response_ops) {
    if (op.op === 'rename' && op.from !== op.to) {
      const key = `${op.to}->${op.from}`;
      if (!seen.has(key)) {
        seen.add(key);
        // Note: in Airbag DSL, `rename` maps v2 `from` -> v1 `to`.
        // Surgery migrates consumer code FROM v1 (`op.to`) TO v2 (`op.from`).
        pairs.push({ from: op.to, to: op.from });
      }
    } else if (op.op === 'move_path') {
      const v1Leaf = op.to.includes('.') ? op.to.slice(op.to.lastIndexOf('.') + 1) : op.to;
      const v2Leaf = op.from.includes('.') ? op.from.slice(op.from.lastIndexOf('.') + 1) : op.from;
      if (v1Leaf !== v2Leaf) {
        const key = `${v1Leaf}->${v2Leaf}`;
        if (!seen.has(key)) {
          seen.add(key);
          pairs.push({ from: v1Leaf, to: v2Leaf });
        }
      }
    }
  }
  return pairs;
}

function extractRouteRewrite(rule: CompiledShimRule): { fromPath: string; toPath: string } | null {
  if (!rule.route_rewrite?.to_path) return null;
  const parts = rule.endpoint.trim().split(/\s+/);
  const fromPath = parts.length >= 2 ? parts[1]! : parts[0]!;
  if (!fromPath.startsWith('/') || fromPath === rule.route_rewrite.to_path) return null;
  return { fromPath, toPath: rule.route_rewrite.to_path };
}

function lineNumberOf(sourceFile: ts.SourceFile, pos: number): number {
  return sourceFile.getLineAndCharacterOfPosition(pos).line + 1;
}

function isUntypedReceiver(type: ts.Type): boolean {
  return (type.flags & ts.TypeFlags.Any) !== 0 || (type.flags & ts.TypeFlags.Unknown) !== 0;
}

function typeHasProperty(checker: ts.TypeChecker, type: ts.Type, propName: string): boolean {
  const nonNull = checker.getNonNullableType(type);
  if (nonNull.getProperty(propName) !== undefined) return true;
  if (nonNull.isUnion()) {
    return nonNull.types.some((t) => checker.getNonNullableType(t).getProperty(propName) !== undefined);
  }
  return false;
}

/**
 * Build a deterministic, type-checker-verified AST migration plan using the native
 * TypeScript Compiler API (zero external deps, zero hardcoded demo symbol names).
 * Refuses to edit files outside `<checkoutDir>/src/` or test files, and flags
 * untyped `any`/`unknown` boundaries instead of guessing.
 */
export function planAstMigration(input: {
  workRoot: string;
  checkoutDir: string;
  tsconfigName?: string;
  rule: CompiledShimRule;
}): AstMigrationPlan {
  const workRoot = resolve(input.workRoot);
  const checkoutAbs = resolve(workRoot, input.checkoutDir);
  const srcAbs = resolve(checkoutAbs, 'src');
  const tsconfigPath = resolve(checkoutAbs, input.tsconfigName ?? 'tsconfig.json');

  const renamedFields = extractFieldRenames(input.rule);
  const renameMap = new Map<string, string>(renamedFields.map((p) => [p.from, p.to]));
  const routeRewrite = extractRouteRewrite(input.rule);

  if (!existsSync(tsconfigPath) || !existsSync(srcAbs)) {
    throw new Error(`Missing tsconfig.json or src/ under ${input.checkoutDir}`);
  }

  const configFile = ts.readConfigFile(tsconfigPath, ts.sys.readFile);
  if (configFile.error) {
    throw new Error(
      `Failed to read ${tsconfigPath}: ${ts.flattenDiagnosticMessageText(configFile.error.messageText, '\n')}`
    );
  }
  const parsedConfig = ts.parseJsonConfigFileContent(configFile.config, ts.sys, checkoutAbs);
  const program = ts.createProgram({
    rootNames: parsedConfig.fileNames,
    options: parsedConfig.options,
  });
  const checker = program.getTypeChecker();

  const realSrc = realpathSync(srcAbs);
  const srcPrefix = realSrc.endsWith(sep) ? realSrc : realSrc + sep;

  const edits: SpanEdit[] = [];
  const untypedBoundariesFlagged: string[] = [];
  const touched = new Set<string>();

  for (const sourceFile of program.getSourceFiles()) {
    if (sourceFile.isDeclarationFile) continue;
    let realFile: string;
    try {
      realFile = realpathSync(sourceFile.fileName);
    } catch {
      continue;
    }
    if (!realFile.startsWith(srcPrefix)) continue;
    if (/\.(test|spec)\.[cm]?[tj]sx?$/.test(realFile)) continue;

    const relPath = relative(workRoot, realFile).replace(/\\/g, '/');

    const recordEdit = (start: number, end: number, replacement: string, rationale: string) => {
      edits.push({ file: relPath, start, end, replacement, rationale });
      touched.add(relPath);
    };

    const visit = (node: ts.Node) => {
      // 1. Interface / type literal property signatures (`user_phone: string`)
      if (ts.isPropertySignature(node) && ts.isIdentifier(node.name)) {
        const nextName = renameMap.get(node.name.text);
        if (nextName) {
          recordEdit(
            node.name.getStart(sourceFile),
            node.name.getEnd(),
            nextName,
            `Rename property signature ${node.name.text} -> ${nextName}`
          );
        }
      }

      // 2. Typed property accesses (`charge.user_phone`)
      if (ts.isPropertyAccessExpression(node) && ts.isIdentifier(node.name)) {
        const oldName = node.name.text;
        const nextName = renameMap.get(oldName);
        if (nextName) {
          const recvType = checker.getTypeAtLocation(node.expression);
          if (isUntypedReceiver(recvType)) {
            untypedBoundariesFlagged.push(
              `${relPath}:${lineNumberOf(sourceFile, node.getStart(sourceFile))} untyped receiver for .${oldName} (skipped)`
            );
          } else if (typeHasProperty(checker, recvType, oldName)) {
            recordEdit(
              node.name.getStart(sourceFile),
              node.name.getEnd(),
              nextName,
              `Rename typed property access .${oldName} -> .${nextName}`
            );
          }
        }
      }

      // 3. Destructured bindings (`const { user_phone } = charge;`)
      if (
        ts.isBindingElement(node) &&
        !node.propertyName &&
        ts.isIdentifier(node.name) &&
        ts.isObjectBindingPattern(node.parent)
      ) {
        const oldName = node.name.text;
        const nextName = renameMap.get(oldName);
        if (nextName) {
          const patternType = checker.getTypeAtLocation(node.parent);
          if (isUntypedReceiver(patternType)) {
            untypedBoundariesFlagged.push(
              `${relPath}:${lineNumberOf(sourceFile, node.getStart(sourceFile))} untyped destructuring for { ${oldName} } (skipped)`
            );
          } else if (typeHasProperty(checker, patternType, oldName)) {
            recordEdit(
              node.name.getStart(sourceFile),
              node.name.getEnd(),
              `${nextName}: ${oldName}`,
              `Update destructured property ${oldName} -> ${nextName}: ${oldName}`
            );
          }
        }
      }

      // 3b. Object literal property assignments whose contextual type owns `oldName`
      // (e.g. `return { tracking_phone: '+1-555-0142' }` typed as ShipmentQuote).
      if (
        ts.isPropertyAssignment(node) &&
        ts.isIdentifier(node.name) &&
        ts.isObjectLiteralExpression(node.parent)
      ) {
        const oldName = node.name.text;
        const nextName = renameMap.get(oldName);
        if (nextName) {
          const ctxType = checker.getContextualType(node.parent);
          if (ctxType && !isUntypedReceiver(ctxType) && typeHasProperty(checker, ctxType, oldName)) {
            recordEdit(
              node.name.getStart(sourceFile),
              node.name.getEnd(),
              nextName,
              `Rename typed object literal property ${oldName} -> ${nextName}`
            );
          }
        }
      }

      // 4. Route path updates inside string literals & template tails
      if (routeRewrite) {
        if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
          const text = node.text;
          if (text === routeRewrite.fromPath || text.endsWith(routeRewrite.fromPath)) {
            const innerStart = node.getStart(sourceFile) + 1;
            const innerEnd = node.getEnd() - 1;
            const replaced = text.slice(0, text.length - routeRewrite.fromPath.length) + routeRewrite.toPath;
            recordEdit(
              innerStart,
              innerEnd,
              replaced,
              `Update route literal ${routeRewrite.fromPath} -> ${routeRewrite.toPath}`
            );
          }
        } else if (ts.isTemplateTail(node) || ts.isTemplateMiddle(node)) {
          const rawText = sourceFile.text.slice(node.getStart(sourceFile), node.getEnd());
          const idx = rawText.indexOf(routeRewrite.fromPath);
          if (idx !== -1) {
            const absStart = node.getStart(sourceFile) + idx;
            recordEdit(
              absStart,
              absStart + routeRewrite.fromPath.length,
              routeRewrite.toPath,
              `Update template route ${routeRewrite.fromPath} -> ${routeRewrite.toPath}`
            );
          }
        }
      }

      ts.forEachChild(node, visit);
    };

    visit(sourceFile);
  }

  return {
    edits,
    filesTouched: [...touched],
    renamedFields,
    routeRewrite,
    untypedBoundariesFlagged,
  };
}

/**
 * Apply non-overlapping SpanEdits cleanly in descending offset order per file.
 * Verifies every resolved target path stays strictly inside `<checkoutDir>/src/`.
 */
export function applySpanEdits(
  workRoot: string,
  checkoutDir: string,
  edits: SpanEdit[]
): string[] {
  const realRoot = realpathSync(resolve(workRoot));
  const realSrc = realpathSync(resolve(workRoot, checkoutDir, 'src'));
  const srcPrefix = realSrc.endsWith(sep) ? realSrc : realSrc + sep;

  const byFile = new Map<string, SpanEdit[]>();
  for (const edit of edits) {
    const absPath = resolve(realRoot, edit.file);
    const realTarget = realpathSync(absPath);
    if (!realTarget.startsWith(srcPrefix) || /\.(test|spec)\.[cm]?[tj]sx?$/.test(realTarget)) {
      throw new Error(`Refusing span edit outside ${checkoutDir}/src: ${edit.file}`);
    }
    const list = byFile.get(edit.file) ?? [];
    list.push(edit);
    byFile.set(edit.file, list);
  }

  const touched: string[] = [];
  for (const [relFile, fileEdits] of byFile.entries()) {
    const absPath = resolve(realRoot, relFile);
    let content = readFileSync(absPath, 'utf8');
    // Sort descending so earlier byte offsets remain valid as we apply replacements.
    const sorted = [...fileEdits].sort((a, b) => b.start - a.start || b.end - a.end);
    let lastStart = Number.POSITIVE_INFINITY;
    for (const e of sorted) {
      if (e.end > lastStart) continue; // skip overlapping duplicate edit
      content = content.slice(0, e.start) + e.replacement + content.slice(e.end);
      lastStart = e.start;
    }
    writeFileSync(absPath, content, 'utf8');
    touched.push(relFile);
  }
  return touched;
}

export function resolveSrcFilePaths(workRoot: string, checkoutDir: string): string[] {
  const srcAbs = resolve(workRoot, checkoutDir, 'src');
  if (!existsSync(srcAbs)) return [];
  const configPath = resolve(workRoot, checkoutDir, 'tsconfig.json');
  if (!existsSync(configPath)) return [];
  const configFile = ts.readConfigFile(configPath, ts.sys.readFile);
  if (configFile.error) return [];
  const parsed = ts.parseJsonConfigFileContent(configFile.config, ts.sys, resolve(workRoot, checkoutDir));
  const realSrc = realpathSync(srcAbs);
  const srcPrefix = realSrc.endsWith(sep) ? realSrc : realSrc + sep;
  return parsed.fileNames
    .filter((f) => existsSync(f) && realpathSync(f).startsWith(srcPrefix) && !f.endsWith('.d.ts'))
    .map((f) => join(relative(workRoot, f)).replace(/\\/g, '/'));
}
