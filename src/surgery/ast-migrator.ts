import { existsSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { relative, resolve, sep } from 'node:path';
import ts from 'typescript';
import type { CompiledShimRule } from '../shim/dsl.js';
import { isTestPath } from './anti-gaming.js';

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

function isPathInsideRoot(candidatePath: string, rootPath: string): boolean {
  const rel = relative(rootPath, candidatePath);
  if (!rel) return false;
  const norm = process.platform === 'win32' ? rel.toLowerCase() : rel;
  return !norm.startsWith('..') && !norm.startsWith(sep) && !/^[a-z]:/i.test(norm);
}

function extractFieldRenames(
  rule: CompiledShimRule
): { pairs: Array<{ from: string; to: string }>; skippedNestedMoves: string[] } {
  const pairs: Array<{ from: string; to: string }> = [];
  const skippedNestedMoves: string[] = [];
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
      // Refuse partial leaf renames on nested move_path ops to avoid corrupting unrelated paths.
      skippedNestedMoves.push(
        `Nested move_path (${op.to} -> ${op.from}) requires manual multi-segment AST review (skipped)`
      );
    }
  }
  return { pairs, skippedNestedMoves };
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
  targetInterfaces?: string[];
}): AstMigrationPlan {
  const workRoot = resolve(input.workRoot);
  const checkoutAbs = resolve(workRoot, input.checkoutDir);
  const srcAbs = resolve(checkoutAbs, 'src');
  const tsconfigPath = resolve(checkoutAbs, input.tsconfigName ?? 'tsconfig.json');

  const { pairs: renamedFields, skippedNestedMoves } = extractFieldRenames(input.rule);
  const renameMap = new Map<string, string>(renamedFields.map((p) => [p.from, p.to]));
  const routeRewrite = extractRouteRewrite(input.rule);

  const realWorkRoot = realpathSync(workRoot);
  if (!existsSync(checkoutAbs) || !isPathInsideRoot(realpathSync(checkoutAbs), realWorkRoot)) {
    throw new Error(`checkoutDir escapes workRoot: ${input.checkoutDir}`);
  }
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

  const edits: SpanEdit[] = [];
  const untypedBoundariesFlagged: string[] = [...skippedNestedMoves];
  const touched = new Set<string>();
  const propSigMatches: Array<{ file: string; start: number; end: number; oldName: string; nextName: string; line: number; owner: string }> = [];
  const pendingAccessEdits: Array<{ oldName: string; edit: SpanEdit }> = [];

  for (const sourceFile of program.getSourceFiles()) {
    if (sourceFile.isDeclarationFile) continue;
    let realFile: string;
    try {
      realFile = realpathSync(sourceFile.fileName);
    } catch {
      continue;
    }
    if (!isPathInsideRoot(realFile, realSrc)) continue;
    const relPath = relative(workRoot, realFile).replace(/\\/g, '/');
    if (isTestPath(relPath)) continue;

    const recordEdit = (start: number, end: number, replacement: string, rationale: string) => {
      edits.push({ file: relPath, start, end, replacement, rationale });
      touched.add(relPath);
    };

    const visit = (node: ts.Node) => {
      // 1. Collect interface / type literal property signatures (`user_phone: string`)
      // Scoped after traversal so multi-interface collisions are flagged instead of corrupting unrelated types.
      if (ts.isPropertySignature(node) && ts.isIdentifier(node.name)) {
        const nextName = renameMap.get(node.name.text);
        if (nextName) {
          const parentDecl = node.parent && ts.isInterfaceDeclaration(node.parent)
            ? node.parent.name.text
            : node.parent && ts.isTypeLiteralNode(node.parent) && node.parent.parent && ts.isTypeAliasDeclaration(node.parent.parent)
              ? node.parent.parent.name.text
              : 'anonymous';
          propSigMatches.push({
            file: relPath,
            start: node.name.getStart(sourceFile),
            end: node.name.getEnd(),
            oldName: node.name.text,
            nextName,
            line: lineNumberOf(sourceFile, node.name.getStart(sourceFile)),
            owner: parentDecl,
          });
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
            pendingAccessEdits.push({
              oldName,
              edit: {
                file: relPath,
                start: node.name.getStart(sourceFile),
                end: node.name.getEnd(),
                replacement: nextName,
                rationale: `Rename typed property access .${oldName} -> .${nextName}`,
              },
            });
          }
        }
      }

      // 2b. Flag computed string-literal property accesses (`charge['user_phone']`)
      if (
        ts.isElementAccessExpression(node) &&
        ts.isStringLiteral(node.argumentExpression) &&
        renameMap.has(node.argumentExpression.text)
      ) {
        untypedBoundariesFlagged.push(
          `${relPath}:${lineNumberOf(sourceFile, node.getStart(sourceFile))} computed property access ['${node.argumentExpression.text}'] (skipped)`
        );
      }

      // 3. Destructured bindings (`const { user_phone } = charge;` AND `{ user_phone: p } = charge;`)
      if (ts.isBindingElement(node) && ts.isObjectBindingPattern(node.parent)) {
        const targetNode = node.propertyName && ts.isIdentifier(node.propertyName) ? node.propertyName : (!node.propertyName && ts.isIdentifier(node.name) ? node.name : null);
        if (targetNode) {
          const oldName = targetNode.text;
          const nextName = renameMap.get(oldName);
          if (nextName) {
            const patternType = checker.getTypeAtLocation(node.parent);
            if (isUntypedReceiver(patternType)) {
              untypedBoundariesFlagged.push(
                `${relPath}:${lineNumberOf(sourceFile, node.getStart(sourceFile))} untyped destructuring for { ${oldName} } (skipped)`
              );
            } else if (typeHasProperty(checker, patternType, oldName)) {
              if (node.propertyName) {
                recordEdit(
                  targetNode.getStart(sourceFile),
                  targetNode.getEnd(),
                  nextName,
                  `Rename destructured alias key ${oldName} -> ${nextName}`
                );
              } else {
                recordEdit(
                  targetNode.getStart(sourceFile),
                  targetNode.getEnd(),
                  `${nextName}: ${oldName}`,
                  `Update destructured property ${oldName} -> ${nextName}: ${oldName}`
                );
              }
            }
          }
        }
      }

      // 3b. Object literal property assignments (`{ user_phone: x }`) and shorthand (`{ user_phone }`)
      if (
        (ts.isPropertyAssignment(node) || ts.isShorthandPropertyAssignment(node)) &&
        ts.isIdentifier(node.name) &&
        ts.isObjectLiteralExpression(node.parent)
      ) {
        const oldName = node.name.text;
        const nextName = renameMap.get(oldName);
        if (nextName) {
          const ctxType = checker.getContextualType(node.parent);
          if (ctxType && isUntypedReceiver(ctxType)) {
            untypedBoundariesFlagged.push(
              `${relPath}:${lineNumberOf(sourceFile, node.getStart(sourceFile))} untyped object literal for ${oldName} (skipped)`
            );
          } else if (ctxType && typeHasProperty(checker, ctxType, oldName)) {
            const replacement = ts.isShorthandPropertyAssignment(node) ? `${nextName}: ${oldName}` : nextName;
            recordEdit(
              node.name.getStart(sourceFile),
              node.name.getEnd(),
              replacement,
              `Rename typed object literal property ${oldName} -> ${replacement}`
            );
          }
        }
      }

      // 4. Route path updates inside URL-shaped string literals & template segments with boundary check
      if (routeRewrite) {
        const escapedFrom = routeRewrite.fromPath.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/^\//, '');
        const routeRe = new RegExp(`(^|/)${escapedFrom}(?=$|[/?#\`])`);
        const isUrlShaped = (s: string) =>
          s.startsWith('/') || /^https?:\/\//i.test(s) || s === routeRewrite.fromPath;
        if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
          const text = node.text;
          if (isUrlShaped(text) && routeRe.test(text)) {
            const innerStart = node.getStart(sourceFile) + 1;
            const innerEnd = node.getEnd() - 1;
            const replaced = text.replace(routeRe, (_m, lead: string) => `${lead}${routeRewrite.toPath.replace(/^\//, '')}`);
            recordEdit(
              innerStart,
              innerEnd,
              replaced,
              `Update route literal ${routeRewrite.fromPath} -> ${routeRewrite.toPath}`
            );
          }
        } else if (ts.isTemplateHead(node) || ts.isTemplateTail(node) || ts.isTemplateMiddle(node)) {
          const rawText = sourceFile.text.slice(node.getStart(sourceFile), node.getEnd());
          const innerStartOffset = ts.isTemplateHead(node) ? 1 : 1; // skip ` or }
          const inner = rawText.slice(innerStartOffset);
          const urlTemplateOk =
            inner.startsWith('/') || /^https?:\/\//i.test(inner);
          if (urlTemplateOk) {
            const match = rawText.match(routeRe);
            if (match && match.index !== undefined) {
              const lead = match[1] ?? '';
              const absStart = node.getStart(sourceFile) + match.index;
              recordEdit(
                absStart,
                absStart + match[0].length,
                `${lead}${routeRewrite.toPath.replace(/^\//, '')}`,
                `Update template route ${routeRewrite.fromPath} -> ${routeRewrite.toPath}`
              );
            }
          }
        }
      }

      ts.forEachChild(node, visit);
    };

    visit(sourceFile);
  }

  // Group property signatures by oldName — filter by explicit targetInterfaces when given,
  // otherwise rename only when unambiguous (single owner interface) and flag multi-interface collisions.
  const targetFilter = input.targetInterfaces ? new Set(input.targetInterfaces) : null;
  const sigByOld = new Map<string, typeof propSigMatches>();
  for (const m of propSigMatches) {
    if (targetFilter && !targetFilter.has(m.owner)) continue;
    const arr = sigByOld.get(m.oldName) ?? [];
    arr.push(m);
    sigByOld.set(m.oldName, arr);
  }
  const ambiguousOldNames = new Set<string>();
  for (const [oldName, matches] of sigByOld.entries()) {
    const owners = new Set(matches.map((m) => m.owner));
    if (owners.size > 1) {
      ambiguousOldNames.add(oldName);
      for (const m of matches) {
        untypedBoundariesFlagged.push(
          `${m.file}:${m.line} ambiguous interface property ${m.owner}.${oldName} (${owners.size} interfaces share name — skipped)`
        );
      }
      continue;
    }
    for (const m of matches) {
      edits.push({
        file: m.file,
        start: m.start,
        end: m.end,
        replacement: m.nextName,
        rationale: `Rename property signature ${m.owner}.${oldName} -> ${m.nextName}`,
      });
      touched.add(m.file);
    }
  }
  for (const item of pendingAccessEdits) {
    if (ambiguousOldNames.has(item.oldName)) {
      untypedBoundariesFlagged.push(
        `${item.edit.file} skipped .${item.oldName} access because owning interface signature is ambiguous`
      );
      continue;
    }
    edits.push(item.edit);
    touched.add(item.edit.file);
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

  const byFile = new Map<string, SpanEdit[]>();
  for (const edit of edits) {
    const absPath = resolve(realRoot, edit.file);
    const realTarget = realpathSync(absPath);
    if (!isPathInsideRoot(realTarget, realSrc) || isTestPath(edit.file)) {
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
    let lastEdit: SpanEdit | null = null;
    for (const e of sorted) {
      if (
        !Number.isInteger(e.start) ||
        !Number.isInteger(e.end) ||
        e.start < 0 ||
        e.end < e.start ||
        e.end > content.length
      ) {
        throw new Error(
          `Out-of-bounds AST edit span in ${relFile}: [${e.start},${e.end}] (file length ${content.length})`
        );
      }
      if (lastEdit && e.end > lastEdit.start) {
        if (e.start === lastEdit.start && e.end === lastEdit.end && e.replacement === lastEdit.replacement) {
          continue; // deduplicate identical span
        }
        throw new Error(
          `Conflicting overlapping AST edits in ${relFile} at [${e.start},${e.end}] vs [${lastEdit.start},${lastEdit.end}]`
        );
      }
      content = content.slice(0, e.start) + e.replacement + content.slice(e.end);
      lastEdit = e;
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
  return parsed.fileNames
    .filter((f) => existsSync(f) && isPathInsideRoot(realpathSync(f), realSrc) && !f.endsWith('.d.ts'))
    .map((f) => relative(workRoot, f).replace(/\\/g, '/'));
}
