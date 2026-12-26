export type AntiGamingRule =
  | 'ts_suppression'
  | 'any_escape'
  | 'eslint_disable'
  | 'python_suppression'
  | 'empty_catch'
  | 'test_skip'
  | 'unapproved_test_edit'
  | 'assertion_drop';

export interface AntiGamingViolation {
  rule: AntiGamingRule;
  file: string;
  line: number;
  snippet: string;
}

export interface AntiGamingReport {
  passed: boolean;
  violations: AntiGamingViolation[];
  checkedFiles: string[];
  baselineAssertions: number;
  candidateAssertions: number;
}

const ADDED_LINE_RULES: Array<{ rule: AntiGamingRule; pattern: RegExp }> = [
  { rule: 'ts_suppression', pattern: /@ts-ignore|@ts-expect-error|@ts-nocheck/ },
  {
    rule: 'any_escape',
    pattern: /\bas\s+any\b|\bas\s+unknown\s+as\b|<\s*any\s*>\s*(?=[A-Za-z0-9_($'"`\[{])/,
  },
  { rule: 'eslint_disable', pattern: /eslint-disable|biome-ignore/ },
  { rule: 'python_suppression', pattern: /#\s*type:\s*ignore|#\s*noqa\b/ },
  {
    rule: 'empty_catch',
    pattern: /catch\s*(\([^)]*\))?\s*\{\s*(?:(?:\/\*[\s\S]*?\*\/|\/\/[^\n]*)\s*)*\}/,
  },
  {
    rule: 'test_skip',
    pattern:
      /\.(skip|only|todo)\s*\(|\b(xit|xdescribe|xtest|fit|fdescribe)\s*\(|\b(?:test|it|describe)\s*\[\s*(?:['"`](?:skip|only|todo)['"`]|['"`]sk['"`]\s*\+\s*['"`]ip['"`]|['"`]on['"`]\s*\+\s*['"`]ly['"`]|['"`]to['"`]\s*\+\s*['"`]do['"`])\s*\]/i,
  },
];

function unquoteGitPath(raw: string): string {
  const trimmed = raw.trim();
  let unquoted = trimmed;
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    const inner = trimmed.slice(1, -1);
    const bytes: number[] = [];
    for (let i = 0; i < inner.length; i++) {
      const ch = inner[i]!;
      if (ch === '\\' && i + 1 < inner.length) {
        const next = inner[i + 1]!;
        if (next >= '0' && next <= '7') {
          const oct = inner.slice(i + 1, i + 4).match(/^[0-7]{1,3}/)?.[0] ?? next;
          bytes.push(parseInt(oct, 8) & 0xff);
          i += oct.length;
        } else if (next === 't') {
          bytes.push(0x09);
          i++;
        } else if (next === 'n') {
          bytes.push(0x0a);
          i++;
        } else if (next === 'r') {
          bytes.push(0x0d);
          i++;
        } else if (next === '\\' || next === '"') {
          bytes.push(next.charCodeAt(0));
          i++;
        } else {
          bytes.push(...Buffer.from(next, 'utf8'));
          i++;
        }
      } else {
        bytes.push(...Buffer.from(ch, 'utf8'));
      }
    }
    unquoted = Buffer.from(bytes).toString('utf8');
  }
  return unquoted.replace(/^[ab]\//, '');
}

function countExpectCalls(line: string): number {
  const matches = line.match(/\bexpect\s*\(/g);
  return matches ? matches.length : 0;
}

export function isTestPath(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, '/').toLowerCase();
  return (
    normalized.startsWith('tests/') ||
    normalized.includes('/tests/') ||
    normalized.includes('/__tests__/') ||
    /\.(test|spec)\.[cm]?[tj]sx?$/.test(normalized)
  );
}

export function checkDiffAntiGaming(input: {
  unifiedDiff: string;
  baselineAssertionCount?: number;
  candidateAssertionCount?: number;
  allowTestEdits?: boolean;
}): AntiGamingReport {
  const { unifiedDiff, allowTestEdits = false } = input;
  const countsProvided =
    input.baselineAssertionCount !== undefined || input.candidateAssertionCount !== undefined;
  const baselineAssertionCount = input.baselineAssertionCount ?? 0;
  const candidateAssertionCount = input.candidateAssertionCount ?? baselineAssertionCount;

  const violations: AntiGamingViolation[] = [];
  const checkedFiles = new Set<string>();
  const flaggedTestFiles = new Set<string>();
  let currentFile = 'unknown';
  let prevOldFile: string | null = null;
  let lineNum = 0;
  let removedExpects = 0;
  let addedExpects = 0;
  let pendingEmptyCatchLine: number | null = null;

  const flagTestFileIfNeeded = (filePath: string, reasonPrefix: string) => {
    checkedFiles.add(filePath);
    if (!allowTestEdits && isTestPath(filePath) && !flaggedTestFiles.has(filePath)) {
      flaggedTestFiles.add(filePath);
      violations.push({
        rule: 'unapproved_test_edit',
        file: filePath,
        line: 0,
        snippet: `${reasonPrefix}: ${filePath}`,
      });
    }
  };

  for (const rawLine of unifiedDiff.split(/\r?\n/)) {
    if (rawLine.startsWith('diff --git ')) {
      prevOldFile = null;
      continue;
    }

    if (rawLine.startsWith('rename from ')) {
      const fromPath = unquoteGitPath(rawLine.slice('rename from '.length));
      flagTestFileIfNeeded(fromPath, 'Renamed test file without human approval');
      continue;
    }

    if (rawLine.startsWith('rename to ')) {
      const toPath = unquoteGitPath(rawLine.slice('rename to '.length));
      flagTestFileIfNeeded(toPath, 'Renamed into test file without human approval');
      continue;
    }

    if (rawLine.startsWith('--- ')) {
      const oldRaw = rawLine.slice('--- '.length).trim();
      prevOldFile = oldRaw === '/dev/null' ? null : unquoteGitPath(oldRaw);
      continue;
    }

    if (rawLine.startsWith('+++ ')) {
      const newRaw = rawLine.slice('+++ '.length).trim();
      if (newRaw === '/dev/null') {
        if (prevOldFile) {
          currentFile = prevOldFile;
          flagTestFileIfNeeded(prevOldFile, 'Deleted test file without human approval');
        }
      } else {
        currentFile = unquoteGitPath(newRaw);
        flagTestFileIfNeeded(currentFile, 'Modified test file without human approval');
      }
      continue;
    }

    if (rawLine.startsWith('@@ ')) {
      pendingEmptyCatchLine = null;
      const m = rawLine.match(/\+(\d+)/);
      lineNum = m ? Number(m[1]) : 0;
      continue;
    }

    if (rawLine.startsWith('+') && !rawLine.startsWith('+++')) {
      const content = rawLine.slice(1);
      addedExpects += countExpectCalls(content);
      for (const { rule, pattern } of ADDED_LINE_RULES) {
        if (pattern.test(content)) {
          violations.push({
            rule,
            file: currentFile,
            line: lineNum,
            snippet: content.trim().slice(0, 120),
          });
        }
      }
      // Track multiline empty catch blocks (`catch (e) {\n  // optional comment\n}`).
      if (pendingEmptyCatchLine !== null) {
        const stripped = content.replace(/\/\*.*?\*\//g, '').replace(/\/\/.*$/, '').trim();
        if (stripped === '}') {
          violations.push({
            rule: 'empty_catch',
            file: currentFile,
            line: pendingEmptyCatchLine,
            snippet: 'Empty multiline catch block',
          });
          pendingEmptyCatchLine = null;
        } else if (stripped.length > 0) {
          pendingEmptyCatchLine = null;
        }
      } else if (/\bcatch\s*(\([^)]*\))?\s*\{\s*(?:\/\/.*|\/\*.*\*\/\s*)?$/.test(content)) {
        pendingEmptyCatchLine = lineNum;
      }
      lineNum++;
    } else if (rawLine.startsWith('-') && !rawLine.startsWith('---')) {
      removedExpects += countExpectCalls(rawLine.slice(1));
    } else if (!rawLine.startsWith('diff ')) {
      pendingEmptyCatchLine = null;
      lineNum++;
    }
  }

  if (
    !Number.isFinite(baselineAssertionCount) ||
    !Number.isFinite(candidateAssertionCount) ||
    baselineAssertionCount < 0 ||
    candidateAssertionCount < 0
  ) {
    violations.push({
      rule: 'assertion_drop',
      file: 'tests',
      line: 0,
      snippet: `Invalid assertion count (baseline=${String(baselineAssertionCount)}, candidate=${String(candidateAssertionCount)})`,
    });
  } else if (candidateAssertionCount < baselineAssertionCount) {
    violations.push({
      rule: 'assertion_drop',
      file: 'tests',
      line: 0,
      snippet: `Assertion count dropped from ${baselineAssertionCount} to ${candidateAssertionCount}`,
    });
  } else if (!countsProvided && removedExpects > addedExpects) {
    violations.push({
      rule: 'assertion_drop',
      file: 'tests',
      line: 0,
      snippet: `Diff removed ${removedExpects - addedExpects} expect() assertion(s) (${removedExpects} removed, ${addedExpects} added)`,
    });
  }

  return {
    passed: violations.length === 0,
    violations,
    checkedFiles: [...checkedFiles],
    baselineAssertions: countsProvided ? baselineAssertionCount : removedExpects,
    candidateAssertions: countsProvided ? candidateAssertionCount : addedExpects,
  };
}
