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
  { rule: 'ts_suppression', pattern: /@ts-ignore|@ts-expect-error/ },
  { rule: 'any_escape', pattern: /\bas\s+any\b|\bas\s+unknown\s+as\b/ },
  { rule: 'eslint_disable', pattern: /eslint-disable/ },
  { rule: 'python_suppression', pattern: /#\s*type:\s*ignore|#\s*noqa\b/ },
  { rule: 'empty_catch', pattern: /catch\s*(\([^)]*\))?\s*\{\s*\}/ },
  { rule: 'test_skip', pattern: /\.(skip|only)\s*\(|\b(xit|xdescribe)\s*\(/ },
];

export function isTestPath(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, '/');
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
  const {
    unifiedDiff,
    baselineAssertionCount = 0,
    candidateAssertionCount = baselineAssertionCount,
    allowTestEdits = false,
  } = input;

  const violations: AntiGamingViolation[] = [];
  const checkedFiles = new Set<string>();
  const flaggedTestFiles = new Set<string>();
  let currentFile = 'unknown';
  let lineNum = 0;

  for (const rawLine of unifiedDiff.split(/\r?\n/)) {
    if (rawLine.startsWith('+++ b/')) {
      currentFile = rawLine.slice('+++ b/'.length).trim();
      checkedFiles.add(currentFile);
      if (!allowTestEdits && isTestPath(currentFile) && !flaggedTestFiles.has(currentFile)) {
        flaggedTestFiles.add(currentFile);
        violations.push({
          rule: 'unapproved_test_edit',
          file: currentFile,
          line: 0,
          snippet: `Modified test file without human approval: ${currentFile}`,
        });
      }
      continue;
    }

    if (rawLine.startsWith('@@ ')) {
      const m = rawLine.match(/\+(\d+)/);
      lineNum = m ? Number(m[1]) : 0;
      continue;
    }

    if (rawLine.startsWith('+') && !rawLine.startsWith('+++')) {
      const content = rawLine.slice(1);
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
      lineNum++;
    } else if (!rawLine.startsWith('-') && !rawLine.startsWith('---') && !rawLine.startsWith('diff ')) {
      lineNum++;
    }
  }

  if (candidateAssertionCount < baselineAssertionCount) {
    violations.push({
      rule: 'assertion_drop',
      file: 'tests',
      line: 0,
      snippet: `Assertion count dropped from ${baselineAssertionCount} to ${candidateAssertionCount}`,
    });
  }

  return {
    passed: violations.length === 0,
    violations,
    checkedFiles: [...checkedFiles],
    baselineAssertions: baselineAssertionCount,
    candidateAssertions: candidateAssertionCount,
  };
}
