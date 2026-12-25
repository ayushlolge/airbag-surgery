import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { loadPolicy } from './policy/loader.js';
import { checkDiffAntiGaming } from './surgery/anti-gaming.js';

export function runCli(argv: string[]): { exitCode: number; output: string } {
  const [cmd = 'help', arg1] = argv;

  if (cmd === 'check-policy') {
    const target = resolve(process.cwd(), arg1 ?? 'airbag.policy.yaml');
    try {
      const policy = loadPolicy(target);
      const endpoints = Object.keys(policy.endpoints);
      const lines = [
        `PASS: ${target} is valid (version=${policy.version}, default_action=${policy.default_action})`,
        `  upstream_allowlist: ${policy.upstream_allowlist.join(', ')}`,
        `  endpoints (${endpoints.length}): ${endpoints.join(', ')}`,
      ];
      return { exitCode: 0, output: lines.join('\n') };
    } catch (err) {
      return {
        exitCode: 1,
        output: `FAIL: invalid policy ${target}\n  ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  if (cmd === 'audit-diff') {
    if (!arg1) {
      return { exitCode: 2, output: 'Usage: airbag audit-diff <path-to-unified-diff>' };
    }
    const target = resolve(process.cwd(), arg1);
    const diff = readFileSync(target, 'utf8');
    const report = checkDiffAntiGaming({ unifiedDiff: diff, allowTestEdits: false });
    if (report.passed) {
      return {
        exitCode: 0,
        output: `PASS: Anti-Gaming Gate clean (${report.checkedFiles.length} file(s) checked, 0 violations)`,
      };
    }
    const details = report.violations.map((v) => `  - [${v.rule}] ${v.file}:${v.line} ${v.snippet}`).join('\n');
    return {
      exitCode: 1,
      output: `FAIL: Anti-Gaming Gate found ${report.violations.length} violation(s):\n${details}`,
    };
  }

  return {
    exitCode: cmd === 'help' || cmd === '--help' || cmd === '-h' ? 0 : 2,
    output: [
      'Airbag + Surgery CLI',
      '',
      'Commands:',
      '  check-policy [file]      Validate airbag.policy.yaml schema (default: airbag.policy.yaml)',
      '  audit-diff <diff-file>   Run deterministic Anti-Gaming Gate against a unified git diff',
      '  help                     Show this help message',
    ].join('\n'),
  };
}

const isDirect = process.argv[1] !== undefined && resolve(process.argv[1]).endsWith('cli.ts');
if (isDirect) {
  const res = runCli(process.argv.slice(2));
  console.log(res.output);
  process.exit(res.exitCode);
}
