#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createStandaloneProxyServer, parseProxyCliArgs } from './cli/proxy-cmd.js';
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
    try {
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
    } catch (err) {
      return {
        exitCode: 1,
        output: `FAIL: could not read diff ${target}\n  ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  return {
    exitCode: cmd === 'help' || cmd === '--help' || cmd === '-h' ? 0 : 2,
    output: [
      'Airbag + Surgery CLI',
      '',
      'Commands:',
      '  check-policy [file]      Validate airbag.policy.yaml schema (default: airbag.policy.yaml)',
      '  audit-diff <diff-file>   Run deterministic Anti-Gaming Gate against a unified git diff',
      '  proxy --upstream <url>   Start standalone Airbag proxy (--policy, --state, --seed, --shadow, --admin-token)',
      '  help                     Show this help message',
    ].join('\n'),
  };
}

const isDirect =
  process.argv[1] !== undefined &&
  resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isDirect) {
  const argv = process.argv.slice(2);
  if (argv[0] === 'proxy') {
    const rest = argv.slice(1);
    if (rest.includes('--help') || rest.includes('-h')) {
      console.log(
        [
          'Usage: airbag proxy --upstream <origin> [options]',
          '',
          'Options:',
          '  --policy <file>       Path to airbag.policy.yaml (default: airbag.policy.yaml)',
          '  --upstream <origin>   Upstream origin URL (must be in policy upstream_allowlist)',
          '  --port <number>       Listen port (default: 8080)',
          '  --host <address>      Bind address (default: 127.0.0.1)',
          '  --state <file>        Persist/hydrate cohorts, rules & issues across restarts',
          '  --seed <file>         Seed frozen baseline cohorts from JSON file before serving',
          '  --admin-token <tok>   Bearer token protecting /_airbag/metrics & /_airbag/shadow-*',
          '  --shadow              Start in observe-only shadow mode (stages rules without activating)',
          '  --allow-loopback      Allow loopback origins explicitly listed in upstream_allowlist',
          '  --help, -h            Show this help message',
        ].join('\n')
      );
      process.exit(0);
    }
    const parsed = parseProxyCliArgs(rest);
    if (!parsed.ok) {
      console.error(`FAIL: ${parsed.error}`);
      process.exit(2);
    }
    try {
      const server = await createStandaloneProxyServer(parsed.args);
      console.log(
        `Airbag standalone proxy (${server.proxy.getMode()}) listening at ${server.url} -> ${parsed.args.upstreamUrl}`
      );
      console.log(`  health: ${server.url}/_airbag/health`);
      console.log(`  metrics: ${server.url}/_airbag/metrics`);
      console.log(`  shadow report: ${server.url}/_airbag/shadow-report`);
      const stop = async () => {
        await server.app.close(); // onClose hook handles persist() exactly once
        process.exit(0);
      };
      process.on('SIGINT', stop);
      process.on('SIGTERM', stop);
    } catch (err) {
      console.error(`FAIL: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  } else {
    const res = runCli(argv);
    console.log(res.output);
    process.exit(res.exitCode);
  }
}
