import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { CompiledShimRule } from '../../src/shim/dsl.js';
import { planAstMigration } from '../../src/surgery/ast-migrator.js';
import { SurgeryEngine } from '../../src/surgery/engine.js';

function initTempGitRepo(root: string): void {
  execFileSync('git', ['init', '-b', 'main'], { cwd: root, stdio: 'pipe' });
  execFileSync('git', ['-c', 'user.name=Test', '-c', 'user.email=test@local', 'add', '-A'], {
    cwd: root,
    stdio: 'pipe',
  });
  execFileSync('git', ['-c', 'user.name=Test', '-c', 'user.email=test@local', 'commit', '-m', 'init'], {
    cwd: root,
    stdio: 'pipe',
  });
}

describe('Stage 2 — Generic TypeScript Compiler API Surgery', () => {
  it('S2.1: migrates a completely arbitrary non-demo TypeScript repo (typed access, destructuring, routes) and preserves comments & tests/', async () => {
    const repo = mkdtempSync(join(tmpdir(), 'airbag-s2-repo-'));
    try {
      mkdirSync(join(repo, 'shipping-app/src'), { recursive: true });
      mkdirSync(join(repo, 'shipping-app/tests'), { recursive: true });

      writeFileSync(
        join(repo, 'shipping-app/tsconfig.json'),
        JSON.stringify({
          compilerOptions: {
            target: 'ES2022',
            module: 'NodeNext',
            moduleResolution: 'NodeNext',
            strict: true,
            skipLibCheck: true,
            types: [],
            noEmit: true,
          },
          include: ['src/**/*.ts', 'tests/**/*.ts'],
        }),
        'utf8'
      );

      writeFileSync(
        join(repo, 'shipping-app/src/models.ts'),
        [
          'export interface ShipmentQuote {',
          '  quote_id: string;',
          '  carrier: string;',
          '  tracking_phone: string;',
          '}',
        ].join('\n'),
        'utf8'
      );

      writeFileSync(
        join(repo, 'shipping-app/src/carrier-client.ts'),
        [
          "import type { ShipmentQuote } from './models.js';",
          'export async function fetchQuote(baseUrl: string): Promise<ShipmentQuote> {',
          '  const url = `${baseUrl}/v1/quotes`;',
          '  void url;',
          "  return { quote_id: 'q_1', carrier: 'ups', tracking_phone: '+1-555-0142' };",
          '}',
        ].join('\n'),
        'utf8'
      );

      writeFileSync(
        join(repo, 'shipping-app/src/alerts.ts'),
        [
          "import type { ShipmentQuote } from './models.js';",
          '// NOTE: legacy comment mentioning tracking_phone must stay untouched!',
          'export function formatSms(q: ShipmentQuote): string {',
          '  return `SMS ${q.tracking_phone}`;',
          '}',
          'export function formatDestructured(q: ShipmentQuote): string {',
          '  const { tracking_phone } = q;',
          '  return `DESTR ${tracking_phone}`;',
          '}',
          'export function readUntyped(raw: any): string {',
          '  return String(raw.tracking_phone);',
          '}',
        ].join('\n'),
        'utf8'
      );

      writeFileSync(
        join(repo, 'shipping-app/tests/quote.test.ts'),
        [
          "import { formatSms } from '../src/alerts.js';",
          'export function runAssert() {',
          "  return formatSms({ quote_id: 'q', carrier: 'ups', tracking_phone: '+1-555-0100' });",
          '}',
        ].join('\n'),
        'utf8'
      );

      writeFileSync(
        join(repo, 'verify.mjs'),
        [
          "import { readFileSync } from 'node:fs';",
          "const models = readFileSync('shipping-app/src/models.ts', 'utf8');",
          "const alerts = readFileSync('shipping-app/src/alerts.ts', 'utf8');",
          "const client = readFileSync('shipping-app/src/carrier-client.ts', 'utf8');",
          "if (!models.includes('recipient_mobile: string')) process.exit(1);",
          "if (!alerts.includes('q.recipient_mobile')) process.exit(1);",
          "if (!alerts.includes('recipient_mobile: tracking_phone')) process.exit(1);",
          "if (!alerts.includes('comment mentioning tracking_phone')) process.exit(1);",
          "if (!alerts.includes('raw.tracking_phone')) process.exit(1);",
          "if (!client.includes('/v2/shipping/quotes')) process.exit(1);",
          "console.log('GENERIC_AST_VERIFIED');",
        ].join('\n'),
        'utf8'
      );

      writeFileSync(join(repo, '.gitignore'), '.airbag-worktrees\nnode_modules\n', 'utf8');
      initTempGitRepo(repo);

      const rule: CompiledShimRule = {
        rule_id: 'shim_shipping_quotes_v2',
        version: 1,
        endpoint: 'POST /v1/quotes',
        route_rewrite: { to_path: '/v2/shipping/quotes', allowlisted_host_only: true },
        capability_header: 'X-Airbag-Schema-Version',
        response_ops: [{ op: 'rename', from: 'recipient_mobile', to: 'tracking_phone' }],
        bigint_safe: true,
        expires_after_zero_v1_days: 14,
        created_at: new Date().toISOString(),
        verified_samples: 3,
        rationale: ['Generic AST migration test'],
        active: true,
      };

      const engine = new SurgeryEngine({
        repoRoot: repo,
        checkoutDir: 'shipping-app',
        tsconfigName: 'tsconfig.json',
        contractVerifyArgs: ['verify.mjs'],
      });

      const pr1 = await engine.runPr1Migration({ rule, v2Sample: { recipient_mobile: '+1-555-0142' } });
      expect(pr1.checks.typecheckPassed).toBe(true);
      expect(pr1.checks.antiGamingPassed).toBe(true);
      expect(pr1.checks.v2ContractPassed).toBe(true);
      expect(pr1.checks.v2ContractOutput).toContain('GENERIC_AST_VERIFIED');
      expect(pr1.bodyMarkdown).toContain('tracking_phone');
      expect(pr1.bodyMarkdown).toContain('Untyped Boundaries Flagged');
      // Verify tests/ was NEVER modified!
      expect(pr1.filesChanged.some((f) => f.includes('tests/'))).toBe(false);
      // Verify PR #1 diff actually rewrote typed files while preserving comment
      expect(pr1.diff).toContain('+  recipient_mobile: string;');
      expect(pr1.diff).toContain('+  const { recipient_mobile: tracking_phone } = q;');
      expect(pr1.diff).toContain('/v2/shipping/quotes');

      // Verify PR #2 deletes the tracked shim cleanly
      const pr2 = await engine.runPr2DeleteShim({ rule, pr1, drainDaysElapsed: 14 });
      expect(pr2.diff).toContain('deleted file mode 100644');
      expect(pr2.filesChanged).toEqual(['shims/shim_shipping_quotes_v2.yaml']);

      // Ensure original tests file on main is untouched
      expect(readFileSync(join(repo, 'shipping-app/tests/quote.test.ts'), 'utf8')).toContain('tracking_phone');
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it('S2.2: planAstMigration locates user_phone and /v1/charge inside demo-checkout with zero hardcoded symbols', () => {
    const rule: CompiledShimRule = {
      rule_id: 'shim_demo_ast_check',
      version: 1,
      endpoint: 'POST /v1/charge',
      route_rewrite: { to_path: '/v2/payments/charge', allowlisted_host_only: true },
      capability_header: 'X-Airbag-Schema-Version',
      response_ops: [{ op: 'rename', from: 'customer_mobile', to: 'user_phone' }],
      bigint_safe: true,
      expires_after_zero_v1_days: 14,
      created_at: new Date().toISOString(),
      verified_samples: 1,
      rationale: ['AST verification against demo-checkout'],
      active: true,
    };
    const plan = planAstMigration({
      workRoot: process.cwd(),
      checkoutDir: 'demo-checkout',
      rule,
      targetInterfaces: ['ChargeResponse'],
    });
    expect(plan.filesTouched).toContain('demo-checkout/src/types.ts');
    expect(plan.filesTouched).toContain('demo-checkout/src/payment-client.ts');
    expect(plan.filesTouched).toContain('demo-checkout/src/checkout-service.ts');
    expect(plan.filesTouched).toContain('demo-checkout/src/sms-notifier.ts');
    expect(plan.edits.some((e) => e.replacement === 'customer_mobile')).toBe(true);
    expect(plan.edits.some((e) => e.replacement === '/v2/payments/charge')).toBe(true);
  });
});
