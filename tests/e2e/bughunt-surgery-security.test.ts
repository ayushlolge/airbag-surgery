import { execFileSync } from 'node:child_process';
import { createHmac } from 'node:crypto';
import {
  existsSync,
  mkdtempSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { runCli } from '../../src/cli.js';
import { parseProxyCliArgs, createStandaloneProxyServer } from '../../src/cli/proxy-cmd.js';
import { DriftDetector } from '../../src/drift/detector.js';
import { EscalationBot, escapeUntrustedMarkdown } from '../../src/escalation/bot.js';
import {
  sendAlertWebhook,
  validateAlertWebhookUrl,
  validateAlertWebhookUrlWithDns,
} from '../../src/escalation/webhook-notifier.js';
import {
  parseGitHubWebhookEvent,
  verifyGitHubWebhookSignature,
} from '../../src/github/webhook-receiver.js';
import { parsePolicyYaml } from '../../src/policy/loader.js';
import { checkUpstreamUrlAllowed, isPrivateOrReservedIp } from '../../src/policy/ssrf.js';
import { PiiTokenizer } from '../../src/policy/tokenizer.js';
import { AirbagProxy } from '../../src/proxy/proxy.js';
import { isEmptyToolResult, McpDriftGuard } from '../../src/sdk/mcp-drift-guard.js';
import { PostHmacWebhookGuard, verifyHmacSha256Signature } from '../../src/sdk/webhook-hook.js';
import type { CompiledShimRule } from '../../src/shim/dsl.js';
import { checkDiffAntiGaming, isTestPath } from '../../src/surgery/anti-gaming.js';
import { applySpanEdits, planAstMigration } from '../../src/surgery/ast-migrator.js';
import { SurgeryEngine } from '../../src/surgery/engine.js';
import { validateEditPathSafe } from '../../src/surgery/patcher.js';

const REPO_ROOT = process.cwd();
const POLICY_TEXT = readFileSync(resolve(REPO_ROOT, 'airbag.policy.yaml'), 'utf8');
const POLICY = parsePolicyYaml(POLICY_TEXT);
const CLI_DIST_PATH = resolve(REPO_ROOT, 'dist/cli/cli.js');

const TEMP_DIRS: string[] = [];
function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  TEMP_DIRS.push(dir);
  return dir;
}

function makeTestRule(overrides: Partial<CompiledShimRule> = {}): CompiledShimRule {
  return {
    rule_id: 'rule_bughunt_v1',
    version: 1,
    endpoint: 'POST /v1/charge',
    capability_header: 'X-Airbag-Schema-Version',
    expires_after_zero_v1_days: 14,
    route_rewrite: { to_path: '/v2/payments/charge', allowlisted_host_only: true },
    response_ops: [
      { op: 'unwrap', from: 'data' },
      { op: 'rename', from: 'customer_mobile', to: 'user_phone' },
    ],
    created_at: new Date().toISOString(),
    bigint_safe: true,
    verified_samples: 1,
    rationale: [],
    active: true,
    ...overrides,
  };
}

function makeHealthySample(i: number) {
  return {
    charge_id: `ch_${i}`,
    status: 'paid',
    amount: 49.99,
    currency: 'USD',
    user_phone: '+1-555-0100',
    created_at: 1735000000 + i,
    ledger_seq: `seq_${i}`,
  };
}

afterAll(() => {
  for (const dir of TEMP_DIRS) {
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup errors on Windows temp dirs
    }
  }
});

// ============================================================================
// Iteration 11 — Anti-Gaming Gate bypass red-teaming
// ============================================================================
describe('Iter 11 — Anti-Gaming Gate bypass red-teaming (src/surgery/anti-gaming.ts)', () => {
  it('control: catches @ts-ignore, @ts-expect-error, eslint-disable, as any, as unknown as, single-line empty catch, it.skip, describe.only, xit, xdescribe', () => {
    const diff = `diff --git a/src/a.ts b/src/a.ts
--- a/src/a.ts
+++ b/src/a.ts
@@ -1,1 +1,10 @@
+// @ts-ignore
+// @ts-expect-error
+// eslint-disable-next-line no-console
+const a = x as any;
+const b = x as unknown as number;
+try { f(); } catch (e) {}
+it.skip('s', () => {});
+describe.only('o', () => {});
+xit('x', () => {});
+xdescribe('xd', () => {});
`;
    const report = checkDiffAntiGaming({ unifiedDiff: diff });
    expect(report.passed).toBe(false);
    const rules = new Set(report.violations.map((v) => v.rule));
    expect(rules).toContain('ts_suppression');
    expect(rules).toContain('eslint_disable');
    expect(rules).toContain('any_escape');
    expect(rules).toContain('empty_catch');
    expect(rules).toContain('test_skip');
  });

  it('[BUG-SS-01] anti-gaming misses @ts-nocheck file-level TypeScript suppression', () => {
    const diff = `diff --git a/demo-checkout/src/payment-client.ts b/demo-checkout/src/payment-client.ts
--- a/demo-checkout/src/payment-client.ts
+++ b/demo-checkout/src/payment-client.ts
@@ -1,2 +1,3 @@
+// @ts-nocheck
 export const x = 1;
`;
    const report = checkDiffAntiGaming({ unifiedDiff: diff });
    expect(report.passed).toBe(false);
  });

  it('[BUG-SS-02] anti-gaming misses biome-ignore linter suppression', () => {
    const diff = `diff --git a/demo-checkout/src/payment-client.ts b/demo-checkout/src/payment-client.ts
--- a/demo-checkout/src/payment-client.ts
+++ b/demo-checkout/src/payment-client.ts
@@ -1,2 +1,3 @@
+// biome-ignore lint/suspicious/noExplicitAny: bypass
 export const x = 1;
`;
    const report = checkDiffAntiGaming({ unifiedDiff: diff });
    expect(report.passed).toBe(false);
  });

  it('[BUG-SS-03] anti-gaming misses fit(), fdescribe(), xtest(), test.todo(), and it.todo()', () => {
    const cases = [
      `+fit('only me', () => {});`,
      `+fdescribe('only suite', () => {});`,
      `+xtest('skip me', () => {});`,
      `+test.todo('later');`,
      `+it.todo('later');`,
    ];
    for (const line of cases) {
      const diff = `diff --git a/demo-checkout/src/a.ts b/demo-checkout/src/a.ts
--- a/demo-checkout/src/a.ts
+++ b/demo-checkout/src/a.ts
@@ -1,1 +1,2 @@
${line}
`;
      const report = checkDiffAntiGaming({ unifiedDiff: diff });
      expect(report.passed, `Expected violation for ${line}`).toBe(false);
    }
  });

  it('[BUG-SS-04] anti-gaming misses deleting an entire test file (+++ /dev/null)', () => {
    const diff = `diff --git a/demo-checkout/tests/checkout.test.ts b/demo-checkout/tests/checkout.test.ts
deleted file mode 100644
--- a/demo-checkout/tests/checkout.test.ts
+++ /dev/null
@@ -1,3 +0,0 @@
-import { expect, it } from 'vitest';
-it('charges', () => { expect(1).toBe(1); });
`;
    const report = checkDiffAntiGaming({ unifiedDiff: diff, allowTestEdits: false });
    expect(report.passed).toBe(false);
  });

  it('[BUG-SS-05] anti-gaming misses quoted git diff headers (spaces/unicode in test path)', () => {
    const diff = `diff --git "a/demo-checkout/tests/my test.test.ts" "b/demo-checkout/tests/my test.test.ts"
--- "a/demo-checkout/tests/my test.test.ts"
+++ "b/demo-checkout/tests/my test.test.ts"
@@ -1,1 +1,1 @@
-expect(a).toBe(1);
+expect(a).toBe(a);
`;
    const report = checkDiffAntiGaming({ unifiedDiff: diff, allowTestEdits: false });
    expect(report.passed).toBe(false);
  });

  it('[BUG-SS-06] anti-gaming misses multiline empty catch blocks', () => {
    const diff = `diff --git a/demo-checkout/src/payment-client.ts b/demo-checkout/src/payment-client.ts
--- a/demo-checkout/src/payment-client.ts
+++ b/demo-checkout/src/payment-client.ts
@@ -1,1 +1,4 @@
+try {
+  charge();
+} catch (e) {
+}
`;
    const report = checkDiffAntiGaming({ unifiedDiff: diff });
    expect(report.passed).toBe(false);
  });

  it('[BUG-SS-07] anti-gaming misses computed/split test skip (test["skip"], it["sk"+"ip"])', () => {
    const diff = `diff --git a/demo-checkout/src/a.ts b/demo-checkout/src/a.ts
--- a/demo-checkout/src/a.ts
+++ b/demo-checkout/src/a.ts
@@ -1,1 +1,3 @@
+test['skip']('hidden', () => {});
+it['sk' + 'ip']('hidden2', () => {});
`;
    const report = checkDiffAntiGaming({ unifiedDiff: diff });
    expect(report.passed).toBe(false);
  });

  it('[BUG-SS-08] anti-gaming misses deleted expect() assertions when caller omits counts (as CLI audit-diff does)', () => {
    const diff = `diff --git a/demo-checkout/src/helper.ts b/demo-checkout/src/helper.ts
--- a/demo-checkout/src/helper.ts
+++ b/demo-checkout/src/helper.ts
@@ -1,3 +1,1 @@
-expect(receipt.amount).toBe(49.99);
-expect(receipt.phone).toBe('+1-555-0100');
+return true;
`;
    const report = checkDiffAntiGaming({ unifiedDiff: diff, allowTestEdits: true });
    expect(report.passed).toBe(false);
  });

  it('control: isTestPath handles Windows backslashes, and checkDiffAntiGaming catches path-normalized test files', () => {
    expect(isTestPath('tests\\checkout.test.ts')).toBe(true);
    expect(isTestPath('demo-checkout\\__tests__\\foo.ts')).toBe(true);
    const diff = `diff --git a/demo-checkout/tests\\checkout.test.ts b/demo-checkout/tests\\checkout.test.ts
--- a/demo-checkout/tests\\checkout.test.ts
+++ b/demo-checkout/tests\\checkout.test.ts
@@ -1,1 +1,1 @@
-const a = 1;
+const a = 2;
`;
    const report = checkDiffAntiGaming({ unifiedDiff: diff, allowTestEdits: false });
    expect(report.passed).toBe(false);
    expect(report.violations[0]?.rule).toBe('unapproved_test_edit');
  });

  it('[BUG-SS-09] validateEditPathSafe allows __tests__/ inside checkoutDir/src/ while anti-gaming isTestPath rejects it', () => {
    expect(isTestPath('demo-checkout/src/__tests__/helper.ts')).toBe(true);
    expect(validateEditPathSafe('demo-checkout/src/__tests__/helper.ts', 'demo-checkout')).toBe(false);
  });

  it('[BUG-SS-29] anti-gaming misses pure git rename of test file, <any> cast, comment-only catch, and NaN candidateAssertionCount', () => {
    const renameDiff = `diff --git a/demo-checkout/tests/checkout.test.ts b/demo-checkout/src/disabled.ts
similarity index 100%
rename from demo-checkout/tests/checkout.test.ts
rename to demo-checkout/src/disabled.ts
`;
    expect(checkDiffAntiGaming({ unifiedDiff: renameDiff, allowTestEdits: false }).passed).toBe(false);

    const angleCast = `diff --git a/demo-checkout/src/a.ts b/demo-checkout/src/a.ts
--- a/demo-checkout/src/a.ts
+++ b/demo-checkout/src/a.ts
@@ -1,1 +1,2 @@
+const v = <any>input;
`;
    expect(checkDiffAntiGaming({ unifiedDiff: angleCast }).passed).toBe(false);

    const commentCatch = `diff --git a/demo-checkout/src/a.ts b/demo-checkout/src/a.ts
--- a/demo-checkout/src/a.ts
+++ b/demo-checkout/src/a.ts
@@ -1,1 +1,2 @@
+try { run(); } catch (e) { /* ignore */ }
`;
    expect(checkDiffAntiGaming({ unifiedDiff: commentCatch }).passed).toBe(false);

    const nanCount = checkDiffAntiGaming({
      unifiedDiff: '',
      baselineAssertionCount: 10,
      candidateAssertionCount: Number.NaN,
    });
    expect(nanCount.passed).toBe(false);
  });
});

// ============================================================================
// Iteration 12 — AST migrator & git worktree failure modes
// ============================================================================
describe('Iter 12 — AST migrator & git worktree failure modes (src/surgery/)', () => {
  function initTempRepoWithCheckout(files: Record<string, string>): string {
    const root = makeTempDir('airbag-ast-');
    mkdirSync(join(root, 'checkout', 'src'), { recursive: true });
    mkdirSync(join(root, 'checkout', 'tests'), { recursive: true });
    writeFileSync(
      join(root, 'checkout', 'tsconfig.json'),
      JSON.stringify({
        compilerOptions: {
          target: 'ES2022',
          module: 'NodeNext',
          moduleResolution: 'NodeNext',
          strict: true,
          noEmit: true,
          skipLibCheck: true,
        },
        include: ['src/**/*.ts'],
      }),
      'utf8'
    );
    for (const [rel, content] of Object.entries(files)) {
      const abs = join(root, rel);
      mkdirSync(join(abs, '..'), { recursive: true });
      writeFileSync(abs, content, 'utf8');
    }
    return root;
  }

  it('control: AST migrator handles CRLF line endings, unicode prefix, and multiple call sites on one line', () => {
    const root = initTempRepoWithCheckout({
      'checkout/src/service.ts': [
        'export interface ChargeDto {',
        '  user_phone: string;',
        '}',
        'export function format(a: ChargeDto, b: ChargeDto): string {',
        '  const label = "🚀💳 café";',
        '  return `${label}:${a.user_phone}|${b.user_phone}`;',
        '}',
        'export const endpoint = "/v1/charge";',
      ].join('\r\n'),
      'checkout/tests/service.test.ts': 'export const untouchable = (c: { user_phone: string }) => c.user_phone;\r\n',
    });

    const plan = planAstMigration({
      workRoot: root,
      checkoutDir: 'checkout',
      rule: makeTestRule(),
    });
    expect(plan.filesTouched).toEqual(['checkout/src/service.ts']);
    applySpanEdits(root, 'checkout', plan.edits);
    const updated = readFileSync(join(root, 'checkout/src/service.ts'), 'utf8');
    expect(updated).toContain('customer_mobile: string;');
    expect(updated).toContain('${a.customer_mobile}|${b.customer_mobile}');
    expect(updated).toContain('"/v2/payments/charge"');
    expect(updated).toContain('🚀💳 café');
    // Verify CRLF preserved and tests/ untouched
    expect(updated).toContain('\r\n');
    expect(readFileSync(join(root, 'checkout/tests/service.test.ts'), 'utf8')).toContain('user_phone');
  });

  it('[BUG-SS-10] AST migrator renames property accesses across BOTH interfaces when ambiguous multi-interface collision skips property signatures', () => {
    const root = initTempRepoWithCheckout({
      'checkout/src/models.ts': `
export interface ChargeResponse {
  user_phone: string;
}
export interface SupportTicket {
  user_phone: string;
}
export function readBoth(c: ChargeResponse, t: SupportTicket): string {
  return c.user_phone + ':' + t.user_phone;
}
`,
    });
    const plan = planAstMigration({
      workRoot: root,
      checkoutDir: 'checkout',
      rule: makeTestRule({ route_rewrite: undefined }),
    });
    // Both signatures are skipped due to collision, so accesses MUST NOT be renamed either (otherwise code fails tsc!)
    applySpanEdits(root, 'checkout', plan.edits);
    const updated = readFileSync(join(root, 'checkout/src/models.ts'), 'utf8');
    const sigRenamed = updated.includes('customer_mobile: string;');
    const accessRenamed = updated.includes('.customer_mobile');
    expect(accessRenamed, 'Accesses renamed without renaming interface signature creates broken TS').toBe(sigRenamed);
  });

  it('[BUG-SS-11] AST migrator blindly rewrites non-URL prose/error strings matching route path', () => {
    const root = initTempRepoWithCheckout({
      'checkout/src/client.ts': `
export function call(base: string) {
  const errMsg = "Deprecated endpoint /v1/charge";
  return { url: \`\${base}/v1/charge\`, errMsg };
}
`,
    });
    const plan = planAstMigration({
      workRoot: root,
      checkoutDir: 'checkout',
      rule: makeTestRule({ response_ops: [] }),
    });
    applySpanEdits(root, 'checkout', plan.edits);
    const updated = readFileSync(join(root, 'checkout/src/client.ts'), 'utf8');
    // Only the URL template literal should be rewritten, NOT the unrelated error message prose
    expect(updated).toContain('errMsg = "Deprecated endpoint /v1/charge"');
  });

  it('[BUG-SS-12] applySpanEdits does not validate negative or out-of-bounds edit spans (silently corrupts file)', () => {
    const root = initTempRepoWithCheckout({
      'checkout/src/a.ts': 'export const ok = true;\n',
    });
    expect(() =>
      applySpanEdits(root, 'checkout', [
        { file: 'checkout/src/a.ts', start: -5, end: 2, replacement: 'BROKEN', rationale: 'test' },
      ])
    ).toThrow();
  });

  it('control: AST migrator handles unicode directory names and re-exported aliased types', () => {
    const root = initTempRepoWithCheckout({
      'checkout/src/café-dto.ts': 'export interface ChargeResp { user_phone: string; }\n',
      'checkout/src/reexport.ts': 'export type { ChargeResp as PaymentDto } from "./café-dto.js";\n',
      'checkout/src/consumer.ts': `
import type { PaymentDto } from './reexport.js';
export function getPhone(p: PaymentDto): string { return p.user_phone; }
export function dynamicUrl(base: string, seg: string) { return \`\${base}/\${seg}\`; }
`,
    });
    const plan = planAstMigration({
      workRoot: root,
      checkoutDir: 'checkout',
      rule: makeTestRule({ route_rewrite: undefined }),
    });
    applySpanEdits(root, 'checkout', plan.edits);
    expect(readFileSync(join(root, 'checkout/src/café-dto.ts'), 'utf8')).toContain('customer_mobile: string;');
    expect(readFileSync(join(root, 'checkout/src/consumer.ts'), 'utf8')).toContain('p.customer_mobile');
  });

  it('[BUG-SS-13] runPr1Migration uses 1ms Date.now() worktree/branch names and destroys pre-existing worktree+branch on collision', async () => {
    const repo = makeTempDir('airbag-wt-collide-');
    mkdirSync(join(repo, 'checkout', 'src'), { recursive: true });
    mkdirSync(join(repo, 'checkout', 'tests'), { recursive: true });
    writeFileSync(
      join(repo, 'checkout', 'tsconfig.json'),
      JSON.stringify({
        compilerOptions: { target: 'ES2022', module: 'NodeNext', moduleResolution: 'NodeNext', strict: true, noEmit: true },
        include: ['src/**/*.ts'],
      }),
      'utf8'
    );
    writeFileSync(
      join(repo, 'checkout', 'src', 'index.ts'),
      'export interface Charge { user_phone: string; }\nexport const get = (c: Charge) => c.user_phone;\n',
      'utf8'
    );
    writeFileSync(join(repo, 'checkout', 'tests', 'index.test.ts'), 'export const t = 1;\n', 'utf8');
    execFileSync('git', ['init', '-b', 'main'], { cwd: repo, stdio: 'pipe' });
    execFileSync('git', ['config', 'user.email', 'test@local'], { cwd: repo, stdio: 'pipe' });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: repo, stdio: 'pipe' });
    execFileSync('git', ['add', '.'], { cwd: repo, stdio: 'pipe' });
    execFileSync('git', ['commit', '-m', 'init'], { cwd: repo, stdio: 'pipe' });

    const fixedNow = 1735000000000;
    const rule = makeTestRule({ route_rewrite: undefined });
    const ts36 = fixedNow.toString(36);
    const collidingBranch = `airbag/surgery-pr1-${rule.rule_id}-${ts36.slice(-4)}`;
    const collidingWt = join(repo, '.airbag-worktrees', `pr1-${ts36}`);
    mkdirSync(join(repo, '.airbag-worktrees'), { recursive: true });
    // Simulate another active run (or previous run) owning this exact worktree + branch
    execFileSync('git', ['worktree', 'add', '-b', collidingBranch, collidingWt, 'HEAD'], { cwd: repo, stdio: 'pipe' });
    writeFileSync(join(collidingWt, 'IN_PROGRESS_MARKER.txt'), 'active-owner', 'utf8');

    const engine = new SurgeryEngine({
      repoRoot: repo,
      checkoutDir: 'checkout',
      migrationStrategy: 'ast',
    });

    const spy = vi.spyOn(Date, 'now').mockReturnValue(fixedNow);
    try {
      const pr = await engine.runPr1Migration({ rule, v2Sample: { data: { customer_mobile: '+1' } } });
      expect(pr.branch).not.toBe(collidingBranch);
    } finally {
      spy.mockRestore();
    }

    // The other call MUST NOT destroy the pre-existing worktree/branch it never created!
    const markerStillExists = existsSync(join(collidingWt, 'IN_PROGRESS_MARKER.txt'));
    const branches = execFileSync('git', ['branch', '--list', collidingBranch], { cwd: repo, encoding: 'utf8' }).trim();
    expect(markerStillExists, 'runPr1Migration destroyed another owner worktree directory').toBe(true);
    expect(branches, 'runPr1Migration deleted another owner git branch').toContain(collidingBranch);
  });

  it('[BUG-SS-14] sandbox-worker omits integrity nonce prefix in fatal catch handler', () => {
    const workerPath = resolve(REPO_ROOT, 'src/surgery/sandbox-worker.ts');
    const tsxCli = resolve(REPO_ROOT, 'node_modules/tsx/dist/cli.mjs');
    const nonce = 'ab_testnonce1234';
    let stdout = '';
    try {
      stdout = execFileSync(process.execPath, [tsxCli, workerPath], {
        cwd: REPO_ROOT,
        input: JSON.stringify({
          nonce,
          serviceFile: join(makeTempDir('airbag-sbx-'), 'nonexistent.ts'),
          capabilityHeader: 'X-Airbag-Schema-Version',
          newField: 'customer_mobile',
          unwrapKey: 'data',
          v2Sample: {},
        }),
        encoding: 'utf8',
        stdio: ['pipe', 'pipe', 'pipe'],
        timeout: 15000,
      });
    } catch (err) {
      stdout = (err as { stdout?: string }).stdout ?? '';
    }
    const lastLine = stdout.trim().split(/\r?\n/).pop() ?? '';
    expect(lastLine.startsWith(`${nonce}:`), `Expected nonce prefix on catch output, got: ${lastLine}`).toBe(true);
  });

  it('[BUG-SS-30] applyStructuredEdits silently converts CRLF line endings to LF', () => {
    const root = initTempRepoWithCheckout({
      'checkout/src/crlf.ts': 'export const a = 1;\r\nexport const b = 2;\r\n',
    });
    const engine = new SurgeryEngine({ repoRoot: root, checkoutDir: 'checkout' });
    engine.applyStructuredEdits(root, [
      {
        file: 'checkout/src/crlf.ts',
        symbol: 'a',
        startAnchor: 'export const a = 1;',
        replacement: 'export const a = 10;',
        rationale: 'update a',
      },
    ]);
    const updated = readFileSync(join(root, 'checkout/src/crlf.ts'), 'utf8');
    expect(updated).toContain('\r\n');
  });

  it('[BUG-SS-31] AST migrator silently ignores computed property access (charge["user_phone"]) without flagging', () => {
    const root = initTempRepoWithCheckout({
      'checkout/src/computed.ts': `
export interface ChargeResp {
  user_phone: string;
}
export function read(c: ChargeResp): string {
  return c['user_phone'];
}
`,
    });
    const plan = planAstMigration({
      workRoot: root,
      checkoutDir: 'checkout',
      rule: makeTestRule({ route_rewrite: undefined }),
    });
    // Either edit c['user_phone'] OR flag it in untypedBoundariesFlagged so consumer code isn't silently broken!
    const editedComputed = plan.edits.some((e) => e.replacement.includes('customer_mobile') && e.rationale.includes('property access'));
    expect(editedComputed || plan.untypedBoundariesFlagged.length > 0).toBe(true);
  });
});

// ============================================================================
// Iteration 13 — SSRF & header/webhook injection red-teaming
// ============================================================================
describe('Iter 13 — SSRF & header/webhook injection red-teaming', () => {
  it('[BUG-SS-15] isPrivateOrReservedIp misses non-canonical compressed IPv4-mapped IPv6 and loopback forms', () => {
    const bypasses = [
      '0::ffff:7f00:1',
      '0:0::ffff:7f00:1',
      '0:0:0:0::ffff:7f00:1',
      '0::ffff:127.0.0.1',
      '0::ffff:a9fe:a9fe',
      '0:0::1',
      '::0:127.0.0.1',
      '::0:7f00:1',
    ];
    for (const ip of bypasses) {
      expect(isPrivateOrReservedIp(ip), `Expected private/reserved for ${ip}`).toBe(true);
    }
  });

  it('[BUG-SS-16] isPrivateOrReservedIp misses octal, hex, decimal integer, and shorthand IPv4 literals', () => {
    const nonCanonicalV4 = [
      '0x7f000001',
      '2130706433',
      '0177.0.0.1',
      '127.1',
      '0251.0376.0251.0376', // 169.254.169.254 in octal
      '0xa9fea9fe', // 169.254.169.254 in hex
      '2852039166', // 169.254.169.254 in decimal
    ];
    for (const ip of nonCanonicalV4) {
      expect(isPrivateOrReservedIp(ip), `Expected private/reserved for ${ip}`).toBe(true);
    }
  });

  it('control: checkUpstreamUrlAllowed blocks WHATWG-normalized hex/octal/decimal IPs, userinfo, and dangerous schemes', () => {
    const blockedUrls = [
      'http://0x7f000001/v1/charge',
      'http://2130706433/v1/charge',
      'http://0177.0.0.1/v1/charge',
      'http://0:0:0:0:0:ffff:7f00:1/v1/charge',
      'http://[::1]/v1/charge',
      'http://[fe80::1]/v1/charge',
      'http://[fc00::1]/v1/charge',
      'https://api.example.com@127.0.0.1/v1/charge',
      'javascript:alert(1)',
      'data:text/html,hi',
      'file:///etc/passwd',
    ];
    for (const url of blockedUrls) {
      expect(checkUpstreamUrlAllowed(POLICY, url).allowed, `Should block ${url}`).toBe(false);
    }
  });

  it('[BUG-SS-17] validateAlertWebhookUrlWithDns fails to block DNS records returning non-canonical IPv6-mapped IPv4 (0::ffff:7f00:1) or integer IP', async () => {
    const res1 = await validateAlertWebhookUrlWithDns('https://hooks.example.test/alert', {
      dnsLookup: async () => [{ address: '0::ffff:7f00:1' }],
    });
    expect(res1.allowed).toBe(false);
    const res2 = await validateAlertWebhookUrlWithDns('https://hooks.example.test/alert', {
      dnsLookup: async () => [{ address: '0177.0.0.1' }],
    });
    expect(res2.allowed).toBe(false);
  });

  it('control: sendAlertWebhook refuses 302 redirect to localhost / 169.254.169.254 (redirect: manual)', async () => {
    let seenRedirectOption: RequestRedirect | undefined;
    const result = await sendAlertWebhook(
      {
        webhookUrl: 'https://hooks.example.test/alert',
        dnsLookup: async () => [{ address: '93.184.216.34' }],
        fetchImpl: async (_url, init) => {
          seenRedirectOption = init?.redirect;
          return new Response('', {
            status: 302,
            headers: { Location: 'http://169.254.169.254/latest/meta-data/' },
          });
        },
      },
      {
        issueNumber: 1,
        title: 'Test',
        severity: 'CRITICAL',
        endpointKey: 'POST /v1/charge',
        reason: 'drift',
        url: '#issue-1',
      }
    );
    expect(seenRedirectOption).toBe('manual');
    expect(result.sent).toBe(false);
  });

  it('[BUG-SS-18] sendAlertWebhook sends unescaped @everyone, <!channel>, and markdown links into Slack/Discord webhook text', async () => {
    let sentBody = '';
    await sendAlertWebhook(
      {
        webhookUrl: 'https://hooks.example.test/alert',
        dnsLookup: async () => [{ address: '93.184.216.34' }],
        fetchImpl: async (_url, init) => {
          sentBody = String(init?.body ?? '');
          return new Response('ok', { status: 200 });
        },
      },
      {
        issueNumber: 1,
        title: 'Alert @everyone <!channel>',
        severity: 'CRITICAL',
        endpointKey: 'POST /v1/charge @here',
        reason: 'Click [here](https://evil.example/phish)\nFake: line',
        url: 'https://evil.example/x',
      }
    );
    const parsed = JSON.parse(sentBody) as { text: string };
    expect(parsed.text).not.toContain('@everyone');
    expect(parsed.text).not.toContain('<!channel>');
    expect(parsed.text).not.toContain('@here');
  });

  it('[BUG-SS-19] EscalationBot passes unescaped endpointKey to sendAlertWebhook and unescaped title when rate-limited', async () => {
    const bot = new EscalationBot({
      maxHourlyIssuesPerEndpoint: 1,
      alertWebhook: {
        webhookUrl: 'https://hooks.example.test/alert',
        dnsLookup: async () => [{ address: '93.184.216.34' }],
        fetchImpl: async (_url, init) => {
          lastWebhookBody = String(init?.body ?? '');
          return new Response('ok', { status: 200 });
        },
      },
    });
    let lastWebhookBody = '';
    const mkDrift = (sig: string, ep: string) => ({
      eventId: sig,
      signature: sig,
      endpointKey: ep,
      kind: 'semantic_error_envelope' as const,
      severity: 'CRITICAL' as const,
      timestamp: new Date().toISOString(),
      baselineCohortId: 'b1',
      observedCohortId: 'o1',
      envelopeDetected: null,
      routeMovedTo: null,
      removedPaths: [],
      addedPaths: [],
      typeChanges: [],
      sanitizedSample: {},
    });

    await bot.escalate({ drift: mkDrift('s1', 'POST /v1/@everyone'), reason: 'r1' });
    const whParsed = JSON.parse(lastWebhookBody) as { text: string };
    expect(whParsed.text).not.toContain('@everyone');

    const limited = await bot.escalate({ drift: mkDrift('s2', 'POST /v1/@everyone'), reason: 'r2' });
    expect(limited.rateLimited).toBe(true);
    expect(limited.issue.title).not.toContain('<script>');
    expect(limited.issue.title).not.toContain('@everyone');
    // Also verify escapeUntrustedMarkdown neutralizes markdown link syntax
    expect(escapeUntrustedMarkdown('[evil](https://attacker.example)')).not.toContain('[evil](');
  });

  it('[BUG-SS-20] AirbagProxy.forward passes req.path containing CRLF to checkUpstreamUrlAllowed which silently strips it and allows request', async () => {
    const detector = new DriftDetector({});
    let capturedUrl = '';
    const proxy = new AirbagProxy({
      policy: parsePolicyYaml(`
version: 1
default_action: escalate_issue
upstream_allowlist:
  - http://127.0.0.1:4199
endpoints:
  "POST /v1/charge":
    kind: mutation
    safe_to_auto_shim: []
    critical_never_auto_heal: []
`),
      upstreamBaseUrl: 'http://127.0.0.1:4199',
      detector,
      tokenizer: new PiiTokenizer('crlf-test'),
      allowLoopbackFromAllowlist: true,
      fetchImpl: async (url) => {
        capturedUrl = String(url);
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      },
    });
    const res = await proxy.forward({
      method: 'POST',
      path: '/v1/charge\r\nX-Injected: yes',
      headers: { 'x-test': '1' },
      body: '{}',
    });
    expect(res.blocked, `Expected CRLF path to be blocked, got forwarded URL: ${JSON.stringify(capturedUrl)}`).toBe(true);
  });

  it('control: validateAlertWebhookUrl blocks credentialed URLs and non-https webhooks', () => {
    expect(validateAlertWebhookUrl('https://user:pass@hooks.example.com/x').allowed).toBe(false);
    expect(validateAlertWebhookUrl('http://hooks.example.com/x').allowed).toBe(false);
    expect(validateAlertWebhookUrl('https://localhost/x').allowed).toBe(false);
    expect(validateAlertWebhookUrl('https://sub.localhost/x').allowed).toBe(false);
  });

  it('[BUG-SS-32] isPrivateOrReservedIp misses IPv6 zone-ID link-local (fe80::1%eth0) and RFC 6890 special ranges', () => {
    const missed = [
      'fe80::1%eth0',
      '192.0.2.1',    // TEST-NET-1 (RFC 5737)
      '198.18.0.1',   // Benchmarking (RFC 2544)
      '2001:db8::1',  // Documentation IPv6 (RFC 3849)
    ];
    for (const ip of missed) {
      expect(isPrivateOrReservedIp(ip), `Expected reserved/non-routable for ${ip}`).toBe(true);
    }
  });

  it('control: AirbagProxy.forward enforces redirect: manual on upstream fetch', async () => {
    let seenRedirect: RequestRedirect | undefined;
    const proxy = new AirbagProxy({
      policy: parsePolicyYaml(`
version: 1
default_action: escalate_issue
upstream_allowlist:
  - http://127.0.0.1:4198
endpoints:
  "POST /v1/charge":
    kind: mutation
    safe_to_auto_shim: []
    critical_never_auto_heal: []
`),
      upstreamBaseUrl: 'http://127.0.0.1:4198',
      detector: new DriftDetector({}),
      tokenizer: new PiiTokenizer('redir-test'),
      allowLoopbackFromAllowlist: true,
      fetchImpl: async (_url, init) => {
        seenRedirect = init?.redirect;
        return new Response('', {
          status: 302,
          headers: { location: 'http://169.254.169.254/latest/meta-data/' },
        });
      },
    });
    const res = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: {}, body: '{}' });
    expect(seenRedirect).toBe('manual');
    expect(res.status).toBe(302);
  });
});

// ============================================================================
// Iteration 14 — PostHmacWebhookGuard & McpDriftGuard edge cases
// ============================================================================
describe('Iter 14 — PostHmacWebhookGuard & McpDriftGuard edge cases (src/sdk/, src/github/)', () => {
  const SECRET = 'whsec_test_secret_12345';
  const sign = (body: string) => `sha256=${createHmac('sha256', SECRET).update(body, 'utf8').digest('hex')}`;

  it('control: PostHmacWebhookGuard rejects missing, truncated, wrong-length, and body-mutated signatures', () => {
    const raw = JSON.stringify({ b: 2, a: 1 });
    const reordered = JSON.stringify({ a: 1, b: 2 });
    const valid = sign(raw);
    expect(verifyHmacSha256Signature(raw, SECRET, undefined)).toBe(false);
    expect(verifyHmacSha256Signature(raw, SECRET, '')).toBe(false);
    expect(verifyHmacSha256Signature(raw, SECRET, valid.slice(0, 20))).toBe(false);
    expect(verifyHmacSha256Signature(raw, SECRET, valid + '00')).toBe(false);
    expect(verifyHmacSha256Signature(reordered, SECRET, valid)).toBe(false);
    expect(verifyHmacSha256Signature(raw, '', valid)).toBe(false);
    expect(verifyHmacSha256Signature(raw, SECRET, valid)).toBe(true);
    expect(verifyHmacSha256Signature(raw, SECRET, `sha256=${valid.slice('sha256='.length).toUpperCase()}`)).toBe(true);
    expect(verifyHmacSha256Signature(raw, SECRET, valid.toUpperCase())).toBe(false);
  });

  it('[BUG-SS-21] verifyHmacSha256Signature inconsistently handles whitespace & missing sha256= prefix', () => {
    const raw = '{"amount":10}';
    const bareHex = createHmac('sha256', SECRET).update(raw, 'utf8').digest('hex');
    // Leading space fails while trailing space passes (replace runs before trim!)
    expect(verifyHmacSha256Signature(raw, SECRET, `sha256=${bareHex}  `)).toBe(false);
    // Bare hex with no sha256= prefix accepted (unlike verifyGitHubWebhookSignature which requires it)
    expect(verifyHmacSha256Signature(raw, SECRET, bareHex)).toBe(false);
    expect(verifyGitHubWebhookSignature({ rawBody: raw, secret: SECRET, signatureHeader: bareHex })).toBe(false);
  });

  it('[BUG-SS-22] PostHmacWebhookGuard accepts duplicate JSON keys without lossless duplicate-key guard', () => {
    const detector = new DriftDetector({});
    const guard = new PostHmacWebhookGuard({
      policy: POLICY,
      endpointKey: 'POST /v1/charge',
      detector,
    });
    const dupBody = '{"charge_id":"ch_1","amount":10,"amount":999999}';
    const res = guard.handle({
      rawBody: dupBody,
      signingSecret: SECRET,
      signatureHeader: sign(dupBody),
    });
    // Should refuse/flag duplicate-key smuggling payload rather than silently accepting amount=999999
    expect(res.ok).toBe(false);
  });

  it('[BUG-SS-23] parseGitHubWebhookEvent fails OPEN when base.ref or repository.full_name is omitted', () => {
    const parsed = parseGitHubWebhookEvent(
      'pull_request',
      {
        action: 'closed',
        pull_request: {
          number: 42,
          merged: true,
          head: { ref: 'airbag/surgery-pr2-delete-rule1' },
          // base.ref intentionally omitted!
        },
        // repository intentionally omitted!
      },
      { baseBranch: 'main', expectedRepo: 'myorg/myrepo' }
    );
    expect(parsed.kind).toBe('ignored');
  });

  it('[BUG-SS-24] McpDriftGuard.isEmptyToolResult misses nested empty envelopes (e.g. { data: { items: [] } })', async () => {
    expect(isEmptyToolResult({ data: { items: [] } })).toBe(true);
    expect(isEmptyToolResult({ content: [{ type: 'text', text: '{"results":{"rows":[]}}' }] })).toBe(true);
  });

  it('control: McpDriftGuard ignores isError:true responses, detects top-level empty drift, and resists __proto__ arg pollution', async () => {
    const guard = new McpDriftGuard({ minHealthySamples: 3, emptyAlertThreshold: 1 });
    for (let i = 0; i < 3; i++) {
      const r = await guard.call('search_orders', { query: `q${i}` }, () => ({ items: [{ id: i }] }));
      expect(r.ok).toBe(true);
    }
    const errRes = await guard.call('search_orders', { query: 'x' }, () => ({ isError: true, content: [] }));
    expect(errRes.ok).toBe(true);

    const pollutedArgs = JSON.parse('{"__proto__":{"polluted":true},"query":"abc"}') as Record<string, unknown>;
    const driftRes = await guard.call('search_orders', pollutedArgs, () => ({
      content: [{ type: 'text', text: '{}' }],
    }));
    expect(driftRes.ok).toBe(false);
    expect(driftRes.alert?.code).toBe('MCP_SILENT_EMPTY_DRIFT');
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it('[BUG-SS-25] isEmptyToolResult misclassifies non-plain objects (Date, RegExp) as empty', () => {
    expect(isEmptyToolResult(new Date('2026-01-01T00:00:00Z'))).toBe(false);
    expect(isEmptyToolResult(/abc/i)).toBe(false);
  });

  it('[BUG-SS-34] PostHmacWebhookGuard has no replay timestamp skew / nonce deduplication guard', () => {
    const detector = new DriftDetector({});
    const guard = new PostHmacWebhookGuard({
      policy: POLICY,
      endpointKey: 'POST /v1/charge',
      detector,
    });
    const body = JSON.stringify({ event: 'charge.paid', charge_id: 'ch_replay_1', amount: 10 });
    const sig = sign(body);
    const first = guard.handle({ rawBody: body, signingSecret: SECRET, signatureHeader: sig });
    const replay = guard.handle({ rawBody: body, signingSecret: SECRET, signatureHeader: sig });
    expect(first.ok).toBe(true);
    // Exact replay accepted with no timestamp/skew/idempotency API at all
    expect(replay.ok).toBe(false);
  });

  it('[BUG-SS-35] McpDriftGuard does not clamp minHealthySamples=0, false-alarming with zero baseline', async () => {
    const guard = new McpDriftGuard({ minHealthySamples: 0, emptyAlertThreshold: 1 });
    const res = await guard.call('new_empty_tool', {}, () => ({ items: [] }));
    expect(res.ok, 'Expected no silent-drift alert when baselineNonEmptyCount is 0').toBe(true);
  });
});

// ============================================================================
// Iteration 15 — CLI robustness (src/cli.ts, src/cli/proxy-cmd.ts, src/policy/loader.ts)
// ============================================================================
describe('Iter 15 — CLI robustness (src/cli.ts & dist/cli/cli.js)', () => {
  it('control: dist/cli/cli.js exists and rejects unknown commands / missing flags / nonexistent diff with non-zero exit', () => {
    expect(existsSync(CLI_DIST_PATH)).toBe(true);
    expect(runCli(['unknown-cmd']).exitCode).toBe(2);
    expect(runCli(['audit-diff']).exitCode).toBe(2);
    expect(runCli(['audit-diff', join(tmpdir(), 'definitely-missing-diff-12345.patch')]).exitCode).toBe(1);
    expect(parseProxyCliArgs([]).ok).toBe(false);
    expect(parseProxyCliArgs(['--upstream']).ok).toBe(false);
    expect(parseProxyCliArgs(['--upstream', 'https://api.example.com', '--port', '99999']).ok).toBe(false);
    expect(parseProxyCliArgs(['--upstream', 'https://api.example.com', '--port', 'NaN']).ok).toBe(false);
    expect(parseProxyCliArgs(['--upstream', 'https://api.example.com', '--bogus']).ok).toBe(false);
  });

  it('control: yaml v2 rejects billion-laughs anchor/alias bomb cleanly', () => {
    const bomb = `
a: &a ["lol","lol","lol","lol","lol","lol","lol","lol","lol"]
b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]
c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]
d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]
e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]
version: 1
default_action: escalate_issue
upstream_allowlist: ["https://api.example.com"]
endpoints: {}
`;
    expect(() => parsePolicyYaml(bomb)).toThrow();
  });

  it('[BUG-SS-26] parseProxyCliArgs accepts whitespace-only --port "   " as port 0 and hex --port 0x50 as 80', () => {
    const r1 = parseProxyCliArgs(['--upstream', 'https://api.example.com', '--port', '   ']);
    expect(r1.ok).toBe(false);
    const r2 = parseProxyCliArgs(['--upstream', 'https://api.example.com', '--port', '0x50']);
    expect(r2.ok).toBe(false);
  });

  it('[BUG-SS-27] createStandaloneProxyServer error message leaks embedded URL credentials from --upstream', async () => {
    const secret = 'SUPER_SECRET_PASSWORD_9876';
    const policyFile = join(makeTempDir('airbag-cli-cred-'), 'airbag.policy.yaml');
    writeFileSync(policyFile, POLICY_TEXT, 'utf8');
    let errMsg = '';
    try {
      await createStandaloneProxyServer({
        policyPath: policyFile,
        upstreamUrl: `https://admin:${secret}@127.0.0.1:4100`,
        port: 0,
        host: '127.0.0.1',
        shadow: false,
        allowLoopback: false,
      });
    } catch (err) {
      errMsg = err instanceof Error ? err.message : String(err);
    }
    expect(errMsg).not.toBe('');
    expect(errMsg).not.toContain(secret);
  });

  it('[BUG-SS-28] runCli check-policy --help treats "--help" as a filename and exits 1 with ENOENT', () => {
    const res = runCli(['check-policy', '--help']);
    expect(res.exitCode).toBe(0);
    expect(res.output).not.toContain('ENOENT');
  });

  it('[BUG-SS-36] createStandaloneProxyServer allows unauthenticated /_airbag/metrics and /_airbag/shadow/promote when bound to non-loopback host without --admin-token', async () => {
    const dir = makeTempDir('airbag-cli-noauth-');
    const policyFile = join(dir, 'airbag.policy.yaml');
    writeFileSync(
      policyFile,
      `version: 1
default_action: escalate_issue
upstream_allowlist:
  - https://api.example.com
endpoints:
  "POST /v1/charge":
    kind: mutation
    safe_to_auto_shim: []
    critical_never_auto_heal: []
`,
      'utf8'
    );
    const prevEnv = process.env.AIRBAG_ADMIN_TOKEN;
    delete process.env.AIRBAG_ADMIN_TOKEN;
    let started: Awaited<ReturnType<typeof createStandaloneProxyServer>> | null = null;
    try {
      await expect(
        createStandaloneProxyServer({
          policyPath: policyFile,
          upstreamUrl: 'https://api.example.com',
          port: 0,
          host: '0.0.0.0',
          shadow: false,
          allowLoopback: false,
        })
      ).rejects.toThrow(/admin-token/i);
    } finally {
      if (started) await (started as Awaited<ReturnType<typeof createStandaloneProxyServer>>).app.close();
      if (prevEnv !== undefined) process.env.AIRBAG_ADMIN_TOKEN = prevEnv;
    }
  });

  it('control: dist/cli/cli.js exits non-zero on corrupt YAML policy without printing stack trace', () => {
    const dir = makeTempDir('airbag-cli-bin-');
    const badPolicy = join(dir, 'bad.yaml');
    writeFileSync(badPolicy, 'version: [unclosed\n', 'utf8');
    let stdout = '';
    let stderr = '';
    let code = 0;
    try {
      stdout = execFileSync(process.execPath, [CLI_DIST_PATH, 'check-policy', badPolicy], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err) {
      const e = err as { status?: number; stdout?: string; stderr?: string };
      code = e.status ?? -1;
      stdout = e.stdout ?? '';
      stderr = e.stderr ?? '';
    }
    expect(code).toBe(1);
    const combined = stdout + stderr;
    expect(combined).toContain('FAIL:');
    expect(combined).not.toMatch(/^\s+at\s+\S+\s+\(/m);
  });

  it('control: standalone proxy server responds cleanly on /_airbag/health and rejects unauthed /_airbag/metrics when --admin-token set', async () => {
    const upstream = createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(makeHealthySample(1)));
    });
    await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', r));
    const uAddr = upstream.address();
    const uPort = typeof uAddr === 'object' && uAddr ? uAddr.port : 0;
    const uOrigin = `http://127.0.0.1:${uPort}`;

    const dir = makeTempDir('airbag-cli-srv-');
    const policyFile = join(dir, 'airbag.policy.yaml');
    writeFileSync(
      policyFile,
      `version: 1
default_action: escalate_issue
upstream_allowlist:
  - ${uOrigin}
endpoints:
  "POST /v1/charge":
    kind: mutation
    safe_to_auto_shim: [user_phone]
    critical_never_auto_heal: []
`,
      'utf8'
    );
    const srv = await createStandaloneProxyServer({
      policyPath: policyFile,
      upstreamUrl: uOrigin,
      port: 0,
      host: '127.0.0.1',
      shadow: false,
      allowLoopback: true,
      adminToken: 'tok_bughunt_secret',
    });
    try {
      const health = await fetch(`${srv.url}/_airbag/health`);
      expect(health.status).toBe(200);
      const metricsNoAuth = await fetch(`${srv.url}/_airbag/metrics`);
      expect(metricsNoAuth.status).toBe(401);
      const metricsAuth = await fetch(`${srv.url}/_airbag/metrics`, {
        headers: { Authorization: 'Bearer tok_bughunt_secret' },
      });
      expect(metricsAuth.status).toBe(200);
    } finally {
      await srv.app.close();
      await new Promise<void>((r) => upstream.close(() => r()));
    }
  });
});
