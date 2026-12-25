import { describe, expect, it } from 'vitest';
import { resolve } from 'node:path';
import type { CompiledShimRule } from '../../src/shim/dsl.js';
import { SurgeryEngine } from '../../src/surgery/engine.js';
import { validateEditPathSafe } from '../../src/surgery/patcher.js';

const SHIM_RULE: CompiledShimRule = {
  rule_id: 'shim_post_v1_charge_deadbeef',
  version: 1,
  endpoint: 'POST /v1/charge',
  route_rewrite: { to_path: '/v2/payments/charge', allowlisted_host_only: true },
  capability_header: 'X-Airbag-Schema-Version',
  response_ops: [
    { op: 'unwrap', from: 'data' },
    { op: 'rename', from: 'customer_mobile', to: 'user_phone' },
  ],
  bigint_safe: true,
  expires_after_zero_v1_days: 14,
  created_at: new Date().toISOString(),
  verified_samples: 1,
  rationale: ['Test rule'],
  active: true,
};

const V2_SAMPLE = {
  meta: { api_version: '2.0', region: 'us-east' },
  data: {
    charge_id: 'ch_2001',
    status: 'paid',
    amount: 49.99,
    currency: 'USD',
    customer_mobile: '+1-555-0198',
    created_at: 1735130000,
    ledger_seq: '9007199254740993',
  },
};

describe('SurgeryEngine', () => {
  it('rejects path traversal and edits outside demo-checkout/src/ (Review Focus #5)', () => {
    expect(validateEditPathSafe('demo-checkout/src/payment-client.ts')).toBe(true);
    expect(validateEditPathSafe('../tests/checkout.test.ts')).toBe(false);
    expect(validateEditPathSafe('../../.github/workflows/ci.yml')).toBe(false);
    expect(validateEditPathSafe('demo-checkout/tests/checkout.test.ts')).toBe(false);
    expect(validateEditPathSafe('/etc/passwd')).toBe(false);
  });

  it('enforces drain gate safety before opening PR #2', () => {
    const engine = new SurgeryEngine({ repoRoot: resolve(process.cwd()) });
    expect(
      engine.simulateDrainCheck({
        rule: SHIM_RULE,
        v1RequestsSincePr1: 5,
        v2RequestsSincePr1: 95,
        drainDaysElapsed: 14,
      }).eligibleForPr2
    ).toBe(false);
    expect(
      engine.simulateDrainCheck({
        rule: SHIM_RULE,
        v1RequestsSincePr1: 0,
        v2RequestsSincePr1: 100,
        drainDaysElapsed: 7,
      }).eligibleForPr2
    ).toBe(false);
    expect(
      engine.simulateDrainCheck({
        rule: SHIM_RULE,
        v1RequestsSincePr1: 0,
        v2RequestsSincePr1: 100,
        drainDaysElapsed: 14,
      }).eligibleForPr2
    ).toBe(true);
  });

  it('runs real tsc + git worktree + Anti-Gaming Gate for PR #1 and produces real git deletion diff for PR #2', async () => {
    const engine = new SurgeryEngine({ repoRoot: resolve(process.cwd()) });

    const pr1 = await engine.runPr1Migration({ rule: SHIM_RULE, v2Sample: V2_SAMPLE });
    expect(pr1.phase).toBe('pr1_migrate');
    expect(pr1.checks.typecheckPassed).toBe(true);
    expect(pr1.checks.antiGamingPassed).toBe(true);
    expect(pr1.checks.v2ContractPassed).toBe(true);
    expect(pr1.diff).toContain("'X-Airbag-Schema-Version': 'v2'");
    expect(pr1.diff).toContain('customer_mobile');
    expect(pr1.filesChanged).toContain(`shims/${SHIM_RULE.rule_id}.yaml`);

    const pr2 = await engine.runPr2DeleteShim({ rule: SHIM_RULE, pr1, drainDaysElapsed: 14 });
    expect(pr2.phase).toBe('pr2_delete_shim');
    expect(pr2.status).toBe('open');
    expect(pr2.diff).toContain('deleted file mode 100644');
    expect(pr2.diff).toContain(`shims/${SHIM_RULE.rule_id}.yaml`);
    expect(pr2.rollbackUntil).toBeDefined();
  });
});
