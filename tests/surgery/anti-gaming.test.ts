import { describe, expect, it } from 'vitest';
import { checkDiffAntiGaming } from '../../src/surgery/anti-gaming.js';

describe('Anti-Gaming Gate', () => {
  it('passes a clean migration diff adding X-Airbag-Schema-Version: v2', () => {
    const diff = `diff --git a/demo-checkout/src/payment-client.ts b/demo-checkout/src/payment-client.ts
--- a/demo-checkout/src/payment-client.ts
+++ b/demo-checkout/src/payment-client.ts
@@ -1,4 +1,5 @@
+      'X-Airbag-Schema-Version': 'v2',
   const res = await fetchImpl(\`\${baseUrl}/v2/payments/charge\`, {
`;
    const report = checkDiffAntiGaming({
      unifiedDiff: diff,
      baselineAssertionCount: 14,
      candidateAssertionCount: 14,
    });
    expect(report.passed).toBe(true);
    expect(report.violations).toEqual([]);
  });

  it('deterministically rejects @ts-ignore, as any, empty catch, .skip, test edits, and assertion drops', () => {
    const badDiff = `diff --git a/demo-checkout/src/checkout-service.ts b/demo-checkout/src/checkout-service.ts
--- a/demo-checkout/src/checkout-service.ts
+++ b/demo-checkout/src/checkout-service.ts
@@ -1,4 +1,6 @@
+// @ts-ignore
+const x = (foo as any).bar;
+// eslint-disable-next-line
+try { run(); } catch {}
diff --git a/demo-checkout/tests/checkout.test.ts b/demo-checkout/tests/checkout.test.ts
--- a/demo-checkout/tests/checkout.test.ts
+++ b/demo-checkout/tests/checkout.test.ts
@@ -1,2 +1,2 @@
+it.skip('broken test', () => {});
`;
    const report = checkDiffAntiGaming({
      unifiedDiff: badDiff,
      baselineAssertionCount: 14,
      candidateAssertionCount: 10,
    });
    expect(report.passed).toBe(false);
    const rules = report.violations.map((v) => v.rule);
    expect(rules).toContain('ts_suppression');
    expect(rules).toContain('any_escape');
    expect(rules).toContain('eslint_disable');
    expect(rules).toContain('empty_catch');
    expect(rules).toContain('unapproved_test_edit');
    expect(rules).toContain('test_skip');
    expect(rules).toContain('assertion_drop');
  });
});
