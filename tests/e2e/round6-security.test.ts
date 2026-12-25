import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { EscalationBot } from '../../src/escalation/bot.js';
import { parsePolicyYaml } from '../../src/policy/loader.js';
import { checkUpstreamUrlAllowed, isPrivateOrReservedIp } from '../../src/policy/ssrf.js';
import { PiiTokenizer } from '../../src/policy/tokenizer.js';
import { checkDiffAntiGaming } from '../../src/surgery/anti-gaming.js';
import { validateEditPathSafe } from '../../src/surgery/patcher.js';

const POLICY = parsePolicyYaml(readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8'));

describe('Round 6 — SSRF, Secrets, Prompt Injection & Anti-Gaming Security Gauntlet', () => {
  it('R6.1: blocks expanded IPv6 mapped, CGNAT, RFC1918 boundaries, and allows adjacent public IPs', () => {
    expect(isPrivateOrReservedIp('0:0:0:0:0:ffff:7f00:1')).toBe(true);
    expect(isPrivateOrReservedIp('0:0:0:0:0:ffff:a9fe:a9fe')).toBe(true);
    expect(isPrivateOrReservedIp('fe80::1')).toBe(true);
    expect(isPrivateOrReservedIp('fc00::1')).toBe(true);
    expect(isPrivateOrReservedIp('fd12:3456::1')).toBe(true);
    expect(isPrivateOrReservedIp('0.0.0.0')).toBe(true);
    expect(isPrivateOrReservedIp('100.64.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('172.16.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('172.31.255.254')).toBe(true);
    // Adjacent public IPv4 boundaries MUST remain false!
    expect(isPrivateOrReservedIp('172.15.255.255')).toBe(false);
    expect(isPrivateOrReservedIp('172.32.0.1')).toBe(false);
    expect(isPrivateOrReservedIp('100.128.0.1')).toBe(false);
  });

  it('R6.2: blocks URL credential confusion, dangerous schemes, and backslash host tricks', () => {
    expect(checkUpstreamUrlAllowed(POLICY, 'https://api.example.com@169.254.169.254/').allowed).toBe(false);
    expect(checkUpstreamUrlAllowed(POLICY, 'https://evil.com\\127.0.0.1:4100/v1/charge').allowed).toBe(false);
    expect(checkUpstreamUrlAllowed(POLICY, 'data:text/html,<script>alert(1)</script>').allowed).toBe(false);
    expect(checkUpstreamUrlAllowed(POLICY, 'javascript:alert(1)').allowed).toBe(false);
    expect(checkUpstreamUrlAllowed(POLICY, 'gopher://127.0.0.1:6379/_INFO').allowed).toBe(false);
  });

  it('R6.3: redacts ghp_, glpat-, JWT, sk_test_, spaced PAN, and international phones consistently', () => {
    const tok = new PiiTokenizer('sec-gauntlet');
    const out = tok.tokenizePayload({
      gh: 'ghp_1234567890abcdefghij',
      gl: 'glpat-abcdefghijkl12345',
      jwt: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl',
      stripe: 'sk_test_51H234567890abcdef',
      pan: '4111-1111-1111-1111',
      uk_phone: '+44 20 7946 0958',
      us_phone: '(415) 555-0198',
      order_id: '4111111111111111', // ID key exempted!
    }).value;

    expect(out.gh).toBe('[REDACTED_SECRET]');
    expect(out.gl).toBe('[REDACTED_SECRET]');
    expect(out.jwt).toBe('[REDACTED_SECRET]');
    expect(out.stripe).toBe('[REDACTED_SECRET]');
    expect(out.pan).toBe('[REDACTED_PAN]');
    expect(out.uk_phone).not.toBe('+44 20 7946 0958');
    expect(out.us_phone).not.toBe('(415) 555-0198');
    expect(out.order_id).toBe('4111111111111111');
  });

  it('R6.4: escapes HTML img onerror, @everyone, and @here inside EscalationBot Markdown', async () => {
    const bot = new EscalationBot();
    const { issue } = await bot.escalate({
      drift: {
        eventId: 'e1',
        signature: 's1',
        endpointKey: 'POST /v1/charge',
        kind: 'semantic_error_envelope',
        severity: 'CRITICAL',
        timestamp: new Date().toISOString(),
        baselineCohortId: 'v1',
        observedCohortId: 'err',
        envelopeDetected: null,
        routeMovedTo: null,
        removedPaths: [],
        addedPaths: [],
        typeChanges: [],
        semanticDetails: {
          field: 'error',
          errorValueSummary: '<img src=x onerror=alert(1)> @everyone @here',
          sampleCount: 10,
          belowSampleFloor: false,
        },
        sanitizedSample: { error: '<img src=x onerror=alert(1)> @everyone' },
      },
      reason: 'Injected <script> @here',
    });
    expect(issue.bodyMarkdown).not.toContain('<img');
    expect(issue.bodyMarkdown).not.toContain('<script>');
    expect(issue.bodyMarkdown).toContain('@\u200beveryone');
    expect(issue.bodyMarkdown).toContain('@\u200bhere');
  });

  it('R6.5: blocks Windows traversal and catches sneaky Anti-Gaming Gate bypass patterns', () => {
    expect(validateEditPathSafe('..\\tests\\checkout.test.ts')).toBe(false);
    expect(validateEditPathSafe('demo-checkout\\src\\..\\tests\\checkout.test.ts')).toBe(false);
    expect(validateEditPathSafe('demo-checkout/src/foo.test.ts')).toBe(false);
    expect(validateEditPathSafe('C:\\Windows\\System32\\cmd.exe')).toBe(false);

    const sneakyDiff = `diff --git a/demo-checkout/src/payment-client.ts b/demo-checkout/src/payment-client.ts
--- a/demo-checkout/src/payment-client.ts
+++ b/demo-checkout/src/payment-client.ts
@@ -1,4 +1,6 @@
+//  @ts-expect-error bypass
+const x = val as unknown as string;
+# noqa: E501
+describe.only('focus', () => {});
+test.skip('skip me', () => {});
+try { run(); } catch (e) {}
`;
    const report = checkDiffAntiGaming({ unifiedDiff: sneakyDiff });
    const rules = new Set(report.violations.map((v) => v.rule));
    expect(rules.has('ts_suppression')).toBe(true);
    expect(rules.has('any_escape')).toBe(true);
    expect(rules.has('python_suppression')).toBe(true);
    expect(rules.has('test_skip')).toBe(true);
    expect(rules.has('empty_catch')).toBe(true);
  });
});
