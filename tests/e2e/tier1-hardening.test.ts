import { afterEach, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { DriftDetector } from '../../src/drift/detector.js';
import { EscalationBot } from '../../src/escalation/bot.js';
import { parsePolicyYaml } from '../../src/policy/loader.js';
import { isPrivateOrReservedIp } from '../../src/policy/ssrf.js';
import { PiiTokenizer } from '../../src/policy/tokenizer.js';
import { AirbagProxy } from '../../src/proxy/proxy.js';
import { applyResponseOps } from '../../src/shim/dsl.js';
import { SurgeryEngine } from '../../src/surgery/engine.js';

const BASE_POLICY = parsePolicyYaml(readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8'));
const V1 = {
  charge_id: 'ch_1',
  status: 'paid',
  amount: 49.99,
  currency: 'USD',
  user_phone: '+1-555-0198',
  created_at: 1735130000,
};

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Tier 1 — Production Hardening, Shadow Mode & Self-Healing Retries', () => {
  it('T1.1: shadow mode observes drift and proposes shims/blocks without altering live responses', async () => {
    const det = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], maxMedianRatio: 5.0 } },
    });
    det.seedBaseline(
      'POST /v1/charge',
      Array.from({ length: 50 }, (_, i) => ({ ...V1, charge_id: `ch_${i}` })),
      200
    );

    let mode: 'v2' | 'sem' = 'v2';
    const proxy = new AirbagProxy({
      policy: BASE_POLICY,
      upstreamBaseUrl: 'http://127.0.0.1:4100',
      detector: det,
      tokenizer: new PiiTokenizer('shadow'),
      mode: 'shadow',
      allowLoopbackFromAllowlist: true,
      fetchImpl: async () => {
        const body =
          mode === 'v2'
            ? { data: { ...V1, user_phone: undefined, customer_mobile: '+1-555-0198' } }
            : { data: { ...V1, user_phone: undefined, customer_mobile: '+1-555-0198', amount: 4999 } };
        return new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
      },
    });

    const r1 = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(r1.status).toBe(200);
    expect(r1.shimmed).toBe(false);
    expect(r1.headers['x-airbag-mode']).toBe('shadow');
    expect(r1.headers['x-airbag-shadow-rule']).toBeTruthy();
    expect((JSON.parse(r1.body) as { data: { customer_mobile: string } }).data.customer_mobile).toBe('+1-555-0198');

    mode = 'sem';
    const r2 = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(r2.status).toBe(200);
    expect(r2.blocked).toBe(false);
    expect(r2.headers['x-airbag-mode']).toBe('shadow');
    expect(r2.headers['x-airbag-shadow-would-block']).toBe('semantic_magnitude');
  });

  it('T1.2: refuses rename collision, caps oversized non-JSON (413), detects 2-level wrapped 200 error, and blocks full IPv6 loopback', async () => {
    const collide = applyResponseOps('{"a":1,"b":2}', [{ op: 'rename', from: 'a', to: 'b' }]);
    expect(collide.ok).toBe(false);
    if (!collide.ok) expect(collide.reason).toBe('op_failed');

    expect(isPrivateOrReservedIp('0:0:0:0:0:0:0:1')).toBe(true);
    expect(isPrivateOrReservedIp('0:0:0:0:0:0:0:0')).toBe(true);

    const det = new DriftDetector();
    det.seedBaseline('POST /v1/charge', [V1], 200);
    const deepErr = det.observe(
      'POST /v1/charge',
      { data: { payload: { error: 'deep_downstream_failure' } } },
      { statusCode: 200 }
    );
    expect(deepErr.some((e) => e.kind === 'semantic_error_envelope' && e.severity === 'CRITICAL')).toBe(true);

    const proxy = new AirbagProxy({
      policy: BASE_POLICY,
      upstreamBaseUrl: 'http://127.0.0.1:4100',
      detector: new DriftDetector(),
      tokenizer: new PiiTokenizer('big'),
      allowLoopbackFromAllowlist: true,
      fetchImpl: async () =>
        new Response('A'.repeat(2 * 1024 * 1024 + 100), { status: 200, headers: { 'content-type': 'text/plain' } }),
    });
    const bigText = await proxy.forward({ method: 'GET', path: '/big.txt', headers: {} });
    expect(bigText.status).toBe(413);
    expect(bigText.headers['x-airbag-bypass']).toBe('oversized-non-json');

    const bot = new EscalationBot();
    const { issue } = await bot.escalate({
      drift: { ...deepErr[0]!, endpointKey: 'POST /<evil>@admin' },
      reason: 'test',
    });
    expect(issue.title).not.toContain('<evil>');
    expect(issue.title).toContain('@\u200badmin');
  });

  it('T1.3: SurgeryEngine sends real source files to OpenAI and self-heals on attempt 2 after Anti-Gaming rejects @ts-ignore', async () => {
    const promptsSeen: string[] = [];
    let callCount = 0;
    const realFetch = globalThis.fetch;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
      if (String(url).includes('api.openai.com')) {
        callCount++;
        const payload = JSON.parse(String(init?.body)) as { messages: Array<{ content: string }> };
        promptsSeen.push(payload.messages[1]?.content ?? '');

        if (callCount === 1) {
          // Attempt 1 deliberately tries to sneak @ts-ignore — Anti-Gaming Gate MUST reject it!
          return new Response(
            JSON.stringify({
              choices: [
                {
                  message: {
                    content: JSON.stringify({
                      edits: [
                        {
                          file: 'demo-checkout/src/checkout-service.ts',
                          symbol: 'processCheckout',
                          startAnchor: 'phone: charge.user_phone,',
                          replacement: '// @ts-ignore\n    phone: charge.customer_mobile,',
                          rationale: 'bad shortcut',
                        },
                      ],
                    }),
                  },
                },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }

        // Attempt 2 returns clean migration edits matching real source anchors!
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    edits: [
                      {
                        file: 'demo-checkout/src/payment-client.ts',
                        symbol: 'chargeCustomer',
                        startAnchor: "import type { ChargeRequest, ChargeResponse } from './types.js';",
                        replacement: "import type { ChargeApiV2Envelope, ChargeRequest, ChargeResponse } from './types.js';",
                        rationale: 'import envelope',
                      },
                      {
                        file: 'demo-checkout/src/payment-client.ts',
                        symbol: 'chargeCustomer',
                        startAnchor: '`${baseUrl}/v1/charge`',
                        replacement: '`${baseUrl}/v2/payments/charge`',
                        rationale: 'migrate path',
                      },
                      {
                        file: 'demo-checkout/src/payment-client.ts',
                        symbol: 'chargeCustomer',
                        startAnchor: "'Idempotency-Key': idempotencyKey,",
                        replacement: "'Idempotency-Key': idempotencyKey,\n      'X-Airbag-Schema-Version': 'v2',",
                        rationale: 'add capability header',
                      },
                      {
                        file: 'demo-checkout/src/payment-client.ts',
                        symbol: 'chargeCustomer',
                        startAnchor: 'return (await res.json()) as ChargeResponse;',
                        replacement: 'return ((await res.json()) as ChargeApiV2Envelope).data;',
                        rationale: 'unwrap envelope',
                      },
                      {
                        file: 'demo-checkout/src/checkout-service.ts',
                        symbol: 'processCheckout',
                        startAnchor: 'phone: charge.user_phone,',
                        replacement: 'phone: charge.customer_mobile,',
                        rationale: 'update consumer',
                      },
                      {
                        file: 'demo-checkout/src/sms-notifier.ts',
                        symbol: 'sms',
                        startAnchor: 'to ${charge.user_phone}',
                        replacement: 'to ${charge.customer_mobile}',
                        rationale: 'update sms',
                      },
                      {
                        file: 'demo-checkout/src/sms-notifier.ts',
                        symbol: 'summary',
                        startAnchor: 'phone=${charge.user_phone}',
                        replacement: 'phone=${charge.customer_mobile}',
                        rationale: 'update summary',
                      },
                    ],
                  }),
                },
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return realFetch(url, init);
    });

    const engine = new SurgeryEngine({
      repoRoot: resolve(process.cwd()),
      openai: { apiKey: 'sk-test-retry', model: 'gpt-4o-mini' },
    });

    const pr1 = await engine.runPr1Migration({
      rule: {
        rule_id: 'shim_retry_test',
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
        rationale: ['retry loop test'],
        active: true,
      },
      v2Sample: {
        meta: { api_version: '2.0' },
        data: { ...V1, user_phone: undefined, customer_mobile: '+1-555-0198', ledger_seq: '9007199254740993' },
      },
    });

    expect(callCount).toBe(2);
    expect(promptsSeen[0]).toContain('payment-client.ts');
    expect(promptsSeen[1]).toContain('Anti-Gaming Gate violations');
    expect(pr1.checks.retriesUsed).toBe(1);
    expect(pr1.checks.antiGamingPassed).toBe(true);
    expect(pr1.checks.typecheckPassed).toBe(true);
    expect(pr1.checks.v2ContractPassed).toBe(true);
  });
});
