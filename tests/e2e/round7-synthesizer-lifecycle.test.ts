import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { DriftDetector } from '../../src/drift/detector.js';
import { detectEnvelopeUnwrap } from '../../src/drift/envelope.js';
import { parsePolicyYaml } from '../../src/policy/loader.js';
import { PiiTokenizer } from '../../src/policy/tokenizer.js';
import { AirbagProxy } from '../../src/proxy/proxy.js';
import { validateShimRule } from '../../src/shim/dsl.js';
import { synthesizeShim } from '../../src/shim/synthesizer.js';

const BASE_POLICY = parsePolicyYaml(readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8'));
const V1 = {
  charge_id: 'ch_1',
  status: 'paid',
  amount: 49.99,
  currency: 'USD',
  user_phone: '+1-555-0198',
  customer_note: 'vip',
  created_at: 1735130000,
};

describe('Round 7 — Synthesizer, Margin Guard & Rollback Lifecycle', () => {
  it('R7.1: refuses type mismatch (string -> number) on allowlisted field', () => {
    const det = new DriftDetector();
    const base = det.seedBaseline('POST /v1/charge', [V1], 200);
    const v2 = { ...V1, user_phone: 15550198 };
    const [drift] = det.observe('POST /v1/charge', v2, { statusCode: 200 });
    const res = synthesizeShim({ policy: BASE_POLICY, drift: drift!, baselineCohort: base, v2Samples: [v2] });
    expect(res.status).toBe('refused');
    if (res.status === 'refused') expect(res.reason).toBe('policy_denied');
  });

  it('R7.2: peels up to depth 3 nested envelopes and stops safely at depth 4', () => {
    const depth3 = { data: { payload: { result: V1 } } };
    const res3 = detectEnvelopeUnwrap(depth3, Object.keys(V1), 0.65);
    expect(res3.envelopeKey).toBe('data');
    expect(res3.unwrapped).toEqual(V1);

    const depth4 = { data: { payload: { result: { body: V1 } } } };
    const res4 = detectEnvelopeUnwrap(depth4, Object.keys(V1), 0.65);
    expect(res4.envelopeKey).toBeNull();
  });

  it('R7.3: handles multiple simultaneous safe renames AND refuses partial-unsafe rename sets', () => {
    const det = new DriftDetector();
    const base = det.seedBaseline('POST /v1/charge', [V1], 200);

    // Both allowlisted: user_phone -> customer_mobile, customer_note -> client_memo
    const { user_phone: _p, customer_note: _n, ...keep } = V1;
    const v2Safe = { ...keep, customer_mobile: '+1-555-0198', client_memo: 'vip' };
    const [driftSafe] = det.observe('POST /v1/charge', v2Safe, { statusCode: 200 });
    const safeRes = synthesizeShim({ policy: BASE_POLICY, drift: driftSafe!, baselineCohort: base, v2Samples: [v2Safe] });
    expect(safeRes.status).toBe('compiled');
    if (safeRes.status === 'compiled') {
      expect(safeRes.rule.response_ops.filter((o) => o.op === 'rename')).toHaveLength(2);
    }

    // One safe + one unlisted (status) -> MUST refuse entire shim!
    const { status: _s, ...keep2 } = keep;
    const v2Partial = { ...keep2, customer_mobile: '+1-555-0198', customer_note: 'vip', payment_state: 'paid' };
    const [driftPartial] = det.observe('POST /v1/charge', v2Partial, { statusCode: 200 });
    const partRes = synthesizeShim({ policy: BASE_POLICY, drift: driftPartial!, baselineCohort: base, v2Samples: [v2Partial] });
    expect(partRes.status).toBe('refused');
    if (partRes.status === 'refused') expect(partRes.reason).toBe('critical_field');
  });

  it('R7.4: fails v2 replay when ANY sample in the captured batch is missing a baseline required key', () => {
    const det = new DriftDetector();
    const base = det.seedBaseline('POST /v1/charge', [V1], 200);
    const { user_phone: _p, ...keep } = V1;
    const goodV2 = { ...keep, customer_mobile: '+1-555-0198' };
    const badV2 = { ...keep, customer_mobile: '+1-555-0198' };
    delete (badV2 as Partial<typeof badV2>).charge_id;
    const [drift] = det.observe('POST /v1/charge', goodV2, { statusCode: 200 });
    const res = synthesizeShim({ policy: BASE_POLICY, drift: drift!, baselineCohort: base, v2Samples: [goodV2, badV2] });
    expect(res.status).toBe('refused');
    if (res.status === 'refused') expect(res.reason).toBe('replay_failed');
  });

  it('R7.5: enforces exact 20-op cap boundary (20 allowed, 21 rejected) and monotonic rule versions', async () => {
    const baseRule = {
      rule_id: 'cap_test',
      version: 1,
      endpoint: 'POST /v1/charge',
      capability_header: 'X-Airbag-Schema-Version',
      bigint_safe: true,
      expires_after_zero_v1_days: 14,
      created_at: new Date().toISOString(),
      verified_samples: 1,
      rationale: [],
      active: true,
    };
    expect(() =>
      validateShimRule({ ...baseRule, response_ops: Array.from({ length: 20 }, () => ({ op: 'unwrap', from: 'data' })) })
    ).not.toThrow();
    expect(() =>
      validateShimRule({ ...baseRule, response_ops: Array.from({ length: 21 }, () => ({ op: 'unwrap', from: 'data' })) })
    ).toThrow();

    // Monotonic rule version across retire -> re-synthesize
    const det = new DriftDetector();
    det.seedBaseline('POST /v1/charge', [V1], 200);
    const proxy = new AirbagProxy({
      policy: BASE_POLICY,
      upstreamBaseUrl: 'http://127.0.0.1:4100',
      detector: det,
      tokenizer: new PiiTokenizer('ver'),
      allowLoopbackFromAllowlist: true,
      fetchImpl: async () =>
        new Response(JSON.stringify({ data: { ...V1, user_phone: undefined, customer_mobile: '+1-555-0198' } }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
    });
    expect(proxy.retireRule('GET /missing')).toBeNull();
    expect(proxy.restoreRule('missing_id')).toBe(false);

    await proxy.forward({ method: 'POST', path: '/v1/charge', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(proxy.getActiveRule('POST /v1/charge')?.version).toBe(1);
    proxy.retireRule('POST /v1/charge');
    await proxy.forward({ method: 'POST', path: '/v1/charge', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(proxy.getActiveRule('POST /v1/charge')?.version).toBe(2);
  });
});
