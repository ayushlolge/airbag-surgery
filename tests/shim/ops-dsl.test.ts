import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { parsePolicyYaml } from '../../src/policy/loader.js';
import { DriftDetector } from '../../src/drift/detector.js';
import { applyResponseOps, parseJsonLosslessCheck, validateShimRule } from '../../src/shim/dsl.js';
import { synthesizeShim } from '../../src/shim/synthesizer.js';

const POLICY = parsePolicyYaml(readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8'));

const V1_SAMPLE = {
  charge_id: 'ch_1001',
  status: 'paid',
  amount: 49.99,
  currency: 'USD',
  user_phone: '+1-555-0198',
  created_at: 1735130000,
  ledger_seq: '9007199254740993',
};

describe('Airbag Ops DSL interpreter', () => {
  it('executes all 6 allowlisted non-Turing ops and rejects unknown ops or >20 ops', () => {
    const raw = JSON.stringify({
      meta: { version: 2 },
      data: {
        id: 'ch_2001',
        customer_mobile: '+1-555-0198',
        nested: { code: 'OK' },
        extra_noise: 'drop-me',
      },
    });

    const res = applyResponseOps(raw, [
      { op: 'unwrap', from: 'data' },
      { op: 'rename', from: 'customer_mobile', to: 'user_phone' },
      { op: 'move_path', from: 'nested.code', to: 'status_code' },
      { op: 'default_null_opt', path: 'note', value: null },
      { op: 'pick', keys: ['id', 'user_phone', 'status_code', 'note'] },
      { op: 'route_map', to_path: '/v2/payments/charge' },
    ]);

    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(JSON.parse(res.body)).toEqual({
        id: 'ch_2001',
        user_phone: '+1-555-0198',
        status_code: 'OK',
        note: null,
      });
    }

    expect(() =>
      validateShimRule({
        rule_id: 'bad',
        version: 1,
        endpoint: 'POST /v1/charge',
        capability_header: 'X-Airbag-Schema-Version',
        response_ops: [{ op: 'eval_js', code: 'process.exit(1)' }],
        bigint_safe: true,
        expires_after_zero_v1_days: 14,
        created_at: new Date().toISOString(),
        verified_samples: 1,
        rationale: [],
        active: true,
      })
    ).toThrow();

    expect(() =>
      validateShimRule({
        rule_id: 'too_many',
        version: 1,
        endpoint: 'POST /v1/charge',
        capability_header: 'X-Airbag-Schema-Version',
        response_ops: Array.from({ length: 21 }, () => ({ op: 'unwrap', from: 'data' })),
        bigint_safe: true,
        expires_after_zero_v1_days: 14,
        created_at: new Date().toISOString(),
        verified_samples: 1,
        rationale: [],
        active: true,
      })
    ).toThrow();
  });

  it('preserves unquoted 64-bit integers bit-for-bit across unwrap + rename (Review Focus #1)', () => {
    const raw = '{"meta":{"v":2},"data":{"charge_id":"ch_2001","customer_mobile":"+1-555-0198","ledger_id":9007199254740993}}';
    const res = applyResponseOps(raw, [
      { op: 'unwrap', from: 'data' },
      { op: 'rename', from: 'customer_mobile', to: 'user_phone' },
    ]);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.body).toContain('"ledger_id":9007199254740993');
      expect(res.body).not.toContain('9007199254740992');
      expect(res.body).toContain('"user_phone":"+1-555-0198"');
    }
  });

  it('prevents spoofed __airbagRawInt JSON injection attacks (Critical security regression)', () => {
    const attack = '{"meta":{"v":2},"data":{"customer_mobile":"+1-555-0198","amount":{"__airbagRawInt":"1,\\"admin\\":true"},"spoof_digits":{"__airbagRawInt":"999999999999999999999"},"note":"__AIRBAG_RAW_INT_0__","ledger_id":9007199254740993}}';
    const res = applyResponseOps(attack, [
      { op: 'unwrap', from: 'data' },
      { op: 'rename', from: 'customer_mobile', to: 'user_phone' },
    ]);
    expect(res.ok).toBe(true);
    if (res.ok) {
      const parsed = JSON.parse(res.body) as Record<string, unknown>;
      expect(parsed.admin).toBeUndefined();
      expect(parsed.amount).toEqual({ __airbagRawInt: '1,"admin":true' });
      // Digits-only spoof specifically proves the private WeakSet guard blocks even valid numeric strings!
      expect(parsed.spoof_digits).toEqual({ __airbagRawInt: '999999999999999999999' });
      expect(parsed.note).toBe('__AIRBAG_RAW_INT_0__');
      expect(res.body).toContain('"ledger_id":9007199254740993');
    }
  });

  it('detects duplicate JSON keys to prevent parser-differential exploits', () => {
    const dup = '{"amount":10,"amount":999}';
    const check = parseJsonLosslessCheck(dup);
    expect(check.hasDuplicateKeys).toBe(true);

    const res = applyResponseOps(dup, [{ op: 'rename', from: 'a', to: 'b' }]);
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.reason).toBe('duplicate_key');
    }

    // Unicode-escaped duplicate key bypass regression (e.g. "\u0061mount" === "amount")
    const escapedDup = '{"amount":10,"\\u0061mount":999}';
    expect(parseJsonLosslessCheck(escapedDup).hasDuplicateKeys).toBe(true);
    const escapedRes = applyResponseOps(escapedDup, [{ op: 'rename', from: 'a', to: 'b' }]);
    expect(escapedRes.ok).toBe(false);
    if (!escapedRes.ok) {
      expect(escapedRes.reason).toBe('duplicate_key');
    }
  });

  it('blocks __proto__/constructor/prototype paths and preserves nested default_null_opt values', () => {
    expect(() =>
      validateShimRule({
        rule_id: 'proto_evil',
        version: 1,
        endpoint: 'POST /v1/charge',
        capability_header: 'X-Airbag-Schema-Version',
        response_ops: [{ op: 'default_null_opt', path: '__proto__.polluted', value: true }],
        bigint_safe: true,
        expires_after_zero_v1_days: 14,
        created_at: new Date().toISOString(),
        verified_samples: 1,
        rationale: [],
        active: true,
      })
    ).toThrow();

    const nestedRes = applyResponseOps('{"customer":{"note":"keep-me"}}', [
      { op: 'default_null_opt', path: 'customer.note', value: null },
      { op: 'default_null_opt', path: 'customer.missing', value: 'fallback' },
    ]);
    expect(nestedRes.ok).toBe(true);
    if (nestedRes.ok) {
      expect(JSON.parse(nestedRes.body)).toEqual({
        customer: { note: 'keep-me', missing: 'fallback' },
      });
    }
  });

  it('executes 1000 transforms well under 500 ms', () => {
    const { user_phone: _oldPhone, ...v2Base } = V1_SAMPLE;
    const raw = JSON.stringify({
      meta: { v: 2 },
      data: { ...v2Base, customer_mobile: '+1-555-0198' },
    });
    const ops = [
      { op: 'unwrap' as const, from: 'data' },
      { op: 'rename' as const, from: 'customer_mobile', to: 'user_phone' },
    ];
    const start = performance.now();
    for (let i = 0; i < 1000; i++) {
      const r = applyResponseOps(raw, ops);
      expect(r.ok).toBe(true);
    }
    expect(performance.now() - start).toBeLessThan(500);
  });
});

describe('shim synthesizer & margin guard', () => {
  it('compiles allowlisted unwrap:data + rename customer_mobile->user_phone + route_map', () => {
    const detector = new DriftDetector();
    const baseline = detector.seedBaseline('POST /v1/charge', [V1_SAMPLE], 200);
    const v2Sample = {
      meta: { api_version: '2.0' },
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
    const [drift] = detector.observe('POST /v1/charge', v2Sample, {
      statusCode: 200,
      routeMovedTo: '/v2/payments/charge',
    });

    const result = synthesizeShim({
      policy: POLICY,
      drift: drift!,
      baselineCohort: baseline,
      v2Samples: [v2Sample],
    });

    expect(result.status).toBe('compiled');
    if (result.status === 'compiled') {
      expect(result.replayPassed).toBe(true);
      expect(result.rule.route_rewrite?.to_path).toBe('/v2/payments/charge');
      expect(result.rule.response_ops).toEqual([
        { op: 'unwrap', from: 'data' },
        { op: 'rename', from: 'customer_mobile', to: 'user_phone' },
      ]);
    }
  });

  it('refuses ambiguous billing_phone vs shipping_phone pair (margin < 0.15)', () => {
    const detector = new DriftDetector();
    const baseline = detector.seedBaseline('POST /v1/charge', [V1_SAMPLE], 200);
    const ambiguousSample = {
      meta: { api_version: '2.0' },
      data: {
        charge_id: 'ch_2001',
        status: 'paid',
        amount: 49.99,
        currency: 'USD',
        billing_phone: '+1-555-0101',
        shipping_phone: '+1-555-0102',
        created_at: 1735130000,
        ledger_seq: '9007199254740993',
      },
    };
    const [drift] = detector.observe('POST /v1/charge', ambiguousSample, { statusCode: 200 });

    const result = synthesizeShim({
      policy: POLICY,
      drift: drift!,
      baselineCohort: baseline,
      v2Samples: [ambiguousSample],
    });

    expect(result.status).toBe('refused');
    if (result.status === 'refused') {
      expect(result.reason).toBe('ambiguous_margin');
      expect(result.margin).toBeLessThan(0.15);
    }
  });

  it('refuses critical field edits (amount) and semantic drift events', () => {
    const detector = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], maxMedianRatio: 5 } },
    });
    const samples = Array.from({ length: 50 }, (_, i) => ({ ...V1_SAMPLE, charge_id: `ch_${i}` }));
    const baseline = detector.seedBaseline('POST /v1/charge', samples, 200);

    // Critical field renamed/removed
    const critSample = {
      charge_id: 'ch_2001',
      status: 'paid',
      total_price: 49.99,
      currency: 'USD',
      user_phone: '+1-555-0198',
      created_at: 1735130000,
      ledger_seq: '9007199254740993',
    };
    const [critDrift] = detector.observe('POST /v1/charge', critSample, { statusCode: 200 });
    const critRes = synthesizeShim({
      policy: POLICY,
      drift: critDrift!,
      baselineCohort: baseline,
      v2Samples: [critSample],
    });
    expect(critRes.status).toBe('refused');
    if (critRes.status === 'refused') {
      expect(critRes.reason).toBe('critical_field');
    }

    // Semantic magnitude drift
    const [semDrift] = detector.observe('POST /v1/charge', { ...V1_SAMPLE, amount: 4999 }, { statusCode: 200 });
    const semRes = synthesizeShim({
      policy: POLICY,
      drift: semDrift!,
      baselineCohort: baseline,
      v2Samples: [{ ...V1_SAMPLE, amount: 4999 }],
    });
    expect(semRes.status).toBe('refused');
    if (semRes.status === 'refused') {
      expect(semRes.reason).toBe('semantic_drift');
    }
  });
});
