import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  applyResponseOps,
  hasDuplicateJsonKeys,
  parseJsonLosslessCheck,
  validateShimRule,
  type AirbagOp,
} from '../../src/shim/dsl.js';
import { synthesizeShim } from '../../src/shim/synthesizer.js';
import { DriftDetector } from '../../src/drift/detector.js';
import { parsePolicyYaml } from '../../src/policy/loader.js';
import { PiiTokenizer } from '../../src/policy/tokenizer.js';
import { AirbagProxy } from '../../src/proxy/proxy.js';

const BASE_POLICY = parsePolicyYaml(readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8'));

function makeV1Baseline(count = 50) {
  return Array.from({ length: count }, (_, i) => ({
    charge_id: `ch_${i}`,
    status: 'paid',
    amount: Number((49.99 + (i % 3) * 0.01).toFixed(2)),
    currency: 'USD',
    user_phone: '+1-555-0198',
    created_at: 1735130000 + i,
    ledger_seq: '9007199254740993',
  }));
}

describe('Iter 1 — 6-op YAML DSL & JSON edge cases', () => {
  it('blocks __proto__, constructor, prototype in DSL paths and policy-driven ops', () => {
    for (const badPath of [
      '__proto__',
      '__proto__.polluted',
      'a.__proto__.b',
      'constructor',
      'constructor.prototype.polluted',
      'prototype',
      'a.prototype.b',
      'a..b',
      '.leading',
      'trailing.',
    ]) {
      expect(() =>
        validateShimRule({
          rule_id: 'bad_path',
          version: 1,
          endpoint: 'POST /v1/charge',
          capability_header: 'X-Airbag-Schema-Version',
          response_ops: [{ op: 'default_null_opt', path: badPath, value: true }],
          bigint_safe: true,
          expires_after_zero_v1_days: 14,
          created_at: new Date().toISOString(),
          verified_samples: 1,
          rationale: [],
          active: true,
        })
      ).toThrow();
    }
    expect((Object.prototype as Record<string, unknown>).polluted).toBeUndefined();
  });

  it('BUG-P-01: move_path with from === to silently deletes the field instead of no-op/rejecting (src/shim/dsl.ts:322-332)', () => {
    const res = applyResponseOps('{"a":{"b":"keep-me"}}', [
      { op: 'move_path', from: 'a.b', to: 'a.b' },
    ]);
    // Expected: either fail closed OR preserve "keep-me"; actual: deletes a.b leaving {"a":{}}
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(JSON.parse(res.body)).toEqual({ a: { b: 'keep-me' } });
    }
  });

  it('BUG-P-02: move_path from ancestor into descendant (a -> a.b) destroys the entire subtree (src/shim/dsl.ts:322-332)', () => {
    const res = applyResponseOps('{"a":{"x":1}}', [
      { op: 'move_path', from: 'a', to: 'a.nested' },
    ]);
    // Expected: refuse self/descendant move or preserve {"a":{"nested":{"x":1}}}; actual: {} (total data loss)
    if (res.ok) {
      expect(JSON.parse(res.body)).toEqual({ a: { nested: { x: 1 } } });
    } else {
      expect(res.reason).toBe('op_failed');
    }
  });

  it('BUG-P-03: move_path silently clobbers existing target key while rename refuses clobber (src/shim/dsl.ts:314 vs 322-332)', () => {
    const renameRes = applyResponseOps('{"src":"new","dst":"existing"}', [
      { op: 'rename', from: 'src', to: 'dst' },
    ]);
    expect(renameRes.ok).toBe(false);

    const moveRes = applyResponseOps('{"src":{"k":"new"},"dst":{"k":"existing"}}', [
      { op: 'move_path', from: 'src.k', to: 'dst.k' },
    ]);
    // Expected: refuse silent clobber consistently with rename; actual: silently overwrites dst.k
    expect(moveRes.ok).toBe(false);
  });

  it('BUG-P-04: applyResponseOps leaves __proto__ own-key intact whereas parseJsonLosslessCheck strips it (src/shim/dsl.ts:224-230 vs 201-215)', () => {
    const raw = '{"__proto__":{"polluted":true},"user_phone":"+1-555-0198","customer_mobile":"+1-555-0199"}';
    const lossless = parseJsonLosslessCheck(raw);
    expect(Object.hasOwn(lossless.parsed as object, '__proto__')).toBe(false);

    const opsRes = applyResponseOps(raw, [{ op: 'pick', keys: ['user_phone'] }]);
    expect(opsRes.ok).toBe(true);

    const renameRes = applyResponseOps('{"__proto__":{"polluted":true},"a":1}', [
      { op: 'rename', from: 'a', to: 'b' },
    ]);
    expect(renameRes.ok).toBe(true);
    if (renameRes.ok) {
      // Actual: output JSON literally contains "__proto__":{"polluted":true}
      expect(renameRes.body).not.toContain('"__proto__"');
    }
  });

  it('BUG-P-05: route_map and known_route_aliases accept protocol-relative //evil.com, traversal /../, and CRLF paths (src/shim/dsl.ts:21,34; src/policy/loader.ts:43)', () => {
    for (const evilPath of [
      '//evil.example.com/steal',
      '/v2/../../admin',
      '/v2/charge\r\nX-Injected: pwned',
    ]) {
      expect(() =>
        validateShimRule({
          rule_id: 'evil_route',
          version: 1,
          endpoint: 'POST /v1/charge',
          route_rewrite: { to_path: evilPath, allowlisted_host_only: true },
          capability_header: 'X-Airbag-Schema-Version',
          response_ops: [{ op: 'route_map', to_path: evilPath }],
          bigint_safe: true,
          expires_after_zero_v1_days: 14,
          created_at: new Date().toISOString(),
          verified_samples: 1,
          rationale: [],
          active: true,
        })
      ).toThrow();
      expect(() =>
        parsePolicyYaml(`
version: 1
default_action: escalate_issue
upstream_allowlist:
  - "https://api.example.com"
endpoints:
  "POST /v1/charge":
    kind: mutation
    known_route_aliases:
      - ${JSON.stringify(evilPath)}
`)
      ).toThrow();
    }
  });

  it('handles duplicate keys including nested, escaped quotes, unicode, surrogate pairs, and malformed escapes', () => {
    expect(hasDuplicateJsonKeys('{"a":1,"a":2}')).toBe(true);
    expect(hasDuplicateJsonKeys('{"items":[{"x":1,"\\u0078":2}]}')).toBe(true);
    expect(hasDuplicateJsonKeys('{"\\uD83D\\uDE00":1,"😀":2}')).toBe(true);
    expect(hasDuplicateJsonKeys('{"\\u0022":1,"\\"":2}')).toBe(true);
    expect(hasDuplicateJsonKeys('{"a\\u0000b":1,"a\\u0000b":2}')).toBe(true);
    expect(hasDuplicateJsonKeys('{"\\x20":1}')).toBe(true); // malformed escape -> defensive true
    expect(hasDuplicateJsonKeys('{"a":"{\\"a\\":2}","b":1}')).toBe(false);
    expect(hasDuplicateJsonKeys('{"items":[{"a":1},{"a":2}]}')).toBe(false);
  });

  it('enforces response_ops boundary at 20 (accepted) vs 21 (rejected) in DSL validator and interpreter', () => {
    const ops20: AirbagOp[] = Array.from({ length: 20 }, (_, i) => ({
      op: 'default_null_opt',
      path: `opt_${i}`,
      value: i,
    }));
    const ops21: AirbagOp[] = [...ops20, { op: 'default_null_opt', path: 'opt_20', value: 20 }];

    expect(() =>
      validateShimRule({
        rule_id: 'ops_20',
        version: 1,
        endpoint: 'POST /v1/charge',
        capability_header: 'X-Airbag-Schema-Version',
        response_ops: ops20,
        bigint_safe: true,
        expires_after_zero_v1_days: 14,
        created_at: new Date().toISOString(),
        verified_samples: 1,
        rationale: [],
        active: true,
      })
    ).not.toThrow();

    expect(applyResponseOps('{"base":1}', ops20).ok).toBe(true);

    expect(() =>
      validateShimRule({
        rule_id: 'ops_21',
        version: 1,
        endpoint: 'POST /v1/charge',
        capability_header: 'X-Airbag-Schema-Version',
        response_ops: ops21,
        bigint_safe: true,
        expires_after_zero_v1_days: 14,
        created_at: new Date().toISOString(),
        verified_samples: 1,
        rationale: [],
        active: true,
      })
    ).toThrow();

    const res21 = applyResponseOps('{"base":1}', ops21);
    expect(res21.ok).toBe(false);
    if (!res21.ok) expect(res21.reason).toBe('op_failed');
  });

  it('refuses >20 synthesized ops cleanly via replay_failed without throwing (not a bug — verified safe)', () => {
    const distinctWords = [
      'alpha', 'bravo', 'charlie', 'delta', 'echo',
      'foxtrot', 'golf', 'hotel', 'india', 'juliet',
      'kilo', 'lima', 'mike', 'november', 'oscar',
      'papa', 'quebec', 'romeo', 'sierra', 'tango',
      'uniform',
    ];
    const baseObj: Record<string, unknown> = { charge_id: 'ch_1' };
    const v2Obj: Record<string, unknown> = { charge_id: 'ch_1' };
    for (const w of distinctWords) {
      baseObj[`${w}_note`] = `val_${w}`;
      v2Obj[`${w}_memo`] = `val_${w}`;
    }
    const policy = {
      ...BASE_POLICY,
      endpoints: {
        'POST /v1/charge': {
          ...BASE_POLICY.endpoints['POST /v1/charge']!,
          safe_to_auto_shim: distinctWords.map((w) => `${w}_note`),
        },
      },
    };
    const detector = new DriftDetector();
    const baseline = detector.seedBaseline('POST /v1/charge', [baseObj], 200);
    const [drift] = detector.observe('POST /v1/charge', v2Obj, { statusCode: 200 });

    const result = synthesizeShim({
      policy,
      drift: drift!,
      baselineCohort: baseline,
      v2Samples: [v2Obj],
    });
    expect(result.status).toBe('refused');
    if (result.status === 'refused') {
      expect(result.reason).toBe('replay_failed');
      expect(result.details).toContain('exceeds maximum of 20 operations');
    }
  });

  it('BUG-P-07: parseJsonLosslessCheck / applyResponseOps silently corrupt overflow floats (1e309 -> null) and decimal-suffixed unsafe ints (9007199254740993.0) (src/shim/dsl.ts:163,205,225)', () => {
    const overflow = applyResponseOps('{"big":1e309,"neg_big":-1e309,"a":1}', [
      { op: 'rename', from: 'a', to: 'b' },
    ]);
    expect(overflow.ok).toBe(true);
    if (overflow.ok) {
      // Actual: {"big":null,"neg_big":null,"b":1} — silent conversion of numeric overflow to null!
      expect(overflow.body).not.toContain('"big":null');
    }

    const decimalUnsafe = parseJsonLosslessCheck('{"id":9007199254740993.0}');
    // Actual: 9007199254740992 (precision lost silently because UNSAFE_INT_RE rejects ".0")
    expect(String((decimalUnsafe.parsed as Record<string, unknown>).id)).toBe('9007199254740993');
  });

  it('handles NaN/Infinity strings, null bytes, empty strings, Unicode/surrogates, and 50-level nesting without crashing', () => {
    const tricky = JSON.stringify({
      nan: 'NaN',
      inf: 'Infinity',
      ninf: '-Infinity',
      nullByte: 'hello\u0000world',
      empty: '',
      '': 'empty-key-val',
      emoji: '👨‍👩‍👧‍👦',
      loneSurrogate: '\uD800',
    });
    const res = applyResponseOps(tricky, [{ op: 'default_null_opt', path: 'opt', value: 'ok' }]);
    expect(res.ok).toBe(true);
    if (res.ok) {
      const parsed = JSON.parse(res.body) as Record<string, unknown>;
      expect(parsed.nan).toBe('NaN');
      expect(parsed.inf).toBe('Infinity');
      expect(parsed.nullByte).toBe('hello\u0000world');
      expect(parsed['']).toBe('empty-key-val');
      expect(parsed.emoji).toBe('👨‍👩‍👧‍👦');
      expect(parsed.opt).toBe('ok');
    }

    // 100-level nesting
    let deep = '{"v":1}';
    for (let i = 0; i < 100; i++) deep = `{"d":${deep}}`;
    expect(hasDuplicateJsonKeys(deep)).toBe(false);
    expect(applyResponseOps(deep, [{ op: 'pick', keys: ['d'] }]).ok).toBe(true);
  });

  it('BUG-P-08: AirbagProxy passes duplicate-key JSON payloads straight through HTTP 200 without running semantic drift guards (src/proxy/proxy.ts:422-436)', async () => {
    const detector = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], maxMedianRatio: 5.0 } },
    });
    detector.seedBaseline('POST /v1/charge', makeV1Baseline(50), 200);

    const dupPayload =
      '{"charge_id":"ch_dup","status":"paid","amount":49.99,"amount":4999,"currency":"USD","user_phone":"+1-555-0198","created_at":1735130000,"ledger_seq":"9007199254740993"}';
    const proxy = new AirbagProxy({
      policy: { ...BASE_POLICY, upstream_allowlist: ['http://127.0.0.1:4100'] },
      upstreamBaseUrl: 'http://127.0.0.1:4100',
      detector,
      tokenizer: new PiiTokenizer('dup-test'),
      allowLoopbackFromAllowlist: true,
      fetchImpl: async () =>
        new Response(dupPayload, {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
    });

    const res = await proxy.forward({
      method: 'POST',
      path: '/v1/charge',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    });
    // Downstream JSON.parse(res.body).amount === 4999 (100x overcharge!)
    // Expected: blocked (4xx) or flagged so duplicate-key parser differential cannot bypass semantic guards
    expect(res.blocked).toBe(true);
  });
});

// =============================================================================
// ITERATION 2 — Envelope & semantic drift edge cases
// =============================================================================

import { detectEnvelopeUnwrap } from '../../src/drift/envelope.js';
import { stripSensitiveHeaders } from '../../src/policy/tokenizer.js';

function makeCurrencySamples(currency: string, amount: number, count: number) {
  return Array.from({ length: count }, (_, i) => ({
    charge_id: `ch_${currency}_${i}`,
    status: 'paid',
    amount,
    currency,
    user_phone: '+1-555-0198',
    created_at: 1735130000 + i,
    ledger_seq: '9007199254740993',
  }));
}

describe('Iter 2 — Envelope & semantic drift edge cases', () => {
  it('handles USD, JPY, EUR, KWD, BHD (3-decimal), zero amount, and floating-point jitter without false alarms', () => {
    const detector = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], maxMedianRatio: 5.0 } },
    });
    detector.seedBaseline(
      'POST /v1/charge',
      [
        ...makeCurrencySamples('USD', 49.99, 50),
        ...makeCurrencySamples('JPY', 7500, 50),
        ...makeCurrencySamples('EUR', 45.5, 50),
        ...makeCurrencySamples('KWD', 15.255, 50),
        ...makeCurrencySamples('BHD', 18.755, 50),
      ],
      200
    );

    expect(detector.observe('POST /v1/charge', makeCurrencySamples('USD', 49.990000001, 1)[0]!, { statusCode: 200 })).toEqual([]);
    expect(detector.observe('POST /v1/charge', makeCurrencySamples('USD', 0.0, 1)[0]!, { statusCode: 200 })).toEqual([]);
    expect(detector.observe('POST /v1/charge', makeCurrencySamples('JPY', 7600, 1)[0]!, { statusCode: 200 })).toEqual([]);
    expect(detector.observe('POST /v1/charge', makeCurrencySamples('KWD', 15.25, 1)[0]!, { statusCode: 200 })).toEqual([]);
    expect(detector.observe('POST /v1/charge', makeCurrencySamples('BHD', 18.755, 1)[0]!, { statusCode: 200 })).toEqual([]);

    // KWD 1000x shift (15.255 dinar -> 15255 fils) MUST trigger CRITICAL semantic_magnitude
    const kwdJump = detector.observe('POST /v1/charge', makeCurrencySamples('KWD', 15255, 1)[0]!, { statusCode: 200 });
    expect(kwdJump.some((e) => e.kind === 'semantic_magnitude' && e.severity === 'CRITICAL')).toBe(true);
  });

  it('enforces exact <50 vs >=50 baseline sample floor and outlier resistance', () => {
    const d49 = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], maxMedianRatio: 5.0 } },
    });
    d49.seedBaseline('POST /v1/charge', makeCurrencySamples('USD', 49.99, 49), 200);
    expect(d49.observe('POST /v1/charge', makeCurrencySamples('USD', 4999, 1)[0]!, { statusCode: 200 })).toEqual([]);

    const d50 = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], maxMedianRatio: 5.0 } },
    });
    const mixed = [...makeCurrencySamples('USD', 49.99, 40), ...makeCurrencySamples('USD', 99999, 10)];
    d50.seedBaseline('POST /v1/charge', mixed, 200);
    expect(d50.getStratumStats('POST /v1/charge', 'amount', 'USD')?.median).toBe(49.99);
    const ev = d50.observe('POST /v1/charge', makeCurrencySamples('USD', 4999, 1)[0]!, { statusCode: 200 });
    expect(ev.some((e) => e.kind === 'semantic_magnitude')).toBe(true);
  });

  it('BUG-P-09: negative refund 100x magnitude shift (-49.99 -> -4999 cents) is completely missed (src/drift/detector.ts:521)', () => {
    const detector = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], maxMedianRatio: 5.0 } },
    });
    detector.seedBaseline('POST /v1/charge', makeCurrencySamples('USD', 49.99, 50), 200);

    // Normal refund (-49.99) should NOT alarm
    expect(detector.observe('POST /v1/charge', makeCurrencySamples('USD', -49.99, 1)[0]!, { statusCode: 200 })).toEqual([]);

    // 100x refund overcharge (-4999) MUST alarm! Actual: [] (all val <= 0 skipped)
    const refundJump = detector.observe('POST /v1/charge', makeCurrencySamples('USD', -4999, 1)[0]!, { statusCode: 200 });
    expect(refundJump.some((e) => e.kind === 'semantic_magnitude')).toBe(true);
  });

  it('BUG-P-10: wrapped HTTP 200 error { status: "error", error: "card_declined" } bypasses semantic_error_envelope because status is treated as a success anchor (src/drift/detector.ts:346-367)', () => {
    const detector = new DriftDetector();
    detector.seedBaseline('POST /v1/charge', makeCurrencySamples('USD', 49.99, 5), 200);

    const events = detector.observe(
      'POST /v1/charge',
      { status: 'error', error: 'card_declined', message: 'Insufficient funds' },
      { statusCode: 200 }
    );
    // Actual: semantic_error_envelope does NOT fire; only WARNING semantic_enum fires on status!
    expect(events.some((e) => e.kind === 'semantic_error_envelope' && e.severity === 'CRITICAL')).toBe(true);
  });

  it('BUG-P-11: epoch_ns (19-digit JSON int) via AirbagProxy loses semantic_epoch classification because parseJsonLosslessCheck stringifies unsafe ints (src/proxy/proxy.ts:409, src/drift/detector.ts:496)', async () => {
    const detector = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], epochYearRange: [2020, 2035] } },
    });
    detector.seedBaseline('POST /v1/charge', makeCurrencySamples('USD', 49.99, 50), 200);

    // Direct JS number call detects semantic_epoch (proving detector intends to support epoch_ns)
    const direct = detector.observe(
      'POST /v1/charge',
      { ...makeCurrencySamples('USD', 49.99, 1)[0]!, created_at: 1735130000000000000 },
      { statusCode: 200 }
    );
    expect(direct.some((e) => e.kind === 'semantic_epoch')).toBe(true);

    // Same payload through AirbagProxy as raw JSON text:
    const proxyDetector = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], epochYearRange: [2020, 2035] } },
    });
    proxyDetector.seedBaseline('POST /v1/charge', makeCurrencySamples('USD', 49.99, 50), 200);

    const rawNsJson =
      '{"charge_id":"ch_ns","status":"paid","amount":49.99,"currency":"USD","user_phone":"+1-555-0198","created_at":1735130000000000000,"ledger_seq":"9007199254740993"}';
    const proxy = new AirbagProxy({
      policy: { ...BASE_POLICY, upstream_allowlist: ['http://127.0.0.1:4100'] },
      upstreamBaseUrl: 'http://127.0.0.1:4100',
      detector: proxyDetector,
      tokenizer: new PiiTokenizer('ns-test'),
      allowLoopbackFromAllowlist: true,
      fetchImpl: async () => new Response(rawNsJson, { status: 200, headers: { 'content-type': 'application/json' } }),
    });

    const res = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: {}, body: '{}' });
    // Actual: misclassified as WARNING structural_drift (typeChange number->string), x-airbag-blocked-kind is undefined!
    expect(res.headers['x-airbag-blocked-kind']).toBe('semantic_epoch');
  });

  it('BUG-P-12: double-nested envelope { data: { data: {...} } } peels 2 layers in detector but emits only 1 unwrap op (src/drift/envelope.ts:28-40)', () => {
    const base = makeCurrencySamples('USD', 49.99, 1)[0]!;
    const doubleWrapped = { data: { data: base } };
    const env = detectEnvelopeUnwrap(doubleWrapped, Object.keys(base), 0.65);
    expect(env.envelopeKey).toBe('data');
    expect(env.unwrapped).toEqual(base);

    const detector = new DriftDetector();
    const cohort = detector.seedBaseline('POST /v1/charge', [base], 200);
    const [drift] = detector.observe('POST /v1/charge', doubleWrapped, { statusCode: 200 });
    expect(drift?.envelopeDetected).toBe('data');
    // Actual: drift.removedPaths is [] because detector peeled 2 layers, so synthesizeShim emits ONLY 1 unwrap -> replay fails!
    const synth = synthesizeShim({
      policy: BASE_POLICY,
      drift: drift!,
      baselineCohort: cohort,
      v2Samples: [doubleWrapped],
    });
    expect(synth.status).toBe('compiled');
  });

  it('BUG-P-13: baseline amount falling inside epoch_s range [1e8..4.2e9] (e.g. $16M B2B invoice in cents) permanently disables semantic_magnitude detection (src/drift/detector.ts:272,521)', () => {
    const detector = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/invoice': { stratifyBy: ['currency'], maxMedianRatio: 5.0, epochYearRange: [2020, 2035] } },
    });
    const b2bSamples = Array.from({ length: 50 }, (_, i) => ({
      invoice_id: `inv_${i}`,
      status: 'paid',
      amount: 1600000000.25 + (i % 3) * 0.1, // $16M (happens to equal Sep 2020 epoch_s!)
      currency: 'USD',
    }));
    detector.seedBaseline('POST /v1/invoice', b2bSamples, 200);

    // 100x jump to 160000000025 (integer drop + 100x!) -> Actual: [] because amount was registered in epochBaselines!
    const ev = detector.observe(
      'POST /v1/invoice',
      { invoice_id: 'inv_bad', status: 'paid', amount: 160000000025, currency: 'USD' },
      { statusCode: 200 }
    );
    expect(ev.some((e) => e.kind === 'semantic_magnitude')).toBe(true);
  });

  it('BUG-P-14: depth-3 nested drift (a.b.c.amount 49.99 -> 4999) is completely invisible due to MAX_LEAF_DEPTH=2 (src/drift/detector.ts:30,97,183)', () => {
    const detector = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/order': { stratifyBy: ['currency'], maxMedianRatio: 5.0 } },
    });
    const deepSamples = Array.from({ length: 50 }, (_, i) => ({
      order_id: `ord_${i}`,
      currency: 'USD',
      billing: { totals: { net: { amount: 49.99 } } },
    }));
    detector.seedBaseline('POST /v1/order', deepSamples, 200);

    const drifted = detector.observe(
      'POST /v1/order',
      { order_id: 'ord_bad', currency: 'USD', billing: { totals: { net: { amount: 4999 } } } },
      { statusCode: 200 }
    );
    // Actual: [] (neither structural nor semantic drift detected at depth 3!)
    expect(drifted.length).toBeGreaterThan(0);
  });

  it('BUG-P-21: seedBaseline builds frozen schema strictly from samples[0], causing false structural drift on optional/nullable fields (src/drift/detector.ts:314)', () => {
    const detector = new DriftDetector();
    const samples = Array.from({ length: 10 }, (_, i) => ({
      charge_id: `ch_${i}`,
      status: 'paid',
      amount: 49.99,
      currency: 'USD',
      note: i === 0 ? null : 'thank you', // sample 0 happens to be null
    }));
    detector.seedBaseline('POST /v1/charge', samples, 200);

    // Observing a normal healthy sample identical to samples[1..9] triggers false typeChange null->string!
    const events = detector.observe('POST /v1/charge', samples[1]!, { statusCode: 200 });
    expect(events).toEqual([]);
  });
});

// =============================================================================
// ITERATION 3 — Tokenizer / PII & secret redaction leaks
// =============================================================================

describe('Iter 3 — Tokenizer / PII & secret redaction leaks', () => {
  const tokenizer = new PiiTokenizer('bughunt-seed-2026');

  it('redacts canonical Bearer, sk_, ghp_, glpat-, standard JWT, and 16-digit PANs in non-ID fields', () => {
    expect(tokenizer.tokenizeString('Bearer abcdefgh123456').value).toBe('[REDACTED_SECRET]');
    expect(tokenizer.tokenizeString('sk_live_1234567890abcd').value).toBe('[REDACTED_SECRET]');
    expect(tokenizer.tokenizeString('ghp_1234567890abcdef').value).toBe('[REDACTED_SECRET]');
    expect(tokenizer.tokenizeString('glpat-1234567890abcdef').value).toBe('[REDACTED_SECRET]');
    expect(tokenizer.tokenizeString('eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig12345').value).toBe('[REDACTED_SECRET]');
    expect(tokenizer.tokenizeString('4111-1111-1111-1111', 'card').value).toBe('[REDACTED_PAN]');
    expect(tokenizer.tokenizeString('4111 1111 1111 1111', 'card').value).toBe('[REDACTED_PAN]');
    expect(tokenizer.tokenizeString('4111\t1111\t1111\t1111', 'card').value).toBe('[REDACTED_PAN]');
    expect(tokenizer.tokenizeString('alice@example.com', 'email').value).toMatch(/@tokenized\.invalid$/);
  });

  it('BUG-P-15: case-sensitive, URL-encoded, and base64 (+/=) Bearer tokens leak unredacted (src/policy/tokenizer.ts:16)', () => {
    for (const leaked of [
      'bearer secret_token_123456',
      'BEARER secret_token_123456',
      'BeArEr secret_token_123456',
      'Bearer%20secret_token_123456',
      'Bearer+secret_token_123456',
      'Bearer abcdefgh+/secret_token_123456==',
    ]) {
      const res = tokenizer.tokenizeString(leaked, 'note');
      expect(res.value, `leaked: ${leaked}`).not.toContain('secret_token_123456');
    }
  });

  it('BUG-P-16: AWS keys (AKIA/ASIA), hyphenated sk-proj-/sk-ant-, GitHub github_pat_/gho_, Slack xoxb-, and unsigned alg:none JWT leak unredacted (src/policy/tokenizer.ts:16)', () => {
    const secrets = [
      // Split synthetic placeholders so GitHub secret scanning does not flag this redaction test.
      ['AKIA', 'IOSFODNN7EXAMPLE'].join(''),
      ['ASIA', 'IOSFODNN7EXAMPLE'].join(''),
      ['sk-proj-', '1234567890abcdef'].join(''),
      ['sk-ant-api03-', '1234567890abcdef'].join(''),
      ['github_pat_', '11AAAAAA01234567890abcdef'].join(''),
      ['gho_', '1234567890abcdef'].join(''),
      ['xoxb-', '1234567890-abcdef'].join(''),
      'eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.',
    ];
    for (const sec of secrets) {
      const res = tokenizer.tokenizeString(`token=${sec}`, 'debug');
      expect(res.redacted, `not redacted: ${sec}`).toBe(true);
    }
  });

  it('BUG-P-17: 15-digit Amex & 13-digit Visa Luhn PANs with hyphens/spaces are misclassified as phones and leak 11-13 card digits (src/policy/tokenizer.ts:129-139)', () => {
    // Valid Luhn 15-digit Amex test PAN: 378282246310005
    const amex = tokenizer.tokenizeString('3782-822463-10005', 'card_number');
    // Actual: '3782-822463-1xx05' (only 2 digits changed instead of [REDACTED_PAN]!)
    expect(amex.value).toBe('[REDACTED_PAN]');

    // Valid Luhn 13-digit Visa test PAN: 4222222222222 (4000000000002 is NOT Luhn-valid)
    const visa13 = tokenizer.tokenizeString('4222 2222 2222 2', 'card_number');
    expect(visa13.value).toBe('[REDACTED_PAN]');
  });

  it('BUG-P-18: embedded PANs, emails, and phones inside prose strings leak completely unredacted (src/policy/tokenizer.ts:14-15,125-139)', () => {
    expect(tokenizer.tokenizeString('Paid using card 4111-1111-1111-1111', 'memo').value).not.toContain('4111-1111-1111-1111');
    expect(tokenizer.tokenizeString('Contact alice@example.com for receipt', 'memo').value).not.toContain('alice@example.com');
    expect(tokenizer.tokenizeString('Alice <alice@example.com>', 'from').value).not.toContain('alice@example.com');
    expect(tokenizer.tokenizeString('Call +44 20 7946 0958 now', 'note').value).not.toContain('7946 0958');
  });

  it('BUG-P-19: keys ending in _id/_seq mistakenly holding a formatted (hyphenated/spaced) 16-digit Luhn PAN leak ALL 16 digits (src/policy/tokenizer.ts:20-24,135)', () => {
    // Note: plain-digit _seq (e.g. 9007199254740993 / 1234567890123456) is intentionally preserved by unit tests.
    // Formatted PANs with hyphens/spaces are never 64-bit integer IDs, yet !isIdKeyName skips Luhn completely!
    const hyphenPanInSeq = tokenizer.tokenizeString('4111-1111-1111-1111', 'payment_seq');
    const spacedPanInId = tokenizer.tokenizeString('4111 1111 1111 1111', 'card_id');
    expect(hyphenPanInSeq.value).toBe('[REDACTED_PAN]');
    expect(spacedPanInId.value).toBe('[REDACTED_PAN]');
  });

  it('BUG-P-20: stripSensitiveHeaders misses private-token, x-gitlab-token, x-amz-security-token, x-webhook-secret, and x-access-token (src/policy/tokenizer.ts:3-12)', () => {
    const { sanitized } = stripSensitiveHeaders({
      'Private-Token': 'glpat-secret',
      'X-Gitlab-Token': 'hook-secret',
      'X-Amz-Security-Token': 'aws-sess-token',
      'X-Webhook-Secret': 'wh-secret',
      'X-Access-Token': 'access-tok',
    });
    expect(Object.keys(sanitized)).toEqual([]);
  });
});

// =============================================================================
// ITERATION 4 — Deterministic 600-mutation property/fuzz pass
// =============================================================================

function mulberry32(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe('Iter 4 — Deterministic seeded fuzz (600 mutations)', () => {
  it('survives 600 v1->v2 structural, type-flip, array, null, and hostile-key mutations with zero crashes and zero prototype pollution', () => {
    const rng = mulberry32(0x41a1b46);
    const tokenizer = new PiiTokenizer('fuzz-seed');
    const detector = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], maxMedianRatio: 5.0 } },
    });
    const baselineSample = makeCurrencySamples('USD', 49.99, 1)[0]!;
    const cohort = detector.seedBaseline('POST /v1/charge', makeCurrencySamples('USD', 49.99, 50), 200);

    const pick = <T,>(arr: T[]): T => arr[Math.floor(rng() * arr.length)]!;
    const hostileKeys = ['__proto__', 'constructor', 'prototype', 'toString', 'hasOwnProperty', '', 'a.b', 'unicode_😀', 'null\u0000k'];
    const baseKeys = Object.keys(baselineSample);
    const randomValue = (): unknown => {
      switch (Math.floor(rng() * 10)) {
        case 0: return Math.floor(rng() * 1_000_000);
        case 1: return Number((rng() * 500).toFixed(3));
        case 2: return rng() > 0.5 ? 'true' : '+1-555-0198';
        case 3: return rng() > 0.5;
        case 4: return null;
        case 5: return [];
        case 6: return [{ a: 1, b: 'x' }, null, 42];
        case 7: return { nested: { leaf: 'val' } };
        case 8: return '9007199254740993';
        default: return rng() > 0.5 ? 'NaN' : 'Infinity';
      }
    };

    const unexpectedThrows: string[] = [];

    for (let i = 0; i < 600; i++) {
      const mut: Record<string, unknown> = { ...baselineSample };
      const opKind = i % 6;

      let payload: Record<string, unknown> = mut;
      if (opKind === 0) {
        // Flip type of a random existing field
        mut[pick(baseKeys)] = randomValue();
      } else if (opKind === 1) {
        // Delete 1-2 required keys
        delete mut[pick(baseKeys)];
        if (rng() > 0.5) delete mut[pick(baseKeys)];
      } else if (opKind === 2) {
        // Add extra/hostile keys safely via defineProperty
        const k = rng() > 0.5 ? pick(hostileKeys) : `extra_${i}`;
        Object.defineProperty(mut, k, { value: randomValue(), enumerable: true, configurable: true, writable: true });
      } else if (opKind === 3) {
        // Envelope wrap (single or nested) — no circular reference
        const env = pick(['data', 'payload', 'result', 'body', 'response']);
        payload = rng() > 0.7 ? { meta: { v: 2 }, [env]: { [env]: { ...mut } } } : { [env]: { ...mut } };
      } else if (opKind === 4) {
        // Arrays of objects with occasional nulls & nested structures
        mut.items = Array.from({ length: Math.floor(rng() * 5) }, (_, idx) =>
          rng() > 0.3 ? { id: `i_${idx}`, val: randomValue() } : null
        );
      } else {
        // Optional/nullable + rename combo
        mut.user_phone = rng() > 0.5 ? null : '+1-555-0199';
        delete mut.user_phone;
        mut.customer_mobile = randomValue();
      }

      const raw = JSON.stringify(payload);

      try {
        hasDuplicateJsonKeys(raw);
        const lossless = parseJsonLosslessCheck(raw);
        const tokenized = tokenizer.tokenizePayload(lossless.parsed).value as Record<string, unknown>;
        const events = detector.observe('POST /v1/charge', tokenized, { statusCode: 200 });
        for (const ev of events) {
          synthesizeShim({
            policy: BASE_POLICY,
            drift: ev,
            baselineCohort: cohort,
            v2Samples: [tokenized],
          });
        }
        applyResponseOps(raw, [
          { op: 'default_null_opt', path: 'opt_field', value: null },
          { op: 'pick', keys: ['charge_id', 'status', 'amount'] },
        ]);
      } catch (err) {
        unexpectedThrows.push(`iter=${i} opKind=${opKind}: ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    expect((Object.prototype as Record<string, unknown>).polluted).toBeUndefined();
    expect(unexpectedThrows).toEqual([]);
  });
});

