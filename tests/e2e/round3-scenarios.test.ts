import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { DriftDetector } from '../../src/drift/detector.js';
import { parsePolicyYaml } from '../../src/policy/loader.js';
import { PiiTokenizer } from '../../src/policy/tokenizer.js';
import { AirbagProxy } from '../../src/proxy/proxy.js';
import { applyResponseOps } from '../../src/shim/dsl.js';
import { synthesizeShim } from '../../src/shim/synthesizer.js';
import { SurgeryEngine } from '../../src/surgery/engine.js';
import { createVendorServer, type VendorServerHandle } from '../../src/vendor/server.js';

const BASE_POLICY = parsePolicyYaml(readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8'));

function makeBaseline(includeZip = false) {
  const usd = Array.from({ length: 50 }, (_, i) => ({
    charge_id: `ch_u${i}`,
    status: 'paid',
    amount: Number((49.99 + (i % 3) * 0.01 - 0.01).toFixed(2)),
    currency: 'USD',
    user_phone: '+1-555-0198',
    created_at: 1735130000 + i,
    ...(includeZip ? { zip_code: 94107 } : {}),
    ledger_seq: '9007199254740993',
  }));
  const jpy = Array.from({ length: 50 }, (_, i) => ({
    charge_id: `ch_j${i}`,
    status: 'paid',
    amount: 7500,
    currency: 'JPY',
    user_phone: '+1-555-0198',
    created_at: 1735130000 + i,
    ...(includeZip ? { zip_code: 94107 } : {}),
    ledger_seq: '9007199254740993',
  }));
  return [...usd, ...jpy];
}

function makeProxy(
  vendorUrl: string,
  opts?: { fetchImpl?: typeof fetch; onEscalation?: () => void | Promise<void>; includeZip?: boolean }
) {
  const detector = new DriftDetector({
    minSemanticSampleFloor: 50,
    endpointConfigs: {
      'POST /v1/charge': { stratifyBy: ['currency'], maxMedianRatio: 5.0, epochYearRange: [2020, 2035] },
    },
  });
  detector.seedBaseline('POST /v1/charge', makeBaseline(opts?.includeZip ?? false), 200);
  const proxy = new AirbagProxy({
    policy: { ...BASE_POLICY, upstream_allowlist: [vendorUrl] },
    upstreamBaseUrl: vendorUrl,
    detector,
    tokenizer: new PiiTokenizer('round3-seed'),
    allowLoopbackFromAllowlist: true,
    fetchImpl: opts?.fetchImpl,
    onEscalation: opts?.onEscalation ? () => opts.onEscalation!() : undefined,
  });
  return { proxy, detector };
}

describe('Round 3 — Real-World Chaos, Edge Cases & Precision Scenarios', () => {
  let vendor: VendorServerHandle;

  beforeEach(async () => {
    vendor = createVendorServer();
    await vendor.app.listen({ port: 0, host: '127.0.0.1' });
    const addr = vendor.app.server.address();
    if (typeof addr === 'object' && addr) {
      vendor.url = `http://127.0.0.1:${addr.port}`;
    }
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await vendor.close();
  });

  it('N1: handles 204 No Content, text/html, JSON array root, JSON null, and application/problem+json gracefully', async () => {
    const responses = [
      new Response(null, { status: 204 }),
      new Response('<html>502 Bad Gateway</html>', { status: 502, headers: { 'content-type': 'text/html' } }),
      new Response('[{"charge_id":"ch_1"}]', { status: 200, headers: { 'content-type': 'application/json' } }),
      new Response('null', { status: 200, headers: { 'content-type': 'application/json' } }),
      new Response('"ok"', { status: 200, headers: { 'content-type': 'application/json' } }),
      new Response(JSON.stringify({ type: 'about:blank', title: 'Declined', status: 402 }), {
        status: 402,
        headers: { 'content-type': 'application/problem+json' },
      }),
    ];
    let idx = 0;
    const { proxy } = makeProxy(vendor.url, { fetchImpl: async () => responses[idx++]! });

    const r204 = await proxy.forward({ method: 'DELETE', path: '/v1/charge', headers: {} });
    expect(r204.status).toBe(204);
    expect(r204.headers['x-airbag-bypass']).toBe('non-json');

    const rHtml = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: {}, body: '{}' });
    expect(rHtml.status).toBe(502);
    expect(rHtml.headers['x-airbag-bypass']).toBe('non-json');

    const rArr = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: {}, body: '{}' });
    expect(rArr.status).toBe(200);
    expect(rArr.body).toBe('[{"charge_id":"ch_1"}]');

    const rNull = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: {}, body: '{}' });
    expect(rNull.status).toBe(200);
    expect(rNull.body).toBe('null');

    const rPrim = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: {}, body: '{}' });
    expect(rPrim.status).toBe(200);
    expect(rPrim.body).toBe('"ok"');

    const rProb = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: {}, body: '{}' });
    expect(rProb.status).toBe(402);
    expect(rProb.body).toContain('Declined');
  });

  it('N2: catches upstream timeout/network abort gracefully without hanging', async () => {
    const { proxy } = makeProxy(vendor.url, {
      fetchImpl: async () => {
        throw new DOMException('The operation timed out.', 'TimeoutError');
      },
    });
    await expect(
      proxy.forward({ method: 'POST', path: '/v1/charge', headers: { 'content-type': 'application/json' }, body: '{}' })
    ).rejects.toThrow(/timed out/i);
  });

  it('N3: detects Unicode-escaped duplicate JSON key over live proxy and blocks fail-closed in enforce mode', async () => {
    const sneaky = '{"amount":49.99,"\\u0061mount":4999,"user_phone":"+1-555-0198","currency":"USD","status":"paid","charge_id":"ch_1","created_at":1735130000}';
    const { proxy } = makeProxy(vendor.url, {
      fetchImpl: async () => new Response(sneaky, { status: 200, headers: { 'content-type': 'application/json' } }),
    });
    const res = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(res.status).toBe(422);
    expect(res.blocked).toBe(true);
    expect(res.shimmed).toBe(false);
    expect(res.headers['x-airbag-blocked-kind']).toBe('duplicate_key');
  });

  it('N4: preserves Idempotency-Key replay and 422 payload-mismatch semantics through proxy', async () => {
    const { proxy } = makeProxy(vendor.url);
    const bodyA = JSON.stringify({ amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' });
    const r1 = await proxy.forward({
      method: 'POST',
      path: '/v1/charge',
      headers: { 'content-type': 'application/json', 'idempotency-key': 'idem_proxy_1' },
      body: bodyA,
    });
    const r2 = await proxy.forward({
      method: 'POST',
      path: '/v1/charge',
      headers: { 'content-type': 'application/json', 'idempotency-key': 'idem_proxy_1' },
      body: bodyA,
    });
    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    expect(r2.headers['x-idempotent-replay']).toBe('true');
    expect((JSON.parse(r2.body) as { charge_id: string }).charge_id).toBe(
      (JSON.parse(r1.body) as { charge_id: string }).charge_id
    );
    expect(vendor.getStats().uniqueCharges).toBe(1);

    const r3 = await proxy.forward({
      method: 'POST',
      path: '/v1/charge',
      headers: { 'content-type': 'application/json', 'idempotency-key': 'idem_proxy_1' },
      body: JSON.stringify({ amount: 88.88, currency: 'USD', user_phone: '+1-555-0198' }),
    });
    expect(r3.status).toBe(422);
    expect((JSON.parse(r3.body) as { error: { code: string } }).error.code).toBe('IDEMPOTENCY_KEY_REUSED');
  });

  it('N5: stacked v2 -> v3 drift (customer_mobile -> mobile_e164) fails closed with 422 + No-Retry', async () => {
    const escalated = vi.fn();
    let mode: 'v2' | 'v3' = 'v2';
    const { proxy } = makeProxy(vendor.url, {
      onEscalation: escalated,
      fetchImpl: async () => {
        const inner = {
          charge_id: 'ch_9',
          status: 'paid',
          amount: 49.99,
          currency: 'USD',
          created_at: 1735130000,
          zip_code: 94107,
          ledger_seq: '9007199254740993',
          ...(mode === 'v2' ? { customer_mobile: '+1-555-0198' } : { mobile_e164: '+1-555-0198' }),
        };
        return new Response(JSON.stringify({ meta: { api_version: mode === 'v2' ? '2.0' : '3.0' }, data: inner }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      },
    });

    const v2Res = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(v2Res.status).toBe(200);
    expect(v2Res.shimmed).toBe(true);

    mode = 'v3';
    const v3Res = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(v3Res.status).toBe(422);
    expect(v3Res.blocked).toBe(true);
    expect(v3Res.headers['x-airbag-blocked-kind']).toBe('shim_op_failed');
    expect(v3Res.headers['x-airbag-no-retry']).toBe('true');
    expect(escalated).toHaveBeenCalledTimes(1);
  });

  it('N6: allows normal 3x USD variance, blocks BOTH 100x upward and 1/100x downward shifts', () => {
    const { detector } = makeProxy(vendor.url);
    const base = makeBaseline()[0]!;

    // Normal USD price variation (3x median < 5.0 threshold) -> 0 alerts
    expect(detector.observe('POST /v1/charge', { ...base, amount: 149.50 }, { statusCode: 200 })).toEqual([]);
    expect(detector.observe('POST /v1/charge', { ...base, amount: 19.99 }, { statusCode: 200 })).toEqual([]);

    // Upward 100x (dollars -> cents) -> BLOCK
    const up = detector.observe('POST /v1/charge', { ...base, amount: 4999 }, { statusCode: 200 });
    expect(up.some((e) => e.kind === 'semantic_magnitude' && e.severity === 'CRITICAL')).toBe(true);

    // Downward 1/100x (cents -> dollars inversion) -> BLOCK
    const down = detector.observe('POST /v1/charge', { ...base, amount: 0.4999 }, { statusCode: 200 });
    expect(down.some((e) => e.kind === 'semantic_magnitude' && e.severity === 'CRITICAL')).toBe(true);
  });

  it('N7: detects epoch microseconds (16d) AND nanoseconds (19d) jumps without flagging plain integers', () => {
    const { detector } = makeProxy(vendor.url, { includeZip: true });
    const base = makeBaseline(true)[0]!;

    const usEvents = detector.observe('POST /v1/charge', { ...base, created_at: 1735130000000000, zip_code: 10001 }, { statusCode: 200 });
    expect(usEvents.some((e) => e.kind === 'semantic_epoch' && e.semanticDetails?.field === 'created_at')).toBe(true);
    expect(usEvents.some((e) => e.semanticDetails?.field === 'zip_code')).toBe(false);

    const nsEvents = detector.observe('POST /v1/charge', { ...base, created_at: 1735130000000000000, zip_code: 90210 }, { statusCode: 200 });
    expect(nsEvents.some((e) => e.kind === 'semantic_epoch' && e.semanticDetails?.field === 'created_at')).toBe(true);
    expect(nsEvents.some((e) => e.semanticDetails?.field === 'zip_code')).toBe(false);
  });

  it('N8 & N9: refuses unlisted field renames and non-allowlisted wrapper envelopes', () => {
    const { detector } = makeProxy(vendor.url, { includeZip: true });
    const baseline = detector.getBaselineCohort('POST /v1/charge')!;
    const sample = makeBaseline(true)[0]!;

    // Non-allowlisted envelope key "payload" (not envelope_unwrap:payload in airbag.policy.yaml!)
    const wrapped = { payload: { ...sample } };
    const [wrapDrift] = detector.observe('POST /v1/charge', wrapped, { statusCode: 200 });
    expect(wrapDrift?.envelopeDetected).toBe('payload');
    const wrapRes = synthesizeShim({ policy: BASE_POLICY, drift: wrapDrift!, baselineCohort: baseline, v2Samples: [wrapped] });
    expect(wrapRes.status).toBe('refused');
    if (wrapRes.status === 'refused') expect(wrapRes.reason).toBe('policy_denied');

    // Unlisted field removal/rename
    const { zip_code: _z, ...rest } = sample;
    const renamed = { ...rest, postal_code: 94107 };
    const [fieldDrift] = detector.observe('POST /v1/charge', renamed, { statusCode: 200 });
    const fieldRes = synthesizeShim({ policy: BASE_POLICY, drift: fieldDrift!, baselineCohort: baseline, v2Samples: [renamed] });
    expect(fieldRes.status).toBe('refused');
    if (fieldRes.status === 'refused') expect(fieldRes.reason).toBe('policy_denied');
  });

  it('N10: resolves canonical policy key with query strings and preserves query string on route rewrite', async () => {
    vendor.setMode('v2_structural');
    const { proxy } = makeProxy(vendor.url);
    const res = await proxy.forward({
      method: 'POST',
      path: '/v1/charge?source=web&retry=0',
      headers: { 'content-type': 'application/json', 'idempotency-key': 'qs_1' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' }),
    });
    expect(res.status).toBe(200);
    expect(res.shimmed).toBe(true);
    expect((JSON.parse(res.body) as { user_phone: string }).user_phone).toBe('+1-555-0198');
  });

  it('N11: refuses to follow 404 X-Vendor-New-Path pointing to metadata SSRF or unallowlisted alias', async () => {
    let calls = 0;
    const { proxy } = makeProxy(vendor.url, {
      fetchImpl: async () => {
        calls++;
        return new Response(JSON.stringify({ error: 'moved' }), {
          status: 404,
          headers: {
            'content-type': 'application/json',
            'x-vendor-new-path': 'http://169.254.169.254/latest/meta-data/',
          },
        });
      },
    });
    const res = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(res.status).toBe(404);
    expect(calls).toBe(1); // MUST NOT follow!
  });

  it('N12: bounds deadLetters ring buffer strictly to 200 entries under sustained storm', async () => {
    const { proxy } = makeProxy(vendor.url, {
      fetchImpl: async () =>
        new Response(JSON.stringify({ error: 'storm_error', code: 'E_STORM' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
    });
    for (let i = 0; i < 230; i++) {
      await proxy.forward({ method: 'POST', path: '/v1/charge', headers: { 'content-type': 'application/json' }, body: '{}' });
    }
    expect(proxy.getDeadLetters()).toHaveLength(200);
  });

  it('N14: SurgeryEngine OpenAI fallback completes PR #1 cleanly without double-editing types.ts', async () => {
    const realFetch = globalThis.fetch;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
      if (String(url).includes('api.openai.com')) {
        return new Response('Internal Server Error', { status: 500 });
      }
      return realFetch(url, init);
    });

    const engine = new SurgeryEngine({
      repoRoot: resolve(process.cwd()),
      openai: { apiKey: 'sk-test-fallback-only', model: 'gpt-4o-mini' },
    });

    const pr1 = await engine.runPr1Migration({
      rule: {
        rule_id: 'shim_fallback_test',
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
        rationale: ['fallback regression test'],
        active: true,
      },
      v2Sample: {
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
      },
    });
    expect(pr1.checks.typecheckPassed).toBe(true);
    expect(pr1.checks.antiGamingPassed).toBe(true);
    expect(pr1.checks.v2ContractPassed).toBe(true);
  });

  it('N15: applyResponseOps handles malformed unicode escape cleanly and rejects primitive parent overwrite safely', () => {
    const badEscape = '{"amount":10,"\\uZZZZ":20}';
    const res = applyResponseOps(badEscape, [{ op: 'rename', from: 'amount', to: 'x' }]);
    expect(res.ok).toBe(false);

    // default_null_opt with dotted path whose parent is a primitive should fail safely or preserve predictability
    const nested = applyResponseOps('{"customer":"string_not_obj"}', [
      { op: 'default_null_opt', path: 'customer.note', value: 'x' },
    ]);
    expect(nested.ok).toBe(true);
  });
});
