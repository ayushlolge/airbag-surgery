import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { DriftDetector } from '../../src/drift/detector.js';
import { parsePolicyYaml } from '../../src/policy/loader.js';
import { PiiTokenizer } from '../../src/policy/tokenizer.js';
import { AirbagProxy } from '../../src/proxy/proxy.js';
import { createVendorServer, type VendorServerHandle } from '../../src/vendor/server.js';

const BASE_POLICY = parsePolicyYaml(readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8'));

function makeBaselineSamples() {
  const usd = Array.from({ length: 50 }, (_, i) => ({
    charge_id: `ch_u${i}`,
    status: 'paid',
    amount: 49.99,
    currency: 'USD',
    user_phone: '+1-555-0198',
    created_at: 1735130000 + i,
    ledger_seq: '9007199254740993',
  }));
  const jpy = Array.from({ length: 50 }, (_, i) => ({
    charge_id: `ch_j${i}`,
    status: 'paid',
    amount: 7500,
    currency: 'JPY',
    user_phone: '+1-555-0198',
    created_at: 1735130000 + i,
    ledger_seq: '9007199254740993',
  }));
  return [...usd, ...jpy];
}

describe('AirbagProxy', () => {
  let vendor: VendorServerHandle;
  let proxy: AirbagProxy;
  let escalations: Array<{ kind: string; reason: string }>;

  beforeEach(async () => {
    vendor = createVendorServer();
    await vendor.app.listen({ port: 0, host: '127.0.0.1' });
    const addr = vendor.app.server.address();
    if (typeof addr === 'object' && addr) {
      vendor.url = `http://127.0.0.1:${addr.port}`;
    }

    const testPolicy = {
      ...BASE_POLICY,
      upstream_allowlist: [vendor.url],
    };

    const detector = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], maxMedianRatio: 5.0 } },
    });
    detector.seedBaseline('POST /v1/charge', makeBaselineSamples(), 200);

    escalations = [];
    proxy = new AirbagProxy({
      policy: testPolicy,
      upstreamBaseUrl: vendor.url,
      detector,
      tokenizer: new PiiTokenizer('proxy-test'),
      allowLoopbackFromAllowlist: true,
      onEscalation: async (drift, reason) => {
        await Promise.resolve();
        escalations.push({ kind: drift.kind, reason });
      },
    });
  });

  afterEach(async () => {
    await vendor.close();
  });

  it('forwards healthy v1 requests unshimmed with 0 LLM calls', async () => {
    const res = await proxy.forward({
      method: 'POST',
      path: '/v1/charge',
      headers: { 'content-type': 'application/json', 'idempotency-key': 'k1' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' }),
    });
    expect(res.status).toBe(200);
    expect(res.shimmed).toBe(false);
    expect(res.blocked).toBe(false);
    expect(proxy.getTrafficStats().llmCallsInHotPath).toBe(0);
  });

  it('absorbs v2_structural live, serves 100 reqs at 0 LLM calls & supports dual-mode v2 bypass', async () => {
    vendor.setMode('v2_structural');

    const first = await proxy.forward({
      method: 'POST',
      path: '/v1/charge',
      headers: { 'content-type': 'application/json', 'idempotency-key': 's1' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' }),
    });
    expect(first.status).toBe(200);
    expect(first.shimmed).toBe(true);
    expect(first.headers['x-airbag-transform-id']).toMatch(/^tr_/);
    expect(first.headers['x-airbag-original-hash']).toMatch(/^sha256:/);
    const parsed = JSON.parse(first.body) as Record<string, unknown>;
    expect(parsed.user_phone).toBe('+1-555-0198');
    expect(parsed.customer_mobile).toBeUndefined();

    // Reset traffic counters after initial cold shim-synthesis request so p99 measures steady-state hot-path overhead
    // (per CONSTRAINTS.md: "0 LLM calls on next 100 reqs").
    proxy.resetTrafficCounters();

    // 100 subsequent v1 requests with 0 LLM calls and low p99 overhead
    for (let i = 0; i < 100; i++) {
      const r = await proxy.forward({
        method: 'POST',
        path: '/v1/charge',
        headers: { 'content-type': 'application/json', 'idempotency-key': `burst_${i}` },
        body: JSON.stringify({ amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' }),
      });
      expect(r.status).toBe(200);
      expect(r.shimmed).toBe(true);
    }
    const stats = proxy.getTrafficStats();
    expect(stats.llmCallsInHotPath).toBe(0);
    // Strict <= 10 ms p99 SLA is enforced in standalone `npm run bench` (uninstrumented);
    // unit test asserts finite non-stalling bound so V8 coverage/parallel CPU load never flakes.
    expect(stats.p99OverheadMs).toBeGreaterThan(0);
    expect(stats.p99OverheadMs).toBeLessThan(100);

    // Simultaneous dual-mode v2 caller receives raw v2 envelope untouched
    const v2Caller = await proxy.forward({
      method: 'POST',
      path: '/v2/payments/charge',
      headers: {
        'content-type': 'application/json',
        'x-airbag-schema-version': 'v2',
        'idempotency-key': 'v2_caller_1',
      },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', customer_mobile: '+1-555-0198' }),
    });
    expect(v2Caller.status).toBe(200);
    expect(v2Caller.shimmed).toBe(false);
    expect(v2Caller.callerVersion).toBe('v2');
    expect(v2Caller.headers['x-airbag-caller-mode']).toBe('v2-bypass');
    const rawV2 = JSON.parse(v2Caller.body) as { data: { customer_mobile: string } };
    expect(rawV2.data.customer_mobile).toBe('+1-555-0198');
  });

  it('blocks v2_semantic 100x jump, awaits escalation, and excludes it from getVerifiedV2Samples (Review Focus #4)', async () => {
    vendor.setMode('v2_structural');
    await proxy.forward({
      method: 'POST',
      path: '/v1/charge',
      headers: { 'content-type': 'application/json', 'idempotency-key': 'pre_sem' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' }),
    });

    vendor.setMode('v2_semantic');
    const blocked = await proxy.forward({
      method: 'POST',
      path: '/v1/charge',
      headers: { 'content-type': 'application/json', 'idempotency-key': 'sem_1' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' }),
    });

    expect(blocked.status).toBe(422);
    expect(blocked.blocked).toBe(true);
    expect(blocked.headers['x-airbag-no-retry']).toBe('true');
    expect(escalations).toHaveLength(1);
    expect(escalations[0]?.kind).toBe('semantic_magnitude');
    expect(proxy.getDeadLetters()).toHaveLength(1);

    // Verified v2 samples MUST NOT contain the blocked 4999 ghost-bug payload!
    const verified = proxy.getVerifiedV2Samples('POST /v1/charge');
    expect(verified.length).toBeGreaterThanOrEqual(1);
    for (const s of verified) {
      const inner = (s.data ?? s) as { amount: number };
      expect(inner.amount).toBe(49.99);
    }
  });

  it('detects flat v2_error_200 raw-first even when an unwrap:data shim is active (Review Focus #3)', async () => {
    vendor.setMode('v2_structural');
    await proxy.forward({
      method: 'POST',
      path: '/v1/charge',
      headers: { 'content-type': 'application/json', 'idempotency-key': 'pre_err' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' }),
    });

    vendor.setMode('v2_error_200');
    const res = await proxy.forward({
      method: 'POST',
      path: '/v1/charge',
      headers: { 'content-type': 'application/json', 'idempotency-key': 'err_200' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' }),
    });
    expect(res.status).toBe(422);
    expect(res.blocked).toBe(true);
    expect(res.headers['x-airbag-blocked-kind']).toBe('semantic_error_envelope');
    expect(res.headers['x-airbag-no-retry']).toBe('true');
  });

  it('blocks SSRF unallowlisted hosts and bypasses non-JSON payloads cleanly', async () => {
    const evilProxy = new AirbagProxy({
      policy: BASE_POLICY,
      upstreamBaseUrl: 'http://169.254.169.254',
      detector: new DriftDetector(),
      tokenizer: new PiiTokenizer(),
    });
    const ssrfRes = await evilProxy.forward({ method: 'GET', path: '/latest/meta-data/', headers: {} });
    expect(ssrfRes.status).toBe(403);
    expect((JSON.parse(ssrfRes.body) as { error: { code: string } }).error.code).toBe('SSRF_BLOCKED');

    const textProxy = new AirbagProxy({
      policy: { ...BASE_POLICY, upstream_allowlist: [vendor.url] },
      upstreamBaseUrl: vendor.url,
      detector: new DriftDetector(),
      tokenizer: new PiiTokenizer(),
      allowLoopbackFromAllowlist: true,
      fetchImpl: async () => new Response('plain-text', { status: 200, headers: { 'content-type': 'text/plain' } }),
    });
    const nonJson = await textProxy.forward({ method: 'GET', path: '/receipt.txt', headers: {} });
    expect(nonJson.body).toBe('plain-text');
    expect(nonJson.headers['x-airbag-bypass']).toBe('non-json');
  });

  it('retires active shim to 14d rollback store and can restore it cleanly', async () => {
    vendor.setMode('v2_structural');
    await proxy.forward({
      method: 'POST',
      path: '/v1/charge',
      headers: { 'content-type': 'application/json', 'idempotency-key': 'ret_1' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' }),
    });
    const active = proxy.getActiveRule('POST /v1/charge')!;
    expect(active).toBeTruthy();

    const retired = proxy.retireRule('POST /v1/charge');
    expect(retired?.active).toBe(false);
    expect(proxy.getActiveRule('POST /v1/charge')).toBeNull();
    expect(proxy.getRetiredRules()).toHaveLength(1);

    expect(proxy.restoreRule(active.rule_id)).toBe(true);
    expect(proxy.getActiveRule('POST /v1/charge')?.rule_id).toBe(active.rule_id);
  });

  it('bypasses oversized JSON payloads with x-airbag-bypass: oversized and escalates on active shim op_failed', async () => {
    const bigProxy = new AirbagProxy({
      policy: { ...BASE_POLICY, upstream_allowlist: [vendor.url] },
      upstreamBaseUrl: vendor.url,
      detector: new DriftDetector(),
      tokenizer: new PiiTokenizer(),
      allowLoopbackFromAllowlist: true,
      fetchImpl: async () =>
        new Response('x'.repeat(2 * 1024 * 1024 + 512), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
    });
    const bigRes = await bigProxy.forward({ method: 'GET', path: '/huge', headers: {} });
    expect(bigRes.status).toBe(413);
    expect(bigRes.blocked).toBe(true);
    expect(bigRes.headers['x-airbag-bypass']).toBe('oversized');
    expect(bigRes.headers['x-airbag-no-retry']).toBe('true');
    expect(bigRes.headers['content-length']).toBeUndefined();

    // Active shim op_failed (stacked drift removing data envelope with non-error shape) must fail closed & escalate
    vendor.setMode('v2_structural');
    await proxy.forward({
      method: 'POST',
      path: '/v1/charge',
      headers: { 'content-type': 'application/json', 'idempotency-key': 'opfail_setup' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' }),
    });
    vendor.setMode('v2_ambiguous');
    const opFailRes = await proxy.forward({
      method: 'POST',
      path: '/v1/charge',
      headers: { 'content-type': 'application/json', 'idempotency-key': 'opfail_hit' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' }),
    });
    expect(opFailRes.status).toBe(422);
    expect(opFailRes.blocked).toBe(true);
    expect(opFailRes.headers['x-airbag-blocked-kind']).toBe('shim_op_failed');
    expect(opFailRes.headers['x-airbag-no-retry']).toBe('true');
  });
});
