import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { DriftDetector } from '../src/drift/detector.js';
import { parsePolicyYaml } from '../src/policy/loader.js';
import { PiiTokenizer } from '../src/policy/tokenizer.js';
import { AirbagProxy } from '../src/proxy/proxy.js';

const ITERATIONS = 500;
const BASE_POLICY = parsePolicyYaml(readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8'));
const V2_BODY = JSON.stringify({
  meta: { api_version: '2.0' },
  data: {
    charge_id: 'ch_bench',
    status: 'paid',
    amount: 49.99,
    currency: 'USD',
    customer_mobile: '+1-555-0198',
    created_at: 1735130000,
    ledger_seq: '9007199254740993',
  },
});

const detector = new DriftDetector({
  minSemanticSampleFloor: 50,
  endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], maxMedianRatio: 5.0 } },
});
detector.seedBaseline(
  'POST /v1/charge',
  Array.from({ length: 50 }, (_, i) => ({
    charge_id: `ch_${i}`,
    status: 'paid',
    amount: 49.99,
    currency: 'USD',
    user_phone: '+1-555-0198',
    created_at: 1735130000,
    ledger_seq: '9007199254740993',
  })),
  200
);

const proxy = new AirbagProxy({
  policy: BASE_POLICY,
  upstreamBaseUrl: 'http://127.0.0.1:4100',
  detector,
  tokenizer: new PiiTokenizer('bench'),
  allowLoopbackFromAllowlist: true,
  fetchImpl: async () => new Response(V2_BODY, { status: 200, headers: { 'content-type': 'application/json' } }),
});

// Warmup compile shim rule once
await proxy.forward({ method: 'POST', path: '/v1/charge', headers: { 'content-type': 'application/json' }, body: '{}' });
proxy.resetTrafficCounters();

const times: number[] = [];
for (let i = 0; i < ITERATIONS; i++) {
  const r = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: { 'content-type': 'application/json' }, body: '{}' });
  times.push(r.overheadMs);
}
times.sort((a, b) => a - b);
const p = (q: number) => times[Math.min(times.length - 1, Math.floor(times.length * q))]!.toFixed(3);
console.log(`AirbagProxy Steady-State Bench (${ITERATIONS} reqs, 0 LLM calls):`);
console.log(`  p50 = ${p(0.5)} ms | p95 = ${p(0.95)} ms | p99 = ${p(0.99)} ms | max = ${p(1)} ms`);
if (Number(p(0.99)) > 10) {
  console.error('FAIL: p99 exceeded 10ms local budget');
  process.exit(1);
}
