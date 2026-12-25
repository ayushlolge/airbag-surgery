import { afterEach, describe, expect, it } from 'vitest';
import { existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { DriftDetector } from '../../src/drift/detector.js';
import { StatePersistenceStore } from '../../src/persistence/store.js';
import { parsePolicyYaml } from '../../src/policy/loader.js';
import { PiiTokenizer } from '../../src/policy/tokenizer.js';
import { AirbagProxy } from '../../src/proxy/proxy.js';

const BASE_POLICY = parsePolicyYaml(readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8'));
const V1 = {
  charge_id: 'ch_1',
  status: 'paid',
  amount: 49.99,
  currency: 'USD',
  user_phone: '+1-555-0198',
  created_at: 1735130000,
};

const TEMP_DIRS: string[] = [];
afterEach(() => {
  for (const d of TEMP_DIRS.splice(0)) {
    if (existsSync(d)) rmSync(d, { recursive: true, force: true });
  }
});

describe('V2 Phase A — Full Baseline Persistence & Canary Quorum Damping', () => {
  it('A2: persists DriftDetector cohorts & stratum stats so 100x shift is caught on request #1 after restart', () => {
    const dir = join(tmpdir(), `airbag-v2a-${Date.now()}`);
    mkdirSync(dir, { recursive: true });
    TEMP_DIRS.push(dir);
    const store = new StatePersistenceStore(join(dir, 'snap.json'));

    // Instance #1 learns 50 USD baseline samples and persists
    const det1 = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], maxMedianRatio: 5.0 } },
    });
    det1.seedBaseline(
      'POST /v1/charge',
      Array.from({ length: 50 }, (_, i) => ({ ...V1, charge_id: `ch_${i}` })),
      200
    );
    store.save({
      proxyMode: 'enforce',
      activeRules: [],
      retiredRules: [],
      verifiedV2Samples: {},
      issues: [],
      pullRequests: [],
      detectorState: det1.exportState(),
    });

    // Instance #2 boots cold (no seedBaseline!) and hydrates persisted state
    const det2 = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], maxMedianRatio: 5.0 } },
    });
    const loaded = store.load()!;
    expect(loaded.detectorState).toBeDefined();
    det2.hydrateState(loaded.detectorState!);

    // Request #1 after restart MUST immediately catch the 100x money bug!
    const events = det2.observe('POST /v1/charge', { ...V1, amount: 4999 }, { statusCode: 200 });
    expect(events.some((e) => e.kind === 'semantic_magnitude' && e.severity === 'CRITICAL')).toBe(true);
  });

  it('A3: holds back shim compilation until min_drift_occurrences quorum is reached', async () => {
    const policy = {
      ...BASE_POLICY,
      endpoints: {
        ...BASE_POLICY.endpoints,
        'POST /v1/charge': {
          ...BASE_POLICY.endpoints['POST /v1/charge']!,
          min_drift_occurrences: 3,
        },
      },
    };
    const det = new DriftDetector();
    det.seedBaseline('POST /v1/charge', [V1], 200);

    const v2Body = JSON.stringify({ data: { ...V1, user_phone: undefined, customer_mobile: '+1-555-0198' } });
    const proxy = new AirbagProxy({
      policy,
      upstreamBaseUrl: 'http://127.0.0.1:4100',
      detector: det,
      tokenizer: new PiiTokenizer('quorum'),
      allowLoopbackFromAllowlist: true,
      fetchImpl: async () => new Response(v2Body, { status: 200, headers: { 'content-type': 'application/json' } }),
    });

    const r1 = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(r1.shimmed).toBe(false);
    expect(r1.headers['x-airbag-quorum']).toBe('1/3');
    expect(proxy.getAllRules()).toHaveLength(0);

    const r2 = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(r2.shimmed).toBe(false);
    expect(r2.headers['x-airbag-quorum']).toBe('2/3');
    expect(proxy.getAllRules()).toHaveLength(0);

    const r3 = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(r3.shimmed).toBe(true);
    expect(proxy.getAllRules()).toHaveLength(1);
  });
});
