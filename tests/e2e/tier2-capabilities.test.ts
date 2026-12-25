import { afterEach, describe, expect, it } from 'vitest';
import { existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { DriftDetector } from '../../src/drift/detector.js';
import { parsePolicyYaml } from '../../src/policy/loader.js';
import { createControlPlaneServer } from '../../src/server/index.js';
import { synthesizeShim } from '../../src/shim/synthesizer.js';
import { countTestAssertions } from '../../src/surgery/engine.js';

const BASE_POLICY = parsePolicyYaml(readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8'));
const TEMP_DIRS: string[] = [];

afterEach(() => {
  for (const d of TEMP_DIRS.splice(0)) {
    if (existsSync(d)) rmSync(d, { recursive: true, force: true });
  }
});

describe('Tier 2 — Persistence, Nested move_path, Bounded Stats & Shadow UI API', () => {
  it('T2.1: persists active shim, issues, and shadow mode across a full server restart', async () => {
    const dir = join(tmpdir(), `airbag-persist-${Date.now()}`);
    mkdirSync(dir, { recursive: true });
    TEMP_DIRS.push(dir);
    const snapPath = join(dir, 'state-snapshot.json');

    // Boot server #1, trigger structural shim + semantic Issue + switch to shadow mode
    const cp1 = await createControlPlaneServer({ vendorPort: 0, persistencePath: snapPath });
    await cp1.app.listen({ port: 0, host: '127.0.0.1' });
    const addr1 = cp1.app.server.address();
    const url1 = `http://127.0.0.1:${typeof addr1 === 'object' && addr1 ? addr1.port : 0}`;

    await fetch(`${url1}/api/vendor/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'v2_structural' }),
    });
    await fetch(`${url1}/api/checkout/pay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD' }),
    });
    await fetch(`${url1}/api/vendor/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'v2_semantic' }),
    });
    await fetch(`${url1}/api/checkout/pay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD' }),
    });
    await fetch(`${url1}/api/proxy/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'shadow' }),
    });
    await cp1.close();

    expect(existsSync(snapPath)).toBe(true);

    // Boot brand-new server #2 pointing at the SAME snapshot file — verify full recovery!
    const cp2 = await createControlPlaneServer({ vendorPort: 0, persistencePath: snapPath });
    await cp2.app.listen({ port: 0, host: '127.0.0.1' });
    const addr2 = cp2.app.server.address();
    const url2 = `http://127.0.0.1:${typeof addr2 === 'object' && addr2 ? addr2.port : 0}`;
    try {
      const state = (await (await fetch(`${url2}/api/state`)).json()) as {
        proxyMode: string;
        activeRules: Array<{ rule_id: string }>;
        issues: Array<{ number: number }>;
      };
      expect(state.proxyMode).toBe('shadow');
      expect(state.activeRules).toHaveLength(1);
      expect(state.issues).toHaveLength(1);
    } finally {
      await cp2.close();
    }
  });

  it('T2.2: emits move_path op when synthesizing nested dot-path renames (customer.phone -> buyer.mobile)', () => {
    const policy = {
      ...BASE_POLICY,
      endpoints: {
        ...BASE_POLICY.endpoints,
        'POST /v1/charge': {
          ...BASE_POLICY.endpoints['POST /v1/charge']!,
          safe_to_auto_shim: ['customer.phone'],
        },
      },
    };
    const drift = {
      eventId: 'evt_nested',
      signature: 'sig_nested',
      endpointKey: 'POST /v1/charge',
      kind: 'structural_drift' as const,
      severity: 'WARNING' as const,
      timestamp: new Date().toISOString(),
      baselineCohortId: 'v1',
      observedCohortId: 'v2',
      envelopeDetected: null,
      routeMovedTo: null,
      removedPaths: [{ path: 'customer.phone', type: 'string' as const, format: 'e164_phone' as const, sampleValue: '+1-555-0198' }],
      addedPaths: [{ path: 'buyer.mobile', type: 'string' as const, format: 'e164_phone' as const, sampleValue: '+1-555-0198' }],
      typeChanges: [],
      sanitizedSample: { buyer: { mobile: '+1-555-0198' } },
    };
    const res = synthesizeShim({
      policy,
      drift,
      baselineCohort: {
        cohortId: 'v1',
        endpointKey: 'POST /v1/charge',
        fingerprint: 'fp',
        envelopePath: null,
        leaves: { 'customer.phone': drift.removedPaths[0]! },
        sampleCount: 1,
        createdAt: new Date().toISOString(),
        frozen: true,
      },
      v2Samples: [{ buyer: { mobile: '+1-555-0198' } }],
    });
    expect(res.status).toBe('compiled');
    if (res.status === 'compiled') {
      expect(res.rule.response_ops).toEqual([{ op: 'move_path', from: 'buyer.mobile', to: 'customer.phone' }]);
    }
  });

  it('T2.3: bounds DriftDetector numericStats window to <= 500 samples and counts real checkout assertions', () => {
    const det = new DriftDetector({
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'] } },
    });
    const bigSeed = Array.from({ length: 700 }, (_, i) => ({
      charge_id: `ch_${i}`,
      status: 'paid',
      amount: 49.99,
      currency: 'USD',
    }));
    det.seedBaseline('POST /v1/charge', bigSeed, 200);
    const stats = det.getStratumStats('POST /v1/charge', 'amount', 'USD')!;
    expect(stats.count).toBe(500);
    expect(stats.median).toBe(49.99);

    const realCount = countTestAssertions(resolve(process.cwd(), 'demo-checkout/tests'));
    expect(realCount).toBeGreaterThanOrEqual(14);
  });
});
