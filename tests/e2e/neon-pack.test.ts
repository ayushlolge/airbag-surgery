import { describe, expect, it } from 'vitest';
import { buildDriftContractExport } from '../../src/drift/contract-export.js';
import { DriftDetector } from '../../src/drift/detector.js';
import { createControlPlaneServer } from '../../src/server/index.js';

describe('Neon Pack — Deep Nesting (depth 6), Array-of-Objects & Polyglot Drift Contract Export', () => {
  it('NP1: flattens depth-6 nested objects (capping depth 7) and catches structural + 100x semantic shifts inside arrays of objects', () => {
    const det = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/orders': { stratifyBy: ['currency'], maxMedianRatio: 5.0 } },
    });

    const makeOrder = (unitAmount: number, sku = 'sku_1', level7 = 7) => ({
      order_id: 'ord_1',
      currency: 'USD',
      items: [{ sku, pricing: { unit_amount: unitAmount } }],
      tags: ['vip', 'repeat'], // primitive array stays opaque
      empty_arr: [],
      l1: { l2: { l3: { l4: { l5: { l6: { postal: '94107', l7: { deep: level7 } } } } } } },
    });

    const baseline = Array.from({ length: 50 }, (_, i) => makeOrder(19.99, `sku_${i}`));
    const cohort = det.seedBaseline('POST /v1/orders', baseline, 200);

    // Parent array leaf preserved AND element schema sampled!
    expect(cohort.leaves['items']?.type).toBe('array');
    expect(cohort.leaves['items[].sku']?.type).toBe('string');
    expect(cohort.leaves['items[].pricing.unit_amount']?.type).toBe('number');
    expect(cohort.leaves['tags']?.type).toBe('array');
    expect(cohort.leaves['tags[]']).toBeUndefined();
    expect(cohort.leaves['empty_arr']?.type).toBe('array');
    // Depth 6 flattened cleanly, depth 7 kept opaque as object
    expect(cohort.leaves['l1.l2.l3.l4.l5.l6.postal']?.type).toBe('string');
    expect(cohort.leaves['l1.l2.l3.l4.l5.l6.l7']?.type).toBe('object');

    // Catch 100x semantic price flip INSIDE items[].pricing.unit_amount!
    const semanticHit = det.observe('POST /v1/orders', makeOrder(1999), { statusCode: 200 });
    expect(
      semanticHit.some(
        (e) =>
          e.kind === 'semantic_magnitude' &&
          e.severity === 'CRITICAL' &&
          e.semanticDetails?.field === 'items[].pricing.unit_amount'
      )
    ).toBe(true);

    // Catch structural rename inside items[].pricing!
    const renamed = {
      ...makeOrder(19.99),
      items: [{ sku: 'sku_1', pricing: { unit_price_cents: 19.99 } }],
    };
    const structuralHit = det.observe('POST /v1/orders', renamed, { statusCode: 200 });
    expect(structuralHit.some((e) => e.kind === 'structural_drift')).toBe(true);
    const ev = structuralHit.find((e) => e.kind === 'structural_drift')!;
    expect(ev.removedPaths.map((p) => p.path)).toContain('items[].pricing.unit_amount');
    expect(ev.addedPaths.map((p) => p.path)).toContain('items[].pricing.unit_price_cents');
  });

  it('NP2: buildDriftContractExport emits JSON-Schema baseline, findings & agent instructions', () => {
    const det = new DriftDetector({ minSemanticSampleFloor: 50 });
    const seed = Array.from({ length: 50 }, (_, i) => ({
      charge_id: `ch_${i}`,
      amount: 49.99,
      currency: 'USD',
      created_at: 1735130000 + i,
    }));
    const cohort = det.seedBaseline('POST /v1/charge', seed, 200);
    const events = det.observe(
      'POST /v1/charge',
      { charge_id: 'ch_99', amount: 4999, currency: 'USD', created_at: 1735130060 },
      { statusCode: 200 }
    );

    const exported = buildDriftContractExport({
      endpointKey: 'POST /v1/charge',
      baselineCohort: cohort,
      driftEvents: events,
      rules: [],
    });
    expect(exported.format).toBe('airbag-drift-contract');
    expect(exported.schemaVersion).toBe('1.0');
    expect(exported.baselineJsonSchema?.properties.created_at?.format).toBe('unix-seconds');
    expect(exported.findings).toHaveLength(1);
    expect(exported.findings[0]!.recommendedAction).toBe('block_and_escalate');
    expect(exported.findings[0]!.agentInstructions[0]).toContain('DO NOT auto-divide');
  });

  it('NP3: GET /api/drift/contracts enforces admin auth and exposes live drift contracts', async () => {
    const cp = await createControlPlaneServer({ vendorPort: 0, adminToken: 'np3-tok' });
    await cp.app.listen({ port: 0, host: '127.0.0.1' });
    const addr = cp.app.server.address();
    const url = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`;
    const auth = { Authorization: 'Bearer np3-tok', 'Content-Type': 'application/json' };
    try {
      expect((await fetch(`${url}/api/drift/contracts`)).status).toBe(401);
      await fetch(`${url}/api/vendor/mode`, {
        method: 'POST',
        headers: auth,
        body: JSON.stringify({ mode: 'v2_semantic' }),
      });
      await fetch(`${url}/api/checkout/pay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ amount: 49.99, currency: 'USD' }),
      });
      const res = await fetch(`${url}/api/drift/contracts`, { headers: auth });
      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        format: string;
        findings: Array<{ kind: string; recommendedAction: string }>;
      };
      expect(body.format).toBe('airbag-drift-contract');
      expect(body.findings.some((f) => f.kind === 'semantic_magnitude' && f.recommendedAction === 'block_and_escalate')).toBe(true);
    } finally {
      await cp.close();
    }
  });
});
