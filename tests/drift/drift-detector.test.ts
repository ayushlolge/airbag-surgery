import { describe, expect, it } from 'vitest';
import { DriftDetector } from '../../src/drift/detector.js';
import { detectEnvelopeUnwrap } from '../../src/drift/envelope.js';

const V1_SAMPLE = {
  charge_id: 'ch_1001',
  status: 'paid',
  amount: 49.99,
  currency: 'USD',
  user_phone: '+1-555-0198',
  created_at: 1735130000,
  ledger_seq: '9007199254740993',
};

describe('envelope unwrapper', () => {
  it('unwraps meta + data wrapper when Jaccard overlap >= 0.65', () => {
    const res = detectEnvelopeUnwrap(
      {
        meta: { api_version: '2.0', region: 'us-east' },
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
      Object.keys(V1_SAMPLE),
      0.65
    );
    expect(res.envelopeKey).toBe('data');
    expect(res.jaccard).toBeGreaterThanOrEqual(0.65);
    expect(res.unwrapped.customer_mobile).toBe('+1-555-0198');
  });

  it('leaves unrelated objects untouched', () => {
    const flat = { error: 'insufficient_funds', code: 'ERR_FUNDS' };
    const res = detectEnvelopeUnwrap(flat, Object.keys(V1_SAMPLE), 0.65);
    expect(res.envelopeKey).toBeNull();
    expect(res.unwrapped).toEqual(flat);
  });

  it('does NOT unwrap a single-key envelope when Jaccard overlap < threshold', () => {
    const unrelated = { data: { completely: 1, different: 2, shape: 3 } };
    const res = detectEnvelopeUnwrap(unrelated, Object.keys(V1_SAMPLE), 0.65);
    expect(res.envelopeKey).toBeNull();
    expect(res.unwrapped).toEqual(unrelated);
  });
});

describe('DriftDetector cohort & structural detection', () => {
  it('freezes baseline cohort against 1% canary poisoning', () => {
    const detector = new DriftDetector();
    const baseline = detector.seedBaseline('POST /v1/charge', [V1_SAMPLE], 200);
    expect(baseline.frozen).toBe(true);

    // Send 2 canary payloads with new shape
    const events = detector.observe(
      'POST /v1/charge',
      {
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
      { statusCode: 200, routeMovedTo: '/v2/payments/charge' }
    );

    // Combined single structural_drift event with routeMovedTo populated
    expect(events.filter((e) => e.kind === 'structural_drift')).toHaveLength(1);
    expect(events.filter((e) => e.kind === 'route_moved')).toHaveLength(0);

    const drift = events.find((e) => e.kind === 'structural_drift')!;
    expect(drift.envelopeDetected).toBe('data');
    expect(drift.routeMovedTo).toBe('/v2/payments/charge');
    // Post-unwrap relative paths (NO "data." prefix!)
    expect(drift.removedPaths.map((p) => p.path)).toEqual(['user_phone']);
    expect(drift.addedPaths.map((p) => p.path)).toEqual(['customer_mobile']);
    expect(drift.addedPaths[0]?.format).toBe('e164_phone');

    // Baseline remains completely untouched
    const after = detector.getBaselineCohort('POST /v1/charge')!;
    expect(after.fingerprint).toBe(baseline.fingerprint);
    expect(after.leaves.user_phone).toBeDefined();
    expect(after.leaves.customer_mobile).toBeUndefined();
    expect(after.leaves.ledger_seq?.format).toBe('numeric_str');
  });

  it('folds integer and decimal numbers to number so JPY does not cause false structural drift', () => {
    const detector = new DriftDetector({
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'] } },
    });
    const samples = [
      ...Array.from({ length: 50 }, (_, i) => ({ ...V1_SAMPLE, charge_id: `ch_u${i}`, amount: 49.99, currency: 'USD' })),
      ...Array.from({ length: 50 }, (_, i) => ({ ...V1_SAMPLE, charge_id: `ch_j${i}`, amount: 7500, currency: 'JPY' })),
    ];
    detector.seedBaseline('POST /v1/charge', samples, 200);

    const jpyEvents = detector.observe(
      'POST /v1/charge',
      { ...V1_SAMPLE, charge_id: 'ch_j_new', amount: 8200, currency: 'JPY' },
      { statusCode: 200 }
    );
    expect(jpyEvents).toEqual([]);
  });
});
