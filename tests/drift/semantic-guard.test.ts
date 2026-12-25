import { describe, expect, it } from 'vitest';
import { DriftDetector } from '../../src/drift/detector.js';

function makeUsdSamples(count: number) {
  return Array.from({ length: count }, (_, i) => ({
    charge_id: `ch_usd_${i}`,
    status: 'paid',
    amount: Number((49.99 + (i % 3) * 0.01).toFixed(2)),
    currency: 'USD',
    user_phone: '+1-555-0198',
    created_at: 1735130000 + i,
    zip_code: 94107,
    ledger_seq: '9007199254740993',
  }));
}

function makeJpySamples(count: number) {
  return Array.from({ length: count }, (_, i) => ({
    charge_id: `ch_jpy_${i}`,
    status: 'paid',
    amount: 7500 + (i % 5) * 100,
    currency: 'JPY',
    user_phone: '+1-555-0198',
    created_at: 1735130000 + i,
    zip_code: 94107,
    ledger_seq: '9007199254740993',
  }));
}

describe('DriftDetector semantic value drift guards', () => {
  it('triggers 0 false-positive magnitude alarms on mixed USD + JPY traffic', () => {
    const detector = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], maxMedianRatio: 5.0 } },
    });
    detector.seedBaseline('POST /v1/charge', [...makeUsdSamples(50), ...makeJpySamples(50)], 200);

    for (const s of [...makeUsdSamples(10), ...makeJpySamples(10)]) {
      const events = detector.observe('POST /v1/charge', s, { statusCode: 200 });
      expect(events).toEqual([]);
    }
  });

  it('catches HTTP 200 100x magnitude shift (49.99 -> 4999 cents) and ignores refunds/zeros', () => {
    const detector = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], maxMedianRatio: 5.0 } },
    });
    detector.seedBaseline('POST /v1/charge', makeUsdSamples(50), 200);

    // Refund & zero immunity
    expect(
      detector.observe(
        'POST /v1/charge',
        { ...makeUsdSamples(1)[0]!, amount: 0 },
        { statusCode: 200 }
      )
    ).toEqual([]);
    expect(
      detector.observe(
        'POST /v1/charge',
        { ...makeUsdSamples(1)[0]!, amount: -49.99 },
        { statusCode: 200 }
      )
    ).toEqual([]);

    // 100x jump on HTTP 200
    const events = detector.observe(
      'POST /v1/charge',
      {
        meta: { api_version: '2.0' },
        data: { ...makeUsdSamples(1)[0]!, amount: 4999 },
      },
      { statusCode: 200 }
    );
    const mag = events.find((e) => e.kind === 'semantic_magnitude');
    expect(mag).toBeDefined();
    expect(mag?.severity).toBe('CRITICAL');
    expect(mag?.semanticDetails?.stratum).toBe('USD');
    expect(mag?.semanticDetails?.ratio).toBeGreaterThan(90);
    expect(mag?.semanticDetails?.decimalFractionBefore).toBeGreaterThan(0.5);
    expect(mag?.semanticDetails?.decimalFractionAfter).toBe(0);
  });

  it('catches epoch seconds -> ms jump without flagging plain integers like ZIP codes', () => {
    const detector = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], epochYearRange: [2020, 2035] } },
    });
    detector.seedBaseline('POST /v1/charge', makeUsdSamples(50), 200);

    const events = detector.observe(
      'POST /v1/charge',
      { ...makeUsdSamples(1)[0]!, created_at: 1735130000000, zip_code: 90210 },
      { statusCode: 200 }
    );
    const ep = events.find((e) => e.kind === 'semantic_epoch');
    expect(ep).toBeDefined();
    expect(ep?.severity).toBe('CRITICAL');
    expect(ep?.semanticDetails?.field).toBe('created_at');
    expect(events.some((e) => e.semanticDetails?.field === 'zip_code')).toBe(false);
  });

  it('catches HTTP 200 truthy error envelope and ignores benign errors: [] / null / 0', () => {
    const detector = new DriftDetector();
    detector.seedBaseline(
      'POST /v1/charge',
      [
        {
          charge_id: 'ch_1',
          status: 'paid',
          amount: 49.99,
          currency: 'USD',
          errors: [],
          last_error: null,
          error_count: 0,
        },
      ],
      200
    );

    // Benign
    expect(
      detector.observe(
        'POST /v1/charge',
        {
          charge_id: 'ch_2',
          status: 'paid',
          amount: 49.99,
          currency: 'USD',
          errors: [],
          last_error: null,
          error_count: 0,
        },
        { statusCode: 200 }
      )
    ).toEqual([]);

    // Truthy error envelope inside 200 OK
    const events = detector.observe(
      'POST /v1/charge',
      { error: 'insufficient_funds', code: 'ERR_FUNDS' },
      { statusCode: 200 }
    );
    const errEv = events.find((e) => e.kind === 'semantic_error_envelope');
    expect(errEv).toBeDefined();
    expect(errEv?.severity).toBe('CRITICAL');
  });

  it('flags disappearing dominant enum value on status field', () => {
    const detector = new DriftDetector();
    detector.seedBaseline('POST /v1/charge', makeUsdSamples(5), 200);

    const events = detector.observe(
      'POST /v1/charge',
      { ...makeUsdSamples(1)[0]!, status: 'CAPTURED' },
      { statusCode: 200 }
    );
    const enumEv = events.find((e) => e.kind === 'semantic_enum');
    expect(enumEv).toBeDefined();
    expect(enumEv?.severity).toBe('WARNING');
    expect(enumEv?.semanticDetails?.observedEnumValue).toBe('CAPTURED');
  });
});
