import { describe, expect, it } from 'vitest';
import { DriftDetector } from '../../src/drift/detector.js';

function makeCurrencySeries(currency: string, baseAmount: number, count: number) {
  return Array.from({ length: count }, (_, i) => ({
    charge_id: `ch_${currency}_${i}`,
    status: 'paid',
    amount: baseAmount,
    currency,
    user_phone: '+1-555-0198',
    created_at: 1735130000 + i,
  }));
}

describe('Round 5 — Multi-Currency, Semantic Precision & Edge-Case Matrix', () => {
  it('R5.1: stays silent across 5 simultaneous currencies (USD, EUR, GBP, JPY, KRW)', () => {
    const detector = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], maxMedianRatio: 5.0 } },
    });
    detector.seedBaseline(
      'POST /v1/charge',
      [
        ...makeCurrencySeries('USD', 49.99, 50),
        ...makeCurrencySeries('EUR', 45.50, 50),
        ...makeCurrencySeries('GBP', 39.99, 50),
        ...makeCurrencySeries('JPY', 7500, 50),
        ...makeCurrencySeries('KRW', 65000, 50),
      ],
      200
    );

    expect(detector.observe('POST /v1/charge', makeCurrencySeries('USD', 52.0, 1)[0]!, { statusCode: 200 })).toEqual([]);
    expect(detector.observe('POST /v1/charge', makeCurrencySeries('EUR', 48.0, 1)[0]!, { statusCode: 200 })).toEqual([]);
    expect(detector.observe('POST /v1/charge', makeCurrencySeries('GBP', 41.2, 1)[0]!, { statusCode: 200 })).toEqual([]);
    expect(detector.observe('POST /v1/charge', makeCurrencySeries('JPY', 8000, 1)[0]!, { statusCode: 200 })).toEqual([]);
    expect(detector.observe('POST /v1/charge', makeCurrencySeries('KRW', 68000, 1)[0]!, { statusCode: 200 })).toEqual([]);
  });

  it('R5.2: suppresses magnitude alarms below minSemanticSampleFloor (cold-start safety)', () => {
    const detector = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], maxMedianRatio: 5.0 } },
    });
    detector.seedBaseline('POST /v1/charge', makeCurrencySeries('USD', 49.99, 10), 200);
    const events = detector.observe('POST /v1/charge', makeCurrencySeries('USD', 4999, 1)[0]!, { statusCode: 200 });
    expect(events.filter((e) => e.kind === 'semantic_magnitude')).toEqual([]);
  });

  it('R5.3: Black Friday outlier in baseline does not poison median (MAD robustness)', () => {
    const detector = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], maxMedianRatio: 5.0 } },
    });
    const baseline = [
      ...makeCurrencySeries('USD', 49.99, 48),
      ...makeCurrencySeries('USD', 9999.99, 2), // extreme enterprise outliers
    ];
    detector.seedBaseline('POST /v1/charge', baseline, 200);
    const stats = detector.getStratumStats('POST /v1/charge', 'amount', 'USD')!;
    expect(stats.median).toBe(49.99);

    const events = detector.observe('POST /v1/charge', makeCurrencySeries('USD', 4999, 1)[0]!, { statusCode: 200 });
    expect(events.some((e) => e.kind === 'semantic_magnitude')).toBe(true);
  });

  it('R5.4: detects wrapped HTTP-200 error envelope inside data:{} and ignores benign false/empty/0', () => {
    const detector = new DriftDetector();
    detector.seedBaseline('POST /v1/charge', makeCurrencySeries('USD', 49.99, 2), 200);

    // Benign falsy error indicators on normal response
    const benign = detector.observe(
      'POST /v1/charge',
      { ...makeCurrencySeries('USD', 49.99, 1)[0]!, error: '', err: false, error_count: 0, errors: [] },
      { statusCode: 200 }
    );
    expect(benign.some((e) => e.kind === 'semantic_error_envelope')).toBe(false);

    // Wrapped error inside data:{} with NO charge_id/status/amount
    const wrappedErr = detector.observe(
      'POST /v1/charge',
      { meta: { api_version: '2.0' }, data: { error: 'card_declined', code: 'DECLINED' } },
      { statusCode: 200 }
    );
    expect(wrappedErr.some((e) => e.kind === 'semantic_error_envelope' && e.severity === 'CRITICAL')).toBe(true);

    // Array of errors in 200 OK
    const arrErr = detector.observe(
      'POST /v1/charge',
      { errors: [{ message: 'card_expired' }] },
      { statusCode: 200 }
    );
    expect(arrErr.some((e) => e.kind === 'semantic_error_envelope' && e.severity === 'CRITICAL')).toBe(true);
  });

  it('R5.5: detects floating-point seconds -> ms jump and does NOT flag high-cardinality charge_id as enum drift', () => {
    const detector = new DriftDetector({
      endpointConfigs: { 'POST /v1/charge': { epochYearRange: [2020, 2035] } },
    });
    const base = makeCurrencySeries('USD', 49.99, 15).map((s, i) => ({
      ...s,
      charge_id: `ch_unique_${i}`,
      created_at: 1735130000.123 + i,
    }));
    detector.seedBaseline('POST /v1/charge', base, 200);

    const events = detector.observe(
      'POST /v1/charge',
      { ...base[0]!, charge_id: 'ch_brand_new_999', created_at: 1735130000123 },
      { statusCode: 200 }
    );
    expect(events.some((e) => e.kind === 'semantic_epoch')).toBe(true);
    expect(events.some((e) => e.kind === 'semantic_enum' && e.semanticDetails?.field === 'charge_id')).toBe(false);
  });
});
