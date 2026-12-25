import { describe, expect, it } from 'vitest';
import { applyResponseOps, hasDuplicateJsonKeys, parseJsonLosslessCheck } from '../../src/shim/dsl.js';

describe('Round 4 — Parser Differentials, Exotic JSON & Unicode/Boundary Fuzzing', () => {
  it('R4.1: catches nested duplicate keys inside arrays of objects and escaped quotes', () => {
    expect(hasDuplicateJsonKeys('{"items":[{"a":1,"a":2}]}')).toBe(true);
    expect(hasDuplicateJsonKeys('{"a\\"b":1,"a\\"b":2}')).toBe(true);
    expect(hasDuplicateJsonKeys('{"items":[{"a":1},{"a":2}]}')).toBe(false);
    expect(hasDuplicateJsonKeys('{"a":1,"b":"{\\"a\\":2}"}')).toBe(false);
  });

  it('R4.2: catches Unicode-escaped duplicate keys including surrogate pairs and control chars', () => {
    expect(hasDuplicateJsonKeys('{"price":10,"\\u0070rice":99}')).toBe(true);
    expect(hasDuplicateJsonKeys('{"\\u0061\\u0062":1,"ab":2}')).toBe(true);
    expect(hasDuplicateJsonKeys('{"k\\n1":1,"k\\n1":2}')).toBe(true);
    expect(hasDuplicateJsonKeys('{"k\\t1":1,"k\\u00091":2}')).toBe(true);
    expect(hasDuplicateJsonKeys('{"\\u005f\\u005fproto\\u005f\\u005f":1,"__proto__":2}')).toBe(true);
  });

  it('R4.3: preserves positive & negative 64-bit unsafe integers and leaves safe boundaries exact', () => {
    const raw =
      '{"max_safe":9007199254740991,"over_max":9007199254740992,"big_pos":9007199254740993,"big_neg":-9007199254740993,"neg_zero":-0,"sci":4.999e3}';
    const check = parseJsonLosslessCheck(raw);
    expect(check.hasDuplicateKeys).toBe(false);
    const parsed = check.parsed as Record<string, unknown>;
    expect(parsed.max_safe).toBe(9007199254740991);
    expect(parsed.over_max).toBe('9007199254740992');
    expect(parsed.big_pos).toBe('9007199254740993');
    expect(parsed.big_neg).toBe('-9007199254740993');
    expect(parsed.sci).toBe(4999);

    const res = applyResponseOps(raw, [{ op: 'rename', from: 'sci', to: 'amount' }]);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.body).toContain('"big_pos":9007199254740993');
      expect(res.body).toContain('"big_neg":-9007199254740993');
      expect(res.body).toContain('"max_safe":9007199254740991');
      expect(res.body).toContain('"amount":4999');
    }
  });

  it('R4.4: handles leading/trailing whitespace, UTF-8 BOM, and deeply nested objects without crashing', () => {
    const withWs = '   \n\t {"data":{"customer_mobile":"+1-555-0198"}}\r\n  ';
    const wsRes = applyResponseOps(withWs, [
      { op: 'unwrap', from: 'data' },
      { op: 'rename', from: 'customer_mobile', to: 'user_phone' },
    ]);
    expect(wsRes.ok).toBe(true);

    // UTF-8 BOM (common in legacy ERP JSON APIs)
    const withBom = '\uFEFF{"a":1}';
    const bomRes = applyResponseOps(withBom, [{ op: 'rename', from: 'a', to: 'b' }]);
    // Standard JSON.parse rejects BOM cleanly with invalid_json rather than throwing uncaught
    expect(bomRes.ok).toBe(false);
    if (!bomRes.ok) {
      expect(bomRes.reason).toBe('invalid_json');
    }

    // 50-level deep object nesting
    let nested = '{"leaf":1}';
    for (let i = 0; i < 50; i++) nested = `{"n":${nested}}`;
    expect(hasDuplicateJsonKeys(nested)).toBe(false);
    const deepRes = applyResponseOps(nested, [{ op: 'pick', keys: ['n'] }]);
    expect(deepRes.ok).toBe(true);
  });

  it('R4.5: handles inherited Object.prototype property names (toString, valueOf, hasOwnProperty) safely', () => {
    const raw = '{"user":"ok","other":"keep"}';
    // Attempting to rename/pick inherited keys must NOT match Object.prototype methods
    expect(applyResponseOps(raw, [{ op: 'rename', from: 'toString', to: 'ts' }]).ok).toBe(false);
    expect(applyResponseOps(raw, [{ op: 'move_path', from: 'valueOf', to: 'vo' }]).ok).toBe(false);
    const picked = applyResponseOps(raw, [{ op: 'pick', keys: ['toString', 'hasOwnProperty', 'user'] }]);
    expect(picked.ok).toBe(true);
    if (picked.ok) {
      expect(JSON.parse(picked.body)).toEqual({ user: 'ok' });
    }
  });
});
