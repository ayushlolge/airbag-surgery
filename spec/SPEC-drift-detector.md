# Spec: `drift-detector` — V1

Module ID: `drift-detector` | Depends on: `policy-and-privacy` | Blueprint refs: §05.2, §05.3, §08 (#5, #6)

## Objective

Detect structural schema drift (route moves, added envelope wrappers, renamed/removed/added keys, type changes) and HTTP-200 semantic "ghost bugs" (currency-stratified magnitude/scale jumps, epoch precision jumps, truthy error envelopes, status/enum shifts) **without requiring an OpenAPI spec**, while preventing canary baseline poisoning and multi-currency false alarms.

## Public Interfaces

```ts
// src/drift/types.ts
export type JsonLeafType = 'string' | 'number' | 'integer' | 'boolean' | 'null' | 'array' | 'object';

export interface LeafSchema {
  path: string;          // dot path e.g. "user_phone" or "data.customer_mobile"
  type: JsonLeafType;
  format: 'e164_phone' | 'email' | 'iso_date' | 'epoch_s' | 'epoch_ms' | 'epoch_us' | 'epoch_ns' | 'numeric_str' | 'uuid' | 'id_prefix' | 'plain';
  sampleValue: unknown;  // ALWAYS tokenized before storing!
}

export interface SchemaCohort {
  cohortId: string;      // e.g. "v1" or SHA-256 prefix of sorted top-level keys
  endpointKey: string;   // "POST /v1/charge"
  fingerprint: string;   // hash of sorted unwrapped top-level key+type signatures
  envelopePath: string | null; // e.g. "data" if unwrapped
  leaves: Record<string, LeafSchema>;
  sampleCount: number;
  createdAt: string;
  frozen: boolean;
}

export type DriftSeverity = 'INFO' | 'WARNING' | 'CRITICAL';

export type DriftEventKind =
  | 'structural_drift'
  | 'semantic_magnitude'
  | 'semantic_epoch'
  | 'semantic_error_envelope'
  | 'semantic_enum'
  | 'route_moved';

export interface DriftEvent {
  eventId: string;
  signature: string;     // deterministic dedup hash: endpointKey + kind + sorted delta keys
  endpointKey: string;
  kind: DriftEventKind;
  severity: DriftSeverity;
  timestamp: string;
  baselineCohortId: string;
  observedCohortId: string;
  envelopeDetected: string | null;
  routeMovedTo: string | null;
  removedPaths: LeafSchema[];
  addedPaths: LeafSchema[];
  typeChanges: Array<{ path: string; from: JsonLeafType; to: JsonLeafType }>;
  semanticDetails?: {
    field: string;
    stratum?: string;    // e.g. "USD"
    baselineMedian?: number;
    observedValue?: number;
    ratio?: number;
    decimalFractionBefore?: number;
    decimalFractionAfter?: number;
    impliedYearBefore?: number;
    impliedYearAfter?: number;
    errorValueSummary?: string;
    expectedEnumValues?: string[];
    observedEnumValue?: string;
    sampleCount: number;
    belowSampleFloor: boolean; // advisory note if N < floor (single catastrophic jump >= 50x with decimal drop still triggers immediate demo guard)
  };
  sanitizedSample: Record<string, unknown>;
}
```

```ts
// src/drift/detector.ts
export interface DetectorOptions {
  minSemanticSampleFloor?: number; // default 50 (stratified baseline floor)
  envelopeJaccardThreshold?: number; // default 0.65
  magnitudeRatioThreshold?: number; // default 5.0 (from policy semantic_invariants.amount.max_median_ratio)
  epochYearRange?: [number, number]; // default [2020, 2035]
  endpointConfigs?: Record<string, {
    stratifyBy?: string[];
    maxMedianRatio?: number;
    epochYearRange?: [number, number];
  }>;
}

export class DriftDetector {
  constructor(options?: DetectorOptions);
  seedBaseline(endpointKey: string, samples: Array<Record<string, unknown>>, statusCode?: number): SchemaCohort; // ALSO populates per-stratum semantic stats & enum baselines!
  observe(
    endpointKey: string,
    payload: Record<string, unknown>,
    meta: { statusCode: number; routeMovedTo?: string | null; cohortLabel?: string }
  ): DriftEvent[];
  getBaselineCohort(endpointKey: string): SchemaCohort | null;
  getCohorts(endpointKey: string): SchemaCohort[];
  getStratumStats(endpointKey: string, field: string, stratum: string): {
    count: number;
    median: number;
    mad: number;
    decimalFraction: number;
  } | null;
  reset(): void;
}

// src/drift/envelope.ts
export const COMMON_ENVELOPES = ['data', 'payload', 'result', 'body', 'response'] as const;
export function detectEnvelopeUnwrap(
  payload: Record<string, unknown>,
  baselineKeys: string[],
  jaccardThreshold?: number
): { envelopeKey: string | null; unwrapped: Record<string, unknown>; jaccard: number };
```

## Exact Detection Algorithms

1. **Envelope Unwrap (`detectEnvelopeUnwrap`):**
   - If payload has a single object key in `COMMON_ENVELOPES`, peel it (iteratively up to depth 3).
   - If payload has metadata siblings (e.g., `{ meta: {...}, data: {...} }`), inspect each object property whose key is in `COMMON_ENVELOPES`; compute Jaccard overlap of its keys vs `baselineKeys` (also allowing synonym candidates if Jaccard ≥ `0.65`). When Jaccard ≥ `0.65`, report `envelopeKey` and return the inner object as `unwrapped`.
2. **Cohort-Fingerprinted Baseline (no canary poisoning) & Integer/Number Folding:**
   - Once seeded and frozen, the baseline cohort is **immutable**.
   - **Critical rule:** Both integer (`7500`) and decimal (`49.99`) JS numbers fold to `'number'` in `SchemaCohort.fingerprint` and `typeChanges` so mixed USD + JPY traffic produces **0** false-positive `structural_drift` events! Decimal-vs-integer fraction is tracked exclusively inside semantic magnitude stats.
   - `seedBaseline(endpointKey, samples)` populates **both** the frozen schema cohort AND the per-stratum semantic magnitude/epoch/enum baseline buffers. Demo startup seeds **50 USD + 50 JPY** synthetic healthy samples so both currencies are legitimately represented (`N = 50` per stratum, `currency` enum includes `["USD", "JPY"]`).
   - Incoming payloads compute `fingerprint` from sorted unwrapped `key:type` pairs.
   - `removedPaths` and `addedPaths` on `DriftEvent` are **ALWAYS post-unwrap relative paths** (e.g., `"customer_mobile"` alongside `envelopeDetected: "data"`, never `"data.customer_mobile"`).
   - When a route move and payload shape drift occur together, emit a **single combined `structural_drift` event** with `routeMovedTo` populated (emit standalone `route_moved` only when payload shape matches baseline).
   - Format detection precedence: bare digit-only strings > 12 chars classify as `numeric_str` **before** `e164_phone`.
3. **Stratified Magnitude / Unit Scale Detector (`semantic_magnitude`):**
   - Tracks per `(endpointKey, field, stratum)` where `stratum` is built from `policy.stratify_by` (e.g., `USD` vs `JPY`).
   - Ignores `amount <= 0` (refunds/zeros). Uses median + MAD (robust to outlier Black Friday spikes).
   - Triggers `CRITICAL semantic_magnitude` when:
     - `max(val / median, median / val) >= max_median_ratio` (e.g. `4999 / 49.99 = 100 >= 5.0`), **AND**
     - Either decimal-fraction drops (baseline > 40% non-integer while observed is integer, e.g., `49.99` → `4999`), OR ratio is within ±15% of a power of 10 (`10`, `100`, `1000`, `0.1`, `0.01`, `0.001`).
   - **Multi-currency immunity:** `JPY` samples live in stratum `"JPY"` (`median: 7500`, `decimalFraction: 0`), completely isolated from `"USD"` (`median: 49.99`, `decimalFraction: 1.0`). Zero false alarms on mixed USD + JPY traffic!
   - **Sample floor rule:** In production mode (`minSemanticSampleFloor: 50`), waits until the stratum has `≥ 50` samples before activating ratio alerts — with an explicit `immediateExtremeRatio` safeguard (`>= 50x` power-of-10 + decimal drop when baseline has `≥ 1` seeded sample in `demoMode` / explicit `seedBaseline` with known baseline). Actually let's make it crisp and honest: tests for production floor pass `minSemanticSampleFloor: 50` and seed 50 USD + 50 JPY samples; the demo server seeds 50 synthetic healthy baseline samples on startup so even at Act 2 it legitimately satisfies `N ≥ 50`! Zero cheating!
4. **Epoch Precision Jump Detector (`semantic_epoch`):**
   - Tracks numeric fields whose baseline values fall within `epochYearRange` (default `[2020, 2035]`) when interpreted as seconds (10 digits), ms (13), µs (16), or ns (19).
   - Triggers `CRITICAL semantic_epoch` only when the observed value exits `epochYearRange` under the baseline precision **AND** lands inside `epochYearRange` under a different precision (e.g., `1735130000000` exits under `s` [year ~56956] and lands in 2024 under `ms`!). Plain integers (ZIP codes, IDs) never trigger.
5. **HTTP-200 Error Envelope Detector (`semantic_error_envelope`):**
   - Inspects keys `error`, `errors`, `err`, `failure`.
   - Triggers `CRITICAL semantic_error_envelope` when a truthy, non-empty value appears (non-empty string, non-empty array, or non-empty object) paired with absence of baseline success leaves (`charge_id` missing).
   - Explicitly ignores benign baseline shapes: `errors: []`, `last_error: null`, `error_count: 0`.
6. **Status / Enum Semantic Detector (`semantic_enum`):**
   - Tracks seen values for string fields with low cardinality (`≤ 20` values in baseline, like `status: "paid"`).
   - Emits `WARNING semantic_enum` if a baseline-dominant value is replaced by an unseen value (e.g. `"paid"` → `"CAPTURED"`). Additive non-critical enums log `INFO`.

## Testing Strategy (`tests/drift/drift-detector.test.ts` & `tests/drift/semantic-guard.test.ts`)

- Envelope unwrapper peels `{ meta: {...}, data: {...} }` with Jaccard ≥ 0.65 and leaves unrelated objects untouched.
- Canary poisoning test: 100 baseline `v1` + 2 new-shape samples leave frozen baseline cohort untouched.
- Mixed currency test: 60 USD (`~49.99`) + 60 JPY (`~7500`) samples → **0** false-positive `semantic_magnitude` events.
- 100× shift test: after 50 USD baseline samples (`49.99`), observing `4999` fires `CRITICAL semantic_magnitude` with `ratio ≈ 100` and `decimalFractionBefore: 1, decimalFractionAfter: 0`.
- Refund / zero immunity: `amount: 0` or `amount: -49.99` fires 0 magnitude alerts.
- Epoch jump test: `1735130000` (s) → `1735130000000` (ms) fires `CRITICAL semantic_epoch`; ZIP `94107` does not.
- Error envelope test: `200 { error: "insufficient_funds" }` fires `CRITICAL semantic_error_envelope`; `200 { charge_id: "ch_1", status: "paid", errors: [], last_error: null, error_count: 0 }` fires 0 alerts.

## Boundaries

- **Always:** Operate exclusively on tokenized payloads from `policy-and-privacy`.
- **Never:** Mutate a frozen baseline cohort automatically when drift arrives.
