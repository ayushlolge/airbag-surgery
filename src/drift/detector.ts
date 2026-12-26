import { createHash } from 'node:crypto';
import { COMMON_ENVELOPES, detectEnvelopeUnwrap } from './envelope.js';
import type {
  DriftEvent,
  JsonLeafType,
  LeafFormat,
  LeafSchema,
  SchemaCohort,
} from './types.js';

export interface EndpointDetectorConfig {
  stratifyBy?: string[];
  maxMedianRatio?: number;
  epochYearRange?: [number, number];
}

export interface DetectorOptions {
  minSemanticSampleFloor?: number;
  envelopeJaccardThreshold?: number;
  magnitudeRatioThreshold?: number;
  epochYearRange?: [number, number];
  maxLeafDepth?: number;
  endpointConfigs?: Record<string, EndpointDetectorConfig>;
}

type EpochUnit = 'epoch_s' | 'epoch_ms' | 'epoch_us' | 'epoch_ns';

interface NumericSeries {
  values: number[];
  nonIntegerCount: number;
}

const MAX_NUMERIC_SERIES_SAMPLES = 500;
const DEFAULT_MAX_LEAF_DEPTH = 6;
const MAX_ARRAY_OBJECT_SAMPLES = 3;
const MAX_EXTRACTED_LEAVES = 256;
const ERROR_KEYS = ['error', 'errors', 'err', 'failure'] as const;
const ERROR_STATUS_RE = /^(error|err|failed|failure|declined|rejected|denied|fault|exception|invalid)$/i;
const MONEY_OR_AMOUNT_KEY_RE = /(?:^|_)(amount|price|cost|total|fee|tax|balance|subtotal|discount|payout|charge|refund|sum)(?:$|_)/i;
const DIGIT_EPOCH_STR_RE = /^\d{15,20}$/;
const PHONE_FORMAT_RE = /^\+?[\d(][\d\-\s()]{6,}\d$/;
const EMAIL_FORMAT_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}:\d{2}(\.\d+)?Z?)?$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ID_PREFIX_RE = /^[a-z]{2,6}_[A-Za-z0-9]{4,}$/;
const DIGITS_ONLY_RE = /^\d+$/;

function inferLeafType(value: unknown): JsonLeafType {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  // Collapse integer and decimal numbers into 'number' so USD/JPY never trigger false structural drift.
  if (typeof value === 'number') return 'number';
  if (typeof value === 'boolean') return 'boolean';
  if (typeof value === 'object') return 'object';
  return 'string';
}

function detectEpochUnit(num: number, range: [number, number]): { unit: EpochUnit; year: number } | null {
  if (!Number.isFinite(num) || num <= 0) return null;
  const divisors: Array<[EpochUnit, number]> = [
    ['epoch_s', 1],
    ['epoch_ms', 1e3],
    ['epoch_us', 1e6],
    ['epoch_ns', 1e9],
  ];
  for (const [unit, div] of divisors) {
    const seconds = num / div;
    // Rough digit plausibility guard before Date construction
    if (seconds < 1e8 || seconds > 4.2e9) continue;
    const year = new Date(seconds * 1000).getUTCFullYear();
    if (year >= range[0] && year <= range[1]) {
      return { unit, year };
    }
  }
  return null;
}

function inferFormat(value: unknown, epochYearRange: [number, number]): LeafFormat {
  if (typeof value === 'string') {
    if (EMAIL_FORMAT_RE.test(value)) return 'email';
    if (UUID_RE.test(value)) return 'uuid';
    if (ISO_DATE_RE.test(value)) return 'iso_date';
    // numeric_str takes precedence over e164_phone for bare digit strings > 12 chars (e.g. ledger_seq).
    if (DIGITS_ONLY_RE.test(value) && value.length > 12) return 'numeric_str';
    if (PHONE_FORMAT_RE.test(value)) {
      const digits = value.replace(/\D/g, '');
      if (digits.length >= 7 && digits.length <= 15) return 'e164_phone';
    }
    if (ID_PREFIX_RE.test(value)) return 'id_prefix';
    return 'plain';
  }
  if (typeof value === 'number') {
    const epoch = detectEpochUnit(value, epochYearRange);
    if (epoch) return epoch.unit;
  }
  return 'plain';
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function extractLeaves(
  obj: Record<string, unknown>,
  epochYearRange: [number, number],
  prefix = '',
  depth = 0,
  out: Record<string, LeafSchema> = {},
  maxDepth = DEFAULT_MAX_LEAF_DEPTH
): Record<string, LeafSchema> {
  for (const [key, val] of Object.entries(obj)) {
    if (Object.keys(out).length >= MAX_EXTRACTED_LEAVES) break;
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    const fullPath = prefix ? `${prefix}.${key}` : key;
    if (isPlainObject(val) && depth < maxDepth) {
      const childKeys = Object.keys(val).filter(
        (k) => k !== '__proto__' && k !== 'constructor' && k !== 'prototype'
      );
      if (childKeys.length > 0) {
        extractLeaves(val, epochYearRange, fullPath, depth + 1, out, maxDepth);
        continue;
      }
    }
    Object.defineProperty(out, fullPath, {
      value: {
        path: fullPath,
        type: inferLeafType(val),
        format: inferFormat(val, epochYearRange),
        sampleValue: val,
      },
      enumerable: true,
      configurable: true,
      writable: true,
    });
    // Also sample object elements inside arrays (e.g. Stripe/Shopify `items[].pricing.unit_amount`)
    // while keeping the parent array leaf intact for backward compatibility.
    if (Array.isArray(val) && depth < maxDepth && val.length > 0) {
      const sampleObjs = val.slice(0, MAX_ARRAY_OBJECT_SAMPLES).filter(isPlainObject);
      for (const el of sampleObjs) {
        extractLeaves(el, epochYearRange, `${fullPath}[]`, depth + 1, out, maxDepth);
      }
    }
  }
  return out;
}

function computeFingerprint(leaves: Record<string, LeafSchema>): string {
  const sig = Object.keys(leaves)
    .sort()
    .map((k) => `${k}:${leaves[k]!.type}`)
    .join('|');
  return createHash('sha256').update(sig).digest('hex').slice(0, 12);
}

function computeMedian(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0 ? (sorted[mid - 1]! + sorted[mid]!) / 2 : sorted[mid]!;
}

function computeMad(values: number[], median: number): number {
  if (values.length === 0) return 0;
  const absDevs = values.map((v) => Math.abs(v - median));
  return computeMedian(absDevs);
}

function isNearPowerOf10(ratio: number, tolerance = 0.05): boolean {
  const log = Math.log10(ratio);
  const nearest = Math.round(log);
  if (nearest === 0) return false;
  const target = 10 ** nearest;
  return Math.abs(ratio - target) / target <= tolerance;
}

const NON_MAGNITUDE_KEY_RE = /^(id|seq|code|num|number|zip|zip_code|postal|postal_code|port|year|month|day|age)$|(_id|_seq|_code|_num|_number|_zip)$/i;

function isTruthyErrorValue(val: unknown): boolean {
  if (val === null || val === undefined || val === false || val === 0 || val === '') return false;
  if (Array.isArray(val)) return val.length > 0;
  if (typeof val === 'object') return Object.keys(val).length > 0;
  return true;
}

function makeEventId(prefix: string, seq: number): string {
  return `${prefix}_${seq}_${Date.now().toString(36)}`;
}

function makeSignature(endpointKey: string, kind: string, detailKeys: string[]): string {
  const raw = `${endpointKey}|${kind}|${[...detailKeys].sort().join(',')}`;
  return createHash('sha256').update(raw).digest('hex').slice(0, 12);
}

function readDotOrFlatValue(obj: Record<string, unknown>, path: string): unknown {
  if (Object.hasOwn(obj, path)) return obj[path];
  if (!path.includes('.')) return undefined;
  let cur: unknown = obj;
  for (const seg of path.split('.')) {
    if (cur === null || typeof cur !== 'object' || Array.isArray(cur) || !Object.hasOwn(cur, seg)) {
      return undefined;
    }
    cur = (cur as Record<string, unknown>)[seg];
  }
  return cur;
}

function collectFlatLeafEntries(
  obj: Record<string, unknown>,
  prefix = '',
  depth = 0,
  out: Array<[string, unknown]> = [],
  maxDepth = DEFAULT_MAX_LEAF_DEPTH
): Array<[string, unknown]> {
  for (const [k, v] of Object.entries(obj)) {
    if (out.length >= MAX_EXTRACTED_LEAVES) break;
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    const fullPath = prefix ? `${prefix}.${k}` : k;
    if (isPlainObject(v) && depth < maxDepth) {
      const childKeys = Object.keys(v).filter(
        (ck) => ck !== '__proto__' && ck !== 'constructor' && ck !== 'prototype'
      );
      if (childKeys.length > 0) {
        collectFlatLeafEntries(v, fullPath, depth + 1, out, maxDepth);
        continue;
      }
    }
    if (Array.isArray(v) && depth < maxDepth && v.length > 0) {
      const sampleObjs = v.slice(0, MAX_ARRAY_OBJECT_SAMPLES).filter(isPlainObject);
      for (const el of sampleObjs) {
        collectFlatLeafEntries(el, `${fullPath}[]`, depth + 1, out, maxDepth);
      }
      if (sampleObjs.length > 0) continue;
    }
    out.push([fullPath, v]);
  }
  return out;
}

export class DriftDetector {
  private readonly minSemanticSampleFloor: number;
  private readonly envelopeJaccardThreshold: number;
  private readonly defaultMagnitudeRatio: number;
  private readonly defaultEpochYearRange: [number, number];
  private readonly maxLeafDepth: number;
  private readonly endpointConfigs: Record<string, EndpointDetectorConfig>;

  private readonly baselines = new Map<string, SchemaCohort>();
  private readonly cohorts = new Map<string, Map<string, SchemaCohort>>();
  private readonly numericStats = new Map<string, NumericSeries>();
  private readonly epochBaselines = new Map<string, Map<string, EpochUnit>>();
  private readonly enumBaselines = new Map<string, Map<string, Set<string>>>();
  private eventSeq = 0;

  constructor(options: DetectorOptions = {}) {
    this.minSemanticSampleFloor = options.minSemanticSampleFloor ?? 50;
    this.envelopeJaccardThreshold = options.envelopeJaccardThreshold ?? 0.65;
    this.defaultMagnitudeRatio = options.magnitudeRatioThreshold ?? 5.0;
    this.defaultEpochYearRange = options.epochYearRange ?? [2020, 2035];
    this.maxLeafDepth = Math.max(1, Math.min(12, options.maxLeafDepth ?? DEFAULT_MAX_LEAF_DEPTH));
    this.endpointConfigs = options.endpointConfigs ?? {};
  }

  private getConfig(endpointKey: string): {
    stratifyBy: string[];
    maxMedianRatio: number;
    epochYearRange: [number, number];
  } {
    const cfg = this.endpointConfigs[endpointKey];
    return {
      stratifyBy: cfg?.stratifyBy ?? [],
      maxMedianRatio: cfg?.maxMedianRatio ?? this.defaultMagnitudeRatio,
      epochYearRange: cfg?.epochYearRange ?? this.defaultEpochYearRange,
    };
  }

  private buildStratum(endpointKey: string, obj: Record<string, unknown>): string {
    const { stratifyBy } = this.getConfig(endpointKey);
    if (stratifyBy.length === 0) return 'default';
    if (stratifyBy.length === 1) {
      return String(readDotOrFlatValue(obj, stratifyBy[0]!) ?? 'unknown');
    }
    return stratifyBy
      .map((k) => encodeURIComponent(String(readDotOrFlatValue(obj, k) ?? 'unknown')))
      .join(':');
  }

  private recordBaselineSample(endpointKey: string, obj: Record<string, unknown>): void {
    const cfg = this.getConfig(endpointKey);
    const stratum = this.buildStratum(endpointKey, obj);

    let epEpochs = this.epochBaselines.get(endpointKey);
    if (!epEpochs) {
      epEpochs = new Map();
      this.epochBaselines.set(endpointKey, epEpochs);
    }

    let epEnums = this.enumBaselines.get(endpointKey);
    if (!epEnums) {
      epEnums = new Map();
      this.enumBaselines.set(endpointKey, epEnums);
    }

    for (const [key, val] of collectFlatLeafEntries(obj, '', 0, [], this.maxLeafDepth)) {
      const leafKey = key.includes('.') ? key.slice(key.lastIndexOf('.') + 1) : key;
      if (typeof val === 'number' && Number.isFinite(val)) {
        // Epoch baseline tracking: skip money/amount keys so B2B invoice amounts never suppress magnitude checks.
        if (!MONEY_OR_AMOUNT_KEY_RE.test(leafKey)) {
          const epoch = detectEpochUnit(val, cfg.epochYearRange);
          if (epoch && !epEpochs.has(key)) {
            epEpochs.set(key, epoch.unit);
          }
        }

        // Magnitude tracking (skip only 0; track Math.abs so refund scale shifts are caught)
        if (val !== 0) {
          const absVal = Math.abs(val);
          const statKey = `${endpointKey}|${key}|${stratum}`;
          let series = this.numericStats.get(statKey);
          if (!series) {
            series = { values: [], nonIntegerCount: 0 };
            this.numericStats.set(statKey, series);
          }
          series.values.push(absVal);
          if (!Number.isInteger(absVal)) series.nonIntegerCount++;
          // Bounded sliding window so long-running processes never leak memory.
          if (series.values.length > MAX_NUMERIC_SERIES_SAMPLES) {
            const dropped = series.values.shift()!;
            if (!Number.isInteger(dropped) && series.nonIntegerCount > 0) {
              series.nonIntegerCount--;
            }
          }
        }
      } else if (typeof val === 'string' && val.length > 0 && val.length <= 40) {
        let seen = epEnums.get(key);
        if (!seen) {
          seen = new Set();
          epEnums.set(key, seen);
        }
        if (seen.size <= 20) {
          seen.add(val);
        }
      }
    }
  }

  seedBaseline(
    endpointKey: string,
    samples: Array<Record<string, unknown>>,
    _statusCode = 200
  ): SchemaCohort {
    if (samples.length === 0) {
      throw new Error(`seedBaseline requires at least 1 sample for ${endpointKey}`);
    }
    const cfg = this.getConfig(endpointKey);
    // Merge leaf schemas across all baseline samples so a null optional field in samples[0] never poisons the frozen schema.
    const leaves = extractLeaves(samples[0]!, cfg.epochYearRange, '', 0, {}, this.maxLeafDepth);
    for (let i = 1; i < samples.length; i++) {
      const sampleLeaves = extractLeaves(samples[i]!, cfg.epochYearRange, '', 0, {}, this.maxLeafDepth);
      for (const [path, leaf] of Object.entries(sampleLeaves)) {
        if (!Object.hasOwn(leaves, path)) {
          Object.defineProperty(leaves, path, { value: leaf, enumerable: true, configurable: true, writable: true });
        } else if (leaves[path]!.type === 'null' && leaf.type !== 'null') {
          leaves[path] = leaf;
        }
      }
    }
    const fingerprint = computeFingerprint(leaves);

    const cohort: SchemaCohort = {
      cohortId: 'v1',
      endpointKey,
      fingerprint,
      envelopePath: null,
      leaves,
      sampleCount: samples.length,
      createdAt: new Date().toISOString(),
      frozen: true,
    };

    this.baselines.set(endpointKey, cohort);
    const epCohorts = new Map<string, SchemaCohort>();
    epCohorts.set(fingerprint, cohort);
    this.cohorts.set(endpointKey, epCohorts);

    for (const s of samples) {
      this.recordBaselineSample(endpointKey, s);
    }

    return cohort;
  }

  observe(
    endpointKey: string,
    payload: Record<string, unknown>,
    meta: { statusCode: number; routeMovedTo?: string | null; cohortLabel?: string }
  ): DriftEvent[] {
    const baseline = this.baselines.get(endpointKey);
    if (!baseline) {
      this.seedBaseline(endpointKey, [payload], meta.statusCode);
      return [];
    }

    const events: DriftEvent[] = [];
    const cfg = this.getConfig(endpointKey);
    const now = new Date().toISOString();
    const baselineKeys = Object.keys(baseline.leaves);

    // 1. HTTP-200 truthy error envelope detection (check raw payload AND common envelope wrappers!)
    const successAnchorKeys = baselineKeys.filter(
      (k) => !(ERROR_KEYS as readonly string[]).includes(k) && (k.endsWith('_id') || k === 'status' || k === 'amount')
    );
    // Check root payload plus up to 2 levels of COMMON_ENVELOPES wrappers (e.g. { data: { payload: { error } } })
    const errorCandidates: Array<{ obj: Record<string, unknown>; envKey: string | null }> = [
      { obj: payload, envKey: null },
    ];
    for (const envKey of COMMON_ENVELOPES) {
      const inner = payload[envKey];
      if (inner !== null && typeof inner === 'object' && !Array.isArray(inner)) {
        const innerObj = inner as Record<string, unknown>;
        errorCandidates.push({ obj: innerObj, envKey });
        for (const subKey of COMMON_ENVELOPES) {
          const sub = innerObj[subKey];
          if (sub !== null && typeof sub === 'object' && !Array.isArray(sub)) {
            errorCandidates.push({ obj: sub as Record<string, unknown>, envKey: `${envKey}.${subKey}` });
          }
        }
      }
    }
    if (meta.statusCode >= 200 && meta.statusCode < 300) {
      for (const candidate of errorCandidates) {
        const hasSuccessAnchor = successAnchorKeys.some((k) => {
          const val = readDotOrFlatValue(candidate.obj, k);
          if (val === undefined || val === null || val === '' || val === false) return false;
          if (k === 'status' && typeof val === 'string' && ERROR_STATUS_RE.test(val.trim())) return false;
          if (k === 'amount' && val === 0) return false;
          return true;
        });
        if (hasSuccessAnchor) continue;
        for (const errKey of ERROR_KEYS) {
          if (Object.hasOwn(candidate.obj, errKey) && isTruthyErrorValue(candidate.obj[errKey])) {
            const errVal = candidate.obj[errKey];
            this.eventSeq++;
            events.push({
              eventId: makeEventId('evt_err', this.eventSeq),
              signature: makeSignature(endpointKey, 'semantic_error_envelope', [errKey]),
              endpointKey,
              kind: 'semantic_error_envelope',
              severity: 'CRITICAL',
              timestamp: now,
              baselineCohortId: baseline.cohortId,
              observedCohortId: 'error_200',
              envelopeDetected: candidate.envKey,
              routeMovedTo: meta.routeMovedTo ?? null,
              removedPaths: [],
              addedPaths: [],
              typeChanges: [],
              semanticDetails: {
                field: candidate.envKey ? `${candidate.envKey}.${errKey}` : errKey,
                errorValueSummary: typeof errVal === 'string'
                  ? errVal.slice(0, 80)
                  : `non-empty ${Array.isArray(errVal) ? 'array' : typeof errVal}`,
                sampleCount: baseline.sampleCount,
                belowSampleFloor: false,
              },
              sanitizedSample: payload,
            });
            return events; // Error envelope completely replaces normal schema — stop further diff noise.
          }
        }
      }
    }

    // 2. Envelope unwrap (post-unwrap relative paths for structural comparison)
    const { envelopeKey, envelopePath, unwrapped } = detectEnvelopeUnwrap(
      payload,
      baselineKeys,
      this.envelopeJaccardThreshold
    );
    const envelopeChain = envelopePath.length > 0 ? envelopePath : undefined;
    const observedLeaves = extractLeaves(unwrapped, cfg.epochYearRange, '', 0, {}, this.maxLeafDepth);
    const observedFingerprint = computeFingerprint(observedLeaves);

    // Register candidate cohort WITHOUT mutating frozen baseline
    let epCohorts = this.cohorts.get(endpointKey);
    if (!epCohorts) {
      epCohorts = new Map();
      this.cohorts.set(endpointKey, epCohorts);
    }
    let observedCohort = epCohorts.get(observedFingerprint);
    if (!observedCohort) {
      observedCohort = {
        cohortId: meta.cohortLabel ?? `cand_${observedFingerprint.slice(0, 6)}`,
        endpointKey,
        fingerprint: observedFingerprint,
        envelopePath: envelopeKey,
        leaves: observedLeaves,
        sampleCount: 1,
        createdAt: now,
        frozen: false,
      };
      epCohorts.set(observedFingerprint, observedCohort);
    } else {
      observedCohort.sampleCount++;
    }

    // 3. Structural diff (single combined event when route move + shape drift occur together)
    const removedPaths: LeafSchema[] = [];
    const addedPaths: LeafSchema[] = [];
    const typeChanges: Array<{ path: string; from: JsonLeafType; to: JsonLeafType }> = [];

    for (const key of baselineKeys) {
      if (!Object.hasOwn(observedLeaves, key)) {
        removedPaths.push(baseline.leaves[key]!);
      } else if (baseline.leaves[key]!.type !== observedLeaves[key]!.type) {
        typeChanges.push({
          path: key,
          from: baseline.leaves[key]!.type,
          to: observedLeaves[key]!.type,
        });
      }
    }
    for (const key of Object.keys(observedLeaves)) {
      if (!Object.hasOwn(baseline.leaves, key)) {
        addedPaths.push(observedLeaves[key]!);
      }
    }

    const hasShapeDrift =
      removedPaths.length > 0 || addedPaths.length > 0 || typeChanges.length > 0 || envelopeKey !== null;

    if (hasShapeDrift) {
      this.eventSeq++;
      const deltaKeys = [
        ...(envelopeKey ? [`unwrap:${envelopeKey}`] : []),
        ...removedPaths.map((r) => `-${r.path}`),
        ...addedPaths.map((a) => `+${a.path}`),
        ...typeChanges.map((t) => `~${t.path}`),
        ...(meta.routeMovedTo ? [`route:${meta.routeMovedTo}`] : []),
      ];
      events.push({
        eventId: makeEventId('evt_str', this.eventSeq),
        signature: makeSignature(endpointKey, 'structural_drift', deltaKeys),
        endpointKey,
        kind: 'structural_drift',
        severity: 'WARNING',
        timestamp: now,
        baselineCohortId: baseline.cohortId,
        observedCohortId: observedCohort.cohortId,
        envelopeDetected: envelopeKey,
        envelopeChain,
        routeMovedTo: meta.routeMovedTo ?? null,
        removedPaths,
        addedPaths,
        typeChanges,
        sanitizedSample: payload,
      });
    } else if (meta.routeMovedTo) {
      this.eventSeq++;
      events.push({
        eventId: makeEventId('evt_rte', this.eventSeq),
        signature: makeSignature(endpointKey, 'route_moved', [meta.routeMovedTo]),
        endpointKey,
        kind: 'route_moved',
        severity: 'WARNING',
        timestamp: now,
        baselineCohortId: baseline.cohortId,
        observedCohortId: observedCohort.cohortId,
        envelopeDetected: null,
        routeMovedTo: meta.routeMovedTo,
        removedPaths: [],
        addedPaths: [],
        typeChanges: [],
        sanitizedSample: payload,
      });
    }

    // 4. Stratified Semantic Value Drift Guards (ALWAYS inspect unwrapped body!)
    const stratum = this.buildStratum(endpointKey, unwrapped);
    const epEpochs = this.epochBaselines.get(endpointKey);
    const epEnums = this.enumBaselines.get(endpointKey);

    const epochDriftedKeys = new Set<string>();
    for (const [key, val] of collectFlatLeafEntries(unwrapped, '', 0, [], this.maxLeafDepth)) {
      const leafKey = key.includes('.') ? key.slice(key.lastIndexOf('.') + 1) : key;
      if (typeof val === 'number' && Number.isFinite(val)) {
        // 4a. Epoch precision jump
        const baseEpochUnit = epEpochs?.get(key);
        if (baseEpochUnit) {
          const observedEpoch = detectEpochUnit(val, cfg.epochYearRange);
          const baseDiv =
            baseEpochUnit === 'epoch_s' ? 1
              : baseEpochUnit === 'epoch_ms' ? 1e3
                : baseEpochUnit === 'epoch_us' ? 1e6
                  : 1e9;
          const impliedYearUnderBase = new Date((val / baseDiv) * 1000).getUTCFullYear();
          // Critical: microsecond (16d) and nanosecond (19d) timestamps overflow JS Date (±8.64e15 ms),
          // making getUTCFullYear() return NaN — treat non-finite years as definitively exitedEra!
          const exitedEra =
            !Number.isFinite(impliedYearUnderBase) ||
            impliedYearUnderBase < cfg.epochYearRange[0] ||
            impliedYearUnderBase > cfg.epochYearRange[1];

          if (exitedEra && observedEpoch && observedEpoch.unit !== baseEpochUnit) {
            epochDriftedKeys.add(key);
            this.eventSeq++;
            events.push({
              eventId: makeEventId('evt_ep', this.eventSeq),
              signature: makeSignature(endpointKey, 'semantic_epoch', [key, baseEpochUnit, observedEpoch.unit]),
              endpointKey,
              kind: 'semantic_epoch',
              severity: 'CRITICAL',
              timestamp: now,
              baselineCohortId: baseline.cohortId,
              observedCohortId: observedCohort.cohortId,
              envelopeDetected: envelopeKey,
              routeMovedTo: meta.routeMovedTo ?? null,
              removedPaths: [],
              addedPaths: [],
              typeChanges: [],
              semanticDetails: {
                field: key,
                observedValue: val,
                impliedYearBefore: Number.isFinite(impliedYearUnderBase) ? impliedYearUnderBase : undefined,
                impliedYearAfter: observedEpoch.year,
                sampleCount: baseline.sampleCount,
                belowSampleFloor: false,
              },
              sanitizedSample: payload,
            });
          }
        }

        // 4b. Stratified Magnitude / Unit Scale shift (track |val|, skip only 0, categorical codes & epoch-jumped keys!)
        if (val !== 0 && !NON_MAGNITUDE_KEY_RE.test(leafKey) && !epochDriftedKeys.has(key) && !epEpochs?.has(key)) {
          const absVal = Math.abs(val);
          const statKey = `${endpointKey}|${key}|${stratum}`;
          const series = this.numericStats.get(statKey);
          if (series && series.values.length > 0) {
            const belowFloor = series.values.length < this.minSemanticSampleFloor;
            const median = computeMedian(series.values);
            if (median > 0) {
              const ratio = Math.max(absVal / median, median / absVal);
              const decBefore = series.nonIntegerCount / series.values.length;
              const decAfter = Number.isInteger(absVal) ? 0 : 1;
              const decimalDrop = decBefore > 0.4 && decAfter === 0;
              // Require either a decimal-to-integer drop (e.g. 49.99 -> 4999) OR a tight +/-5% power-of-10 match.
              const isScaleJump = ratio >= cfg.maxMedianRatio && (decimalDrop || isNearPowerOf10(ratio, 0.05));

              if (isScaleJump && !belowFloor) {
                this.eventSeq++;
                events.push({
                  eventId: makeEventId('evt_mag', this.eventSeq),
                  signature: makeSignature(endpointKey, 'semantic_magnitude', [key, stratum]),
                  endpointKey,
                  kind: 'semantic_magnitude',
                  severity: 'CRITICAL',
                  timestamp: now,
                  baselineCohortId: baseline.cohortId,
                  observedCohortId: observedCohort.cohortId,
                  envelopeDetected: envelopeKey,
                  envelopeChain,
                  routeMovedTo: meta.routeMovedTo ?? null,
                  removedPaths: [],
                  addedPaths: [],
                  typeChanges: [],
                  semanticDetails: {
                    field: key,
                    stratum,
                    baselineMedian: median,
                    observedValue: val,
                    ratio: Number(ratio.toFixed(2)),
                    decimalFractionBefore: Number(decBefore.toFixed(2)),
                    decimalFractionAfter: decAfter,
                    sampleCount: series.values.length,
                    belowSampleFloor: false,
                  },
                  sanitizedSample: payload,
                });
              }
            }
          }
        }
      } else if (typeof val === 'string' && epEpochs?.has(key) && DIGIT_EPOCH_STR_RE.test(val)) {
        // Detect JSON-stringified unsafe-int nanosecond epochs (e.g. 19-digit created_at) as CRITICAL semantic_epoch!
        const baseEpochUnit = epEpochs.get(key)!;
        const numericEpoch = Number(val);
        const observedEpoch = detectEpochUnit(numericEpoch, cfg.epochYearRange);
        const baseDiv =
          baseEpochUnit === 'epoch_s' ? 1
            : baseEpochUnit === 'epoch_ms' ? 1e3
              : baseEpochUnit === 'epoch_us' ? 1e6
                : 1e9;
        const impliedYearUnderBase = new Date((numericEpoch / baseDiv) * 1000).getUTCFullYear();
        const exitedEra =
          !Number.isFinite(impliedYearUnderBase) ||
          impliedYearUnderBase < cfg.epochYearRange[0] ||
          impliedYearUnderBase > cfg.epochYearRange[1];
        if (exitedEra && observedEpoch && observedEpoch.unit !== baseEpochUnit) {
          epochDriftedKeys.add(key);
          this.eventSeq++;
          events.push({
            eventId: makeEventId('evt_ep', this.eventSeq),
            signature: makeSignature(endpointKey, 'semantic_epoch', [key, baseEpochUnit, observedEpoch.unit]),
            endpointKey,
            kind: 'semantic_epoch',
            severity: 'CRITICAL',
            timestamp: now,
            baselineCohortId: baseline.cohortId,
            observedCohortId: observedCohort.cohortId,
            envelopeDetected: envelopeKey,
            envelopeChain,
            routeMovedTo: meta.routeMovedTo ?? null,
            removedPaths: [],
            addedPaths: [],
            typeChanges: [],
            semanticDetails: {
              field: key,
              observedValue: numericEpoch,
              impliedYearBefore: Number.isFinite(impliedYearUnderBase) ? impliedYearUnderBase : undefined,
              impliedYearAfter: observedEpoch.year,
              sampleCount: baseline.sampleCount,
              belowSampleFloor: false,
            },
            sanitizedSample: payload,
          });
        }
      } else if (typeof val === 'string' && epEnums?.has(key)) {
        // 4c. Low-cardinality status/enum disappearance check
        const seen = epEnums.get(key)!;
        const isCriticalEnumKey = leafKey === 'status' || leafKey === 'state' || leafKey === 'currency';
        if (isCriticalEnumKey && seen.size > 0 && seen.size <= 10 && !seen.has(val)) {
          this.eventSeq++;
          events.push({
            eventId: makeEventId('evt_enm', this.eventSeq),
            signature: makeSignature(endpointKey, 'semantic_enum', [key, val]),
            endpointKey,
            kind: 'semantic_enum',
            severity: 'WARNING',
            timestamp: now,
            baselineCohortId: baseline.cohortId,
            observedCohortId: observedCohort.cohortId,
            envelopeDetected: envelopeKey,
            routeMovedTo: meta.routeMovedTo ?? null,
            removedPaths: [],
            addedPaths: [],
            typeChanges: [],
            semanticDetails: {
              field: key,
              expectedEnumValues: [...seen],
              observedEnumValue: val,
              sampleCount: baseline.sampleCount,
              belowSampleFloor: false,
            },
            sanitizedSample: payload,
          });
        }
      }
    }

    return events;
  }

  getBaselineCohort(endpointKey: string): SchemaCohort | null {
    return this.baselines.get(endpointKey) ?? null;
  }

  getCohorts(endpointKey: string): SchemaCohort[] {
    const map = this.cohorts.get(endpointKey);
    return map ? [...map.values()] : [];
  }

  getStratumStats(
    endpointKey: string,
    field: string,
    stratum: string
  ): { count: number; median: number; mad: number; decimalFraction: number } | null {
    const series = this.numericStats.get(`${endpointKey}|${field}|${stratum}`);
    if (!series || series.values.length === 0) return null;
    const median = computeMedian(series.values);
    return {
      count: series.values.length,
      median,
      mad: computeMad(series.values, median),
      decimalFraction: series.nonIntegerCount / series.values.length,
    };
  }

  exportState(): {
    baselines: SchemaCohort[];
    numericStats: Array<{ key: string; values: number[]; nonIntegerCount: number }>;
    epochBaselines: Array<{ endpoint: string; entries: Array<[string, EpochUnit]> }>;
    enumBaselines: Array<{ endpoint: string; entries: Array<[string, string[]]> }>;
  } {
    return {
      baselines: [...this.baselines.values()],
      numericStats: [...this.numericStats.entries()].map(([key, series]) => ({
        key,
        values: [...series.values],
        nonIntegerCount: series.nonIntegerCount,
      })),
      epochBaselines: [...this.epochBaselines.entries()].map(([endpoint, map]) => ({
        endpoint,
        entries: [...map.entries()],
      })),
      enumBaselines: [...this.enumBaselines.entries()].map(([endpoint, map]) => ({
        endpoint,
        entries: [...map.entries()].map(([field, set]) => [field, [...set]]),
      })),
    };
  }

  hydrateState(state: {
    baselines: SchemaCohort[];
    numericStats: Array<{ key: string; values: number[]; nonIntegerCount: number }>;
    epochBaselines: Array<{ endpoint: string; entries: Array<[string, EpochUnit]> }>;
    enumBaselines: Array<{ endpoint: string; entries: Array<[string, string[]]> }>;
  }): void {
    if (
      !state ||
      !Array.isArray(state.baselines) ||
      !Array.isArray(state.numericStats) ||
      !Array.isArray(state.epochBaselines) ||
      !Array.isArray(state.enumBaselines)
    ) {
      return;
    }

    // Build validated Maps FIRST and swap atomically so malformed snapshots never wipe live baselines.
    const nextBaselines = new Map<string, SchemaCohort>();
    const nextCohorts = new Map<string, Map<string, SchemaCohort>>();
    for (const cohort of state.baselines) {
      if (!cohort || typeof cohort.endpointKey !== 'string' || typeof cohort.fingerprint !== 'string' || !cohort.leaves) {
        continue;
      }
      nextBaselines.set(cohort.endpointKey, cohort);
      const map = new Map<string, SchemaCohort>();
      map.set(cohort.fingerprint, cohort);
      nextCohorts.set(cohort.endpointKey, map);
    }

    const nextNumericStats = new Map<string, NumericSeries>();
    for (const s of state.numericStats) {
      if (!s || typeof s.key !== 'string' || !Array.isArray(s.values)) continue;
      const sliced = s.values.filter((n) => typeof n === 'number' && Number.isFinite(n)).slice(-MAX_NUMERIC_SERIES_SAMPLES);
      // Recompute nonIntegerCount strictly from the retained slice to avoid drift.
      const nonIntegerCount = sliced.reduce((acc, n) => acc + (Number.isInteger(n) ? 0 : 1), 0);
      nextNumericStats.set(s.key, { values: sliced, nonIntegerCount });
    }

    const nextEpochBaselines = new Map<string, Map<string, EpochUnit>>();
    for (const ep of state.epochBaselines) {
      if (!ep || typeof ep.endpoint !== 'string' || !Array.isArray(ep.entries)) continue;
      nextEpochBaselines.set(ep.endpoint, new Map(ep.entries));
    }

    const nextEnumBaselines = new Map<string, Map<string, Set<string>>>();
    for (const ep of state.enumBaselines) {
      if (!ep || typeof ep.endpoint !== 'string' || !Array.isArray(ep.entries)) continue;
      nextEnumBaselines.set(
        ep.endpoint,
        new Map(ep.entries.map(([field, vals]) => [field, new Set(Array.isArray(vals) ? vals : [])]))
      );
    }

    this.baselines.clear();
    for (const [k, v] of nextBaselines) this.baselines.set(k, v);
    this.cohorts.clear();
    for (const [k, v] of nextCohorts) this.cohorts.set(k, v);
    this.numericStats.clear();
    for (const [k, v] of nextNumericStats) this.numericStats.set(k, v);
    this.epochBaselines.clear();
    for (const [k, v] of nextEpochBaselines) this.epochBaselines.set(k, v);
    this.enumBaselines.clear();
    for (const [k, v] of nextEnumBaselines) this.enumBaselines.set(k, v);
    this.eventSeq = 0;
  }

  reset(): void {
    this.baselines.clear();
    this.cohorts.clear();
    this.numericStats.clear();
    this.epochBaselines.clear();
    this.enumBaselines.clear();
    this.eventSeq = 0;
  }
}
