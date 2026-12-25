import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { z } from 'zod';
import type { DriftDetector } from '../drift/detector.js';
import type { EscalationIssue } from '../escalation/bot.js';
import { CompiledShimRuleSchema, type CompiledShimRule } from '../shim/dsl.js';
import type { PullRequestRecord } from '../surgery/engine.js';

export type PersistedDetectorState = ReturnType<DriftDetector['exportState']>;

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const LeafSchemaZod = z.object({
  path: z.string().min(1),
  type: z.enum(['string', 'number', 'boolean', 'null', 'array', 'object']),
  format: z.enum(['email', 'uuid', 'iso_date', 'e164_phone', 'numeric_str', 'id_prefix', 'epoch_s', 'epoch_ms', 'epoch_us', 'epoch_ns', 'plain']),
  sampleValue: z.unknown(),
});

const SchemaCohortZod = z.object({
  cohortId: z.string().min(1),
  endpointKey: z.string().min(1),
  fingerprint: z.string().min(1),
  envelopePath: z.string().nullable(),
  leaves: z.record(z.string(), LeafSchemaZod).refine(
    (obj) => Object.keys(obj).every((k) => !FORBIDDEN_KEYS.has(k)),
    { message: 'Cohort leaves contain forbidden prototype key' }
  ),
  sampleCount: z.number().int().min(0),
  createdAt: z.string().min(1),
  frozen: z.boolean(),
});

const EpochUnitZod = z.enum(['epoch_s', 'epoch_ms', 'epoch_us', 'epoch_ns']);

const DetectorStateZod = z.object({
  baselines: z.array(SchemaCohortZod),
  numericStats: z.array(
    z.object({
      key: z.string().min(1),
      values: z.array(z.number().finite()),
      nonIntegerCount: z.number().int().min(0),
    })
  ),
  epochBaselines: z.array(
    z.object({
      endpoint: z.string().min(1),
      entries: z.array(z.tuple([z.string().min(1), EpochUnitZod])),
    })
  ),
  enumBaselines: z.array(
    z.object({
      endpoint: z.string().min(1),
      entries: z.array(z.tuple([z.string().min(1), z.array(z.string())])),
    })
  ),
});

const RetiredRuleEntryZod = z.object({
  rule: CompiledShimRuleSchema,
  retiredAt: z.string().min(1),
  rollbackUntil: z.string().min(1),
});

export interface PersistedStateSnapshot {
  version: 1;
  savedAt: string;
  proxyMode: 'enforce' | 'shadow';
  activeRules: CompiledShimRule[];
  retiredRules: Array<{ rule: CompiledShimRule; retiredAt: string; rollbackUntil: string }>;
  verifiedV2Samples: Record<string, Array<Record<string, unknown>>>;
  issues: EscalationIssue[];
  pullRequests: PullRequestRecord[];
  detectorState?: PersistedDetectorState;
}

export class StatePersistenceStore {
  private readonly filePath: string;

  constructor(filePath: string) {
    this.filePath = resolve(filePath);
  }

  getPath(): string {
    return this.filePath;
  }

  load(): PersistedStateSnapshot | null {
    if (!existsSync(this.filePath)) return null;
    try {
      const raw = JSON.parse(readFileSync(this.filePath, 'utf8')) as Partial<PersistedStateSnapshot>;
      if (raw.version !== 1 || !Array.isArray(raw.activeRules)) return null;

      const activeParsed = z.array(CompiledShimRuleSchema).safeParse(raw.activeRules);
      if (!activeParsed.success) return null;

      const retiredParsed = Array.isArray(raw.retiredRules)
        ? z.array(RetiredRuleEntryZod).safeParse(raw.retiredRules)
        : { success: true as const, data: [] as Array<{ rule: CompiledShimRule; retiredAt: string; rollbackUntil: string }> };
      if (!retiredParsed.success) return null;

      const detectorParsed =
        raw.detectorState !== undefined ? DetectorStateZod.safeParse(raw.detectorState) : null;
      const validDetectorState = detectorParsed?.success ? detectorParsed.data : undefined;

      return {
        version: 1,
        savedAt: typeof raw.savedAt === 'string' ? raw.savedAt : new Date().toISOString(),
        proxyMode: raw.proxyMode === 'shadow' ? 'shadow' : 'enforce',
        activeRules: activeParsed.data,
        retiredRules: retiredParsed.data,
        verifiedV2Samples:
          raw.verifiedV2Samples && typeof raw.verifiedV2Samples === 'object' ? raw.verifiedV2Samples : {},
        issues: Array.isArray(raw.issues) ? raw.issues : [],
        pullRequests: Array.isArray(raw.pullRequests) ? raw.pullRequests : [],
        detectorState: validDetectorState,
      };
    } catch {
      return null;
    }
  }

  save(snapshot: Omit<PersistedStateSnapshot, 'version' | 'savedAt'>): void {
    const dir = dirname(this.filePath);
    mkdirSync(dir, { recursive: true });
    const full: PersistedStateSnapshot = {
      version: 1,
      savedAt: new Date().toISOString(),
      ...snapshot,
    };
    // Atomic write-then-rename with random nonce and restrictive permissions (0o600).
    const tmpPath = `${this.filePath}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
    try {
      writeFileSync(tmpPath, JSON.stringify(full, null, 2), { encoding: 'utf8', mode: 0o600 });
      renameSync(tmpPath, this.filePath);
    } catch (err) {
      try {
        if (existsSync(tmpPath)) unlinkSync(tmpPath);
      } catch {
        // Ignore cleanup failure
      }
      throw err;
    }
  }

  clear(): void {
    if (existsSync(this.filePath)) {
      renameSync(this.filePath, `${this.filePath}.bak`);
    }
  }
}
