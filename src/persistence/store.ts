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

const EscalationIssueZod = z.object({
  issueId: z.string().min(1),
  number: z.number().int().min(0),
  signature: z.string().min(1),
  endpointKey: z.string().min(1),
  title: z.string(),
  bodyMarkdown: z.string(),
  reason: z.string(),
  severity: z.enum(['WARNING', 'CRITICAL']),
  occurrences: z.number().int().min(0),
  firstSeenAt: z.string(),
  lastSeenAt: z.string(),
  status: z.enum(['open', 'resolved']),
  mode: z.enum(['github', 'local']),
  url: z.string(),
  deadLetterId: z.string().optional(),
});

const AntiGamingViolationZod = z.object({
  rule: z.enum([
    'ts_suppression',
    'any_escape',
    'eslint_disable',
    'python_suppression',
    'empty_catch',
    'test_skip',
    'unapproved_test_edit',
    'assertion_drop',
  ]),
  file: z.string(),
  line: z.number().int(),
  snippet: z.string(),
});

const PullRequestRecordZod = z.object({
  prId: z.string().min(1),
  phase: z.enum(['pr1_migrate', 'pr2_delete_shim']),
  number: z.number().int().min(0),
  title: z.string(),
  branch: z.string(),
  baseBranch: z.string(),
  url: z.string(),
  mode: z.enum(['github', 'local']),
  status: z.enum(['open', 'merged', 'rejected']),
  bodyMarkdown: z.string(),
  diff: z.string(),
  filesChanged: z.array(z.string()),
  checks: z.object({
    typecheckPassed: z.boolean(),
    typecheckOutput: z.string(),
    antiGamingPassed: z.boolean(),
    antiGamingReport: z.object({
      passed: z.boolean(),
      violations: z.array(AntiGamingViolationZod),
      checkedFiles: z.array(z.string()),
      baselineAssertions: z.number().int(),
      candidateAssertions: z.number().int(),
    }),
    v2ContractPassed: z.boolean(),
    v2ContractOutput: z.string(),
    retriesUsed: z.number().int().min(0),
  }),
  createdAt: z.string(),
  rollbackUntil: z.string().optional(),
});

const VerifiedV2SamplesZod = z
  .record(z.string(), z.array(z.record(z.string(), z.unknown())))
  .refine((obj) => Object.keys(obj).every((k) => !FORBIDDEN_KEYS.has(k)), {
    message: 'verifiedV2Samples contains forbidden prototype key',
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

      const samplesParsed =
        raw.verifiedV2Samples !== undefined ? VerifiedV2SamplesZod.safeParse(raw.verifiedV2Samples) : null;
      const validSamples: Record<string, Array<Record<string, unknown>>> = samplesParsed?.success
        ? samplesParsed.data
        : {};

      const issuesParsed = raw.issues !== undefined ? z.array(EscalationIssueZod).safeParse(raw.issues) : null;
      const validIssues: EscalationIssue[] = issuesParsed?.success ? issuesParsed.data : [];

      const prsParsed =
        raw.pullRequests !== undefined ? z.array(PullRequestRecordZod).safeParse(raw.pullRequests) : null;
      const validPrs: PullRequestRecord[] = prsParsed?.success ? prsParsed.data : [];

      return {
        version: 1,
        savedAt: typeof raw.savedAt === 'string' ? raw.savedAt : new Date().toISOString(),
        proxyMode: raw.proxyMode === 'shadow' ? 'shadow' : 'enforce',
        activeRules: activeParsed.data,
        retiredRules: retiredParsed.data,
        verifiedV2Samples: validSamples,
        issues: validIssues,
        pullRequests: validPrs,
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
