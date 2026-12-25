import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import type { DriftDetector } from '../drift/detector.js';
import type { EscalationIssue } from '../escalation/bot.js';
import type { CompiledShimRule } from '../shim/dsl.js';
import type { PullRequestRecord } from '../surgery/engine.js';

export type PersistedDetectorState = ReturnType<DriftDetector['exportState']>;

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
  readonly filePath: string;

  constructor(filePath: string) {
    this.filePath = resolve(filePath);
  }

  save(snapshot: Omit<PersistedStateSnapshot, 'version' | 'savedAt'>): void {
    const dir = dirname(this.filePath);
    mkdirSync(dir, { recursive: true });
    const full: PersistedStateSnapshot = {
      version: 1,
      savedAt: new Date().toISOString(),
      ...snapshot,
    };
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    writeFileSync(tmpPath, JSON.stringify(full, null, 2), 'utf8');
    // Atomic rename avoids corrupting the snapshot on mid-write crash.
    renameSync(tmpPath, this.filePath);
  }

  load(): PersistedStateSnapshot | null {
    if (!existsSync(this.filePath)) return null;
    try {
      const raw = JSON.parse(readFileSync(this.filePath, 'utf8')) as Partial<PersistedStateSnapshot>;
      if (raw.version !== 1 || !Array.isArray(raw.activeRules)) return null;
      return {
        version: 1,
        savedAt: typeof raw.savedAt === 'string' ? raw.savedAt : new Date().toISOString(),
        proxyMode: raw.proxyMode === 'shadow' ? 'shadow' : 'enforce',
        activeRules: raw.activeRules,
        retiredRules: Array.isArray(raw.retiredRules) ? raw.retiredRules : [],
        verifiedV2Samples:
          raw.verifiedV2Samples && typeof raw.verifiedV2Samples === 'object' ? raw.verifiedV2Samples : {},
        issues: Array.isArray(raw.issues) ? raw.issues : [],
        pullRequests: Array.isArray(raw.pullRequests) ? raw.pullRequests : [],
        detectorState: raw.detectorState,
      };
    } catch {
      return null;
    }
  }
}
