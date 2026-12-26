import { createHash } from 'node:crypto';
import { appendFileSync, chmodSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

export interface AuditEntry {
  seq: number;
  timestamp: string;
  actor: string;
  action: string;
  target: string;
  outcome: 'allowed' | 'denied' | 'error';
  details?: Record<string, unknown>;
  prevHash: string;
  hash: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  checkedCount: number;
  truncated?: boolean;
  brokenAtSeq?: number;
  reason?: string;
}

const GENESIS_HASH = '0'.repeat(64);
const MAX_IN_MEMORY_ENTRIES = 500;
const ALLOWED_TOP_KEYS = new Set([
  'seq',
  'timestamp',
  'actor',
  'action',
  'target',
  'outcome',
  'details',
  'prevHash',
  'hash',
]);

function canonicalize(value: unknown): unknown {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(canonicalize);
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(value as Record<string, unknown>).sort()) {
    sorted[key] = canonicalize((value as Record<string, unknown>)[key]);
  }
  return sorted;
}

function computeEntryHash(payload: Omit<AuditEntry, 'hash'>): string {
  const canonical = JSON.stringify(
    canonicalize({
      seq: payload.seq,
      timestamp: payload.timestamp,
      actor: payload.actor,
      action: payload.action,
      target: payload.target,
      outcome: payload.outcome,
      details: payload.details ?? null,
      prevHash: payload.prevHash,
    })
  );
  return createHash('sha256').update(canonical).digest('hex');
}

/**
 * Append-only SHA-256 hash-chained JSONL audit log for security-critical admin
 * and lifecycle mutations (policy edits, mode switches, shadow promotions, PR #2 merges).
 * Tracks `evictedTailHash` in memory so >500 entries never trigger false tamper alerts.
 */
export class AuditLog {
  private readonly filePath?: string;
  private readonly entries: AuditEntry[] = [];
  private lastHash = GENESIS_HASH;
  private evictedTailHash = GENESIS_HASH;
  private truncated = false;
  private nextSeq = 1;

  constructor(filePath?: string) {
    if (filePath) {
      this.filePath = resolve(filePath);
      this.loadExisting();
    }
  }

  private loadExisting(): void {
    if (!this.filePath || !existsSync(this.filePath)) return;
    const raw = readFileSync(this.filePath, 'utf8').trim();
    if (!raw) return;
    for (const line of raw.split(/\r?\n/)) {
      if (!line.trim()) continue;
      try {
        const entry = JSON.parse(line) as AuditEntry;
        if (typeof entry.seq === 'number' && typeof entry.hash === 'string') {
          this.pushInMemory(entry);
          this.lastHash = entry.hash;
          this.nextSeq = Math.max(this.nextSeq, entry.seq + 1);
        }
      } catch {
        // Keep loading so verifyChain() reports the exact malformed line.
      }
    }
  }

  private pushInMemory(entry: AuditEntry): void {
    this.entries.push(entry);
    if (this.entries.length > MAX_IN_MEMORY_ENTRIES) {
      const evicted = this.entries.shift()!;
      this.evictedTailHash = evicted.hash;
      this.truncated = true;
    }
  }

  record(input: {
    actor: string;
    action: string;
    target: string;
    outcome: 'allowed' | 'denied' | 'error';
    details?: Record<string, unknown>;
  }): AuditEntry {
    const base: Omit<AuditEntry, 'hash'> = {
      seq: this.nextSeq++,
      timestamp: new Date().toISOString(),
      actor: input.actor,
      action: input.action,
      target: input.target,
      outcome: input.outcome,
      ...(input.details ? { details: input.details } : {}),
      prevHash: this.lastHash,
    };
    const entry: AuditEntry = { ...base, hash: computeEntryHash(base) };
    this.lastHash = entry.hash;
    this.pushInMemory(entry);

    if (this.filePath) {
      mkdirSync(dirname(this.filePath), { recursive: true });
      const existed = existsSync(this.filePath);
      appendFileSync(this.filePath, JSON.stringify(entry) + '\n', { encoding: 'utf8', mode: 0o600 });
      if (!existed) {
        try {
          chmodSync(this.filePath, 0o600);
        } catch {
          // Best-effort on filesystems without POSIX chmod (e.g. Windows)
        }
      }
    }
    return entry;
  }

  listRecent(limit = 50): AuditEntry[] {
    return [...this.entries].slice(-Math.max(1, limit)).reverse();
  }

  verifyChain(): AuditVerifyResult {
    const toVerify: AuditEntry[] = [];
    let startPrev = GENESIS_HASH;
    let isTruncated = false;

    if (this.filePath && existsSync(this.filePath)) {
      const raw = readFileSync(this.filePath, 'utf8').trim();
      if (raw) {
        const lines = raw.split(/\r?\n/);
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i]!;
          if (!line.trim()) continue;
          try {
            toVerify.push(JSON.parse(line) as AuditEntry);
          } catch {
            return {
              valid: false,
              checkedCount: i,
              brokenAtSeq: i + 1,
              reason: `Malformed JSON at audit line ${i + 1}`,
            };
          }
        }
      }
    } else {
      toVerify.push(...this.entries);
      startPrev = this.evictedTailHash;
      isTruncated = this.truncated;
    }

    let expectedPrev = startPrev;
    for (let i = 0; i < toVerify.length; i++) {
      const entry = toVerify[i];
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        return {
          valid: false,
          checkedCount: i,
          brokenAtSeq: i + 1,
          reason: `Malformed non-object audit entry at index ${i + 1}`,
        };
      }
      const unknownKey = Object.keys(entry).find((k) => !ALLOWED_TOP_KEYS.has(k));
      if (unknownKey) {
        return {
          valid: false,
          checkedCount: entry.seq,
          brokenAtSeq: entry.seq,
          reason: `Unexpected injected field "${unknownKey}" at seq ${entry.seq}`,
        };
      }
      if (entry.prevHash !== expectedPrev) {
        return {
          valid: false,
          checkedCount: entry.seq,
          brokenAtSeq: entry.seq,
          reason: `prevHash mismatch at seq ${entry.seq}`,
        };
      }
      const { hash, ...rest } = entry;
      const expectedHash = computeEntryHash(rest);
      if (hash !== expectedHash) {
        return {
          valid: false,
          checkedCount: entry.seq,
          brokenAtSeq: entry.seq,
          reason: `hash mismatch (entry tampered) at seq ${entry.seq}`,
        };
      }
      expectedPrev = hash;
    }

    return {
      valid: true,
      checkedCount: toVerify.length,
      ...(isTruncated ? { truncated: true } : {}),
    };
  }
}
