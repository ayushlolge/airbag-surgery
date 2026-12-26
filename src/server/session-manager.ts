import type { DriftDetector } from '../drift/detector.js';
import type { EscalationBot } from '../escalation/bot.js';
import type { AirbagProxy } from '../proxy/proxy.js';
import type { ProxyEvent } from '../proxy/types.js';
import type { SurgeryEngine } from '../surgery/engine.js';
import type { VendorServerHandle } from '../vendor/server.js';

export const DEFAULT_SESSION_ID = 'default';
export const MAX_EPHEMERAL_SESSIONS = 32;
export const SESSION_TTL_MS = 30 * 60 * 1000;
export const SESSION_SWEEP_INTERVAL_MS = 60 * 1000;
export const SESSION_ID_RE = /^[a-zA-Z0-9_-]{8,64}$/;

export interface SseClient {
  raw: NodeJS.WritableStream;
  heartbeat: ReturnType<typeof setInterval>;
}

export interface LastResponseSummary {
  status: number;
  callerVersion: 'v1' | 'v2';
  shimmed: boolean;
  blocked: boolean;
  ruleId: string | null;
  overheadMs: number;
  headers: Record<string, string>;
  body: unknown;
}

export interface DemoSession {
  id: string;
  isDefault: boolean;
  vendor: VendorServerHandle;
  ownsVendorServer: boolean;
  detector: DriftDetector;
  proxy: AirbagProxy;
  escalationBot: EscalationBot;
  surgery: SurgeryEngine;
  events: ProxyEvent[];
  sseClients: Set<SseClient>;
  lastResponse: LastResponseSummary | null;
  seenTransformHeader: boolean;
  seenSemantic100x: boolean;
  seenNoRetry: boolean;
  drainV1Count: number;
  drainV2Count: number;
  drainDays: number;
  paySeq: number;
  escEventSeq: number;
  demoGeneration: number;
  surgeryInFlight: boolean;
  lastAccessAt: number;
}

export type SessionResolveResult =
  | { ok: true; sessionId: string }
  | { ok: false; raw: string };

/**
 * Resolve and validate the session ID from `x-airbag-session` header or `?session=` query param.
 * Returns `'default'` when absent for backward compatibility with existing callers/tests.
 */
export function extractSessionId(input: {
  headers: Record<string, string | string[] | undefined>;
  query?: unknown;
}): SessionResolveResult {
  const rawHeader = input.headers['x-airbag-session'];
  const headerVal = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader;
  const queryObj = input.query && typeof input.query === 'object' ? (input.query as Record<string, unknown>) : undefined;
  const rawQuery = queryObj?.session;
  const queryVal = Array.isArray(rawQuery) ? rawQuery[0] : rawQuery;

  const candidate =
    typeof headerVal === 'string' && headerVal.length > 0
      ? headerVal
      : typeof queryVal === 'string' && queryVal.length > 0
        ? queryVal
        : undefined;

  if (candidate === undefined) {
    return { ok: true, sessionId: DEFAULT_SESSION_ID };
  }
  if (candidate === DEFAULT_SESSION_ID) {
    return { ok: true, sessionId: DEFAULT_SESSION_ID };
  }
  if (!SESSION_ID_RE.test(candidate)) {
    return { ok: false, raw: candidate.slice(0, 80) };
  }
  return { ok: true, sessionId: candidate };
}

/**
 * Lightweight FIFO async mutex to serialize git worktree Surgery operations across sessions
 * so concurrent PR #1 / PR #2 runs from separate teachers never corrupt `.git`.
 */
export class AsyncMutex {
  private tail: Promise<void> = Promise.resolve();

  run<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.tail;
    let release!: () => void;
    this.tail = new Promise<void>((resolve) => {
      release = resolve;
    });
    return prev.then(fn).finally(() => {
      release();
    });
  }
}

export function dropSessionSseClient(session: DemoSession, client: SseClient): void {
  clearInterval(client.heartbeat);
  session.sseClients.delete(client);
}

export function cleanupSessionSseClients(session: DemoSession): void {
  for (const client of [...session.sseClients]) {
    clearInterval(client.heartbeat);
    const sock = client.raw as { end?: () => void; destroy?: () => void };
    try {
      sock.end?.();
      sock.destroy?.();
    } catch {
      // Ignore already-closed socket
    }
    session.sseClients.delete(client);
  }
}

export interface SessionManagerOptions {
  maxSessions?: number;
  ttlMs?: number;
  sweepIntervalMs?: number;
  now?: () => number;
  createEphemeralSession: (sessionId: string) => DemoSession;
}

/**
 * Bounded LRU + TTL pool for isolated demo sessions.
 * The `'default'` session is pinned permanently and never evicted.
 */
export class SessionManager {
  private readonly defaultSession: DemoSession;
  private readonly ephemeral = new Map<string, DemoSession>();
  private readonly maxSessions: number;
  private readonly ttlMs: number;
  private readonly now: () => number;
  private readonly createEphemeralSession: (sessionId: string) => DemoSession;
  private readonly sweepTimer: ReturnType<typeof setInterval>;

  constructor(defaultSession: DemoSession, options: SessionManagerOptions) {
    this.defaultSession = defaultSession;
    this.maxSessions = Math.max(1, options.maxSessions ?? MAX_EPHEMERAL_SESSIONS);
    this.ttlMs = Math.max(1000, options.ttlMs ?? SESSION_TTL_MS);
    this.now = options.now ?? Date.now;
    this.createEphemeralSession = options.createEphemeralSession;
    const intervalMs = Math.max(1000, options.sweepIntervalMs ?? SESSION_SWEEP_INTERVAL_MS);
    this.sweepTimer = setInterval(() => {
      this.sweepExpired();
    }, intervalMs);
    this.sweepTimer.unref?.();
  }

  getDefault(): DemoSession {
    this.defaultSession.lastAccessAt = this.now();
    return this.defaultSession;
  }

  getOrCreate(sessionId: string): DemoSession {
    const nowMs = this.now();
    if (!sessionId || sessionId === DEFAULT_SESSION_ID) {
      this.defaultSession.lastAccessAt = nowMs;
      return this.defaultSession;
    }

    const existing = this.ephemeral.get(sessionId);
    if (existing) {
      if (!existing.surgeryInFlight && nowMs - existing.lastAccessAt >= this.ttlMs) {
        this.evict(sessionId);
      } else {
        existing.lastAccessAt = nowMs;
        // Refresh LRU insertion order
        this.ephemeral.delete(sessionId);
        this.ephemeral.set(sessionId, existing);
        return existing;
      }
    }

    this.sweepExpired(nowMs);
    while (this.ephemeral.size >= this.maxSessions) {
      const oldestKey = this.ephemeral.keys().next().value;
      if (oldestKey === undefined) break;
      this.evict(oldestKey);
    }

    const created = this.createEphemeralSession(sessionId);
    created.lastAccessAt = nowMs;
    this.ephemeral.set(sessionId, created);
    return created;
  }

  has(sessionId: string): boolean {
    if (sessionId === DEFAULT_SESSION_ID) return true;
    return this.ephemeral.has(sessionId);
  }

  listAll(): DemoSession[] {
    return [this.defaultSession, ...this.ephemeral.values()];
  }

  getEphemeralCount(): number {
    return this.ephemeral.size;
  }

  sweepExpired(nowMs = this.now()): number {
    let evicted = 0;
    for (const [id, session] of [...this.ephemeral.entries()]) {
      if (session.surgeryInFlight) continue;
      if (nowMs - session.lastAccessAt >= this.ttlMs) {
        this.evict(id);
        evicted++;
      }
    }
    return evicted;
  }

  private evict(sessionId: string): void {
    const session = this.ephemeral.get(sessionId);
    if (!session) return;
    this.ephemeral.delete(sessionId);
    cleanupSessionSseClients(session);
    if (session.ownsVendorServer) {
      void session.vendor.close().catch(() => undefined);
    }
  }

  async closeAll(): Promise<void> {
    clearInterval(this.sweepTimer);
    cleanupSessionSseClients(this.defaultSession);
    const ephemeralSessions = [...this.ephemeral.values()];
    this.ephemeral.clear();
    for (const session of ephemeralSessions) {
      cleanupSessionSseClients(session);
      if (session.ownsVendorServer) {
        await session.vendor.close().catch(() => undefined);
      }
    }
  }
}

/**
 * Create a `fetch`-compatible adapter routing allowlisted vendor URLs straight into
 * an isolated in-memory Fastify `VendorServerHandle` via `app.inject()` (zero extra ports).
 */
export function createInjectFetch(vendor: VendorServerHandle, allowedBaseUrl: string): typeof fetch {
  const normalizedBase = allowedBaseUrl.replace(/\/$/, '');
  return async (input, init) => {
    const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const parsed = new URL(rawUrl);
    const baseParsed = new URL(normalizedBase);
    if (parsed.origin !== baseParsed.origin) {
      return fetch(input, init);
    }

    const headers: Record<string, string> = {};
    if (init?.headers) {
      if (init.headers instanceof Headers) {
        init.headers.forEach((v, k) => {
          headers[k] = v;
        });
      } else if (Array.isArray(init.headers)) {
        for (const [k, v] of init.headers) headers[k] = v;
      } else {
        for (const [k, v] of Object.entries(init.headers)) {
          if (v !== undefined) headers[k] = String(v);
        }
      }
    }

    const res = await vendor.app.inject({
      method: (init?.method ?? 'GET') as 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'HEAD' | 'OPTIONS',
      url: `${parsed.pathname}${parsed.search}`,
      headers,
      payload: typeof init?.body === 'string' ? init.body : undefined,
    });

    const respHeaders = new Headers();
    for (const [k, v] of Object.entries(res.headers)) {
      if (v === undefined) continue;
      if (Array.isArray(v)) {
        for (const item of v) respHeaders.append(k, String(item));
      } else {
        respHeaders.set(k, String(v));
      }
    }
    return new Response(res.statusCode === 204 ? null : res.body, {
      status: res.statusCode,
      headers: respHeaders,
    });
  };
}
