import { randomUUID } from 'node:crypto';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';
export type EntryPoint = 'control_plane' | 'cli_proxy' | 'surgery' | 'cli';

const SAFE_REQUEST_ID_RE = /^[A-Za-z0-9._\-]{1,64}$/;

/**
 * Accept a safe caller-supplied correlation ID or generate a fresh UUIDv4.
 * Rejects control characters, whitespace, and oversized strings (prevents log injection).
 */
export function getOrCreateRequestId(
  headers?: Record<string, string | string[] | undefined>
): string {
  const raw = headers?.['x-request-id'] ?? headers?.['X-Request-Id'];
  const candidate = Array.isArray(raw) ? raw[0] : raw;
  if (typeof candidate === 'string' && SAFE_REQUEST_ID_RE.test(candidate)) {
    return candidate;
  }
  return randomUUID();
}

export interface StructuredLogger {
  info(event: string, fields?: Record<string, unknown>, requestId?: string): void;
  warn(event: string, fields?: Record<string, unknown>, requestId?: string): void;
  error(event: string, fields?: Record<string, unknown>, requestId?: string): void;
  child(requestId: string): Omit<StructuredLogger, 'child'>;
}

const REDACTED_FIELD_KEYS = new Set([
  'authorization',
  'cookie',
  'token',
  'secret',
  'password',
  'apikey',
  'api_key',
  'github_token',
  'openai_api_key',
  'airbag_admin_token',
]);

function sanitizeValue(value: unknown, depth: number, seen: WeakSet<object>): unknown {
  if (value === null || typeof value !== 'object') return value;
  if (depth >= 6) return '[MAX_DEPTH]';
  if (seen.has(value)) return '[CIRCULAR]';
  seen.add(value);
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeValue(item, depth + 1, seen));
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    if (REDACTED_FIELD_KEYS.has(k.toLowerCase())) {
      out[k] = '[REDACTED]';
      continue;
    }
    out[k] = sanitizeValue(v, depth + 1, seen);
  }
  return out;
}

function sanitizeFields(fields?: Record<string, unknown>): Record<string, unknown> {
  if (!fields) return {};
  return sanitizeValue(fields, 0, new WeakSet<object>()) as Record<string, unknown>;
}

export function createLogger(
  entryPoint: EntryPoint,
  sink: (line: string) => void = (line) => process.stdout.write(line + '\n')
): StructuredLogger {
  const write = (level: LogLevel, event: string, fields?: Record<string, unknown>, requestId?: string) => {
    const record: Record<string, unknown> = {
      ts: new Date().toISOString(),
      level,
      entryPoint,
      event,
      ...(requestId ? { requestId } : {}),
      ...sanitizeFields(fields),
    };
    sink(JSON.stringify(record));
  };

  return {
    info: (event, fields, requestId) => write('info', event, fields, requestId),
    warn: (event, fields, requestId) => write('warn', event, fields, requestId),
    error: (event, fields, requestId) => write('error', event, fields, requestId),
    child: (requestId) => ({
      info: (event, fields) => write('info', event, fields, requestId),
      warn: (event, fields) => write('warn', event, fields, requestId),
      error: (event, fields) => write('error', event, fields, requestId),
    }),
  };
}

/**
 * Fixed Prometheus histogram buckets (milliseconds) for proxy overhead RED observability.
 * Cardinality stays strictly bounded (no raw URLs, IDs, or error text).
 */
export const OVERHEAD_BUCKETS_MS = [0.25, 0.5, 1, 2, 5, 10, 25, 50, 100] as const;

export function formatOverheadHistogramPrometheus(
  samplesMs: number[],
  metricName = 'airbag_proxy_overhead_ms'
): string[] {
  const counts = OVERHEAD_BUCKETS_MS.map(() => 0);
  const finite = samplesMs.filter((s) => Number.isFinite(s) && s >= 0);
  let sum = 0;
  for (const s of finite) {
    sum += s;
    for (let i = 0; i < OVERHEAD_BUCKETS_MS.length; i++) {
      if (s <= OVERHEAD_BUCKETS_MS[i]!) counts[i]!++;
    }
  }
  const lines = [
    `# HELP ${metricName} Proxy processing overhead histogram in milliseconds (excluding upstream RTT).`,
    `# TYPE ${metricName} histogram`,
    ...OVERHEAD_BUCKETS_MS.map((le, i) => `${metricName}_bucket{le="${le}"} ${counts[i]}`),
    `${metricName}_bucket{le="+Inf"} ${finite.length}`,
    `${metricName}_sum ${Number(sum.toFixed(3))}`,
    `${metricName}_count ${finite.length}`,
  ];
  return lines;
}
