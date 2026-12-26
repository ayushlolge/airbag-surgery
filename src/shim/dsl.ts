import { randomBytes } from 'node:crypto';
import { z } from 'zod';

const FORBIDDEN_PATH_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype']);

function isSafePath(path: string): boolean {
  if (!path) return false;
  return path.split('.').every((seg) => seg.length > 0 && !FORBIDDEN_PATH_SEGMENTS.has(seg));
}

const SafePathSchema = z.string().min(1).refine(isSafePath, {
  message: 'Path cannot contain empty or prototype-polluting segments (__proto__, constructor, prototype)',
});

const CONTROL_CHARS_RE = /[\r\n\x00-\x1f\x7f]/;

/**
 * Strict relative route path check: single leading '/', no protocol-relative '//',
 * no path traversal '..' segments, no backslashes, and no CRLF/control chars.
 */
export function isSafeRoutePath(path: string): boolean {
  if (!path.startsWith('/') || path.startsWith('//')) return false;
  if (CONTROL_CHARS_RE.test(path) || path.includes('\\')) return false;
  const pathname = path.split('?')[0] ?? path;
  return pathname.split('/').every((seg) => seg !== '..');
}

const SafeRoutePathSchema = z.string().min(1).refine(isSafeRoutePath, {
  message: 'Route path must start with a single "/" and contain no "//", "..", backslashes, or control characters',
});

const AirbagOpSchema = z.discriminatedUnion('op', [
  z.object({ op: z.literal('unwrap'), from: SafePathSchema }),
  z.object({ op: z.literal('rename'), from: SafePathSchema, to: SafePathSchema }),
  z.object({ op: z.literal('move_path'), from: SafePathSchema, to: SafePathSchema }),
  z.object({ op: z.literal('pick'), keys: z.array(SafePathSchema).min(1) }),
  z.object({ op: z.literal('route_map'), to_path: SafeRoutePathSchema }),
  z.object({
    op: z.literal('default_null_opt'),
    path: SafePathSchema,
    value: z.union([z.null(), z.string(), z.number(), z.boolean()]),
  }),
]);

export type AirbagOp = z.infer<typeof AirbagOpSchema>;

export const CompiledShimRuleSchema = z.object({
  rule_id: z.string().min(1),
  version: z.number().int().positive(),
  endpoint: z.string().min(1),
  route_rewrite: z
    .object({
      to_path: SafeRoutePathSchema,
      allowlisted_host_only: z.literal(true),
    })
    .optional(),
  capability_header: z.string().min(1),
  response_ops: z.array(AirbagOpSchema).max(20),
  bigint_safe: z.literal(true),
  expires_after_zero_v1_days: z.number().int().positive(),
  created_at: z.string().min(1),
  verified_samples: z.number().int().min(0),
  rationale: z.array(z.string()),
  active: z.boolean(),
  pending_retirement: z.boolean().optional(),
});

export type CompiledShimRule = z.infer<typeof CompiledShimRuleSchema>;

export function validateShimRule(rule: unknown): CompiledShimRule {
  return CompiledShimRuleSchema.parse(rule);
}

interface RawIntSentinel {
  __airbagRawInt: string;
}

// Track parser-created sentinels privately so attacker JSON {"__airbagRawInt":"1,\"admin\":true"}
// can NEVER spoof raw unescaped JSON splicing.
const RAW_INT_SENTINELS = new WeakSet<object>();

function createRawIntSentinel(rawDigits: string): RawIntSentinel {
  const obj: RawIntSentinel = { __airbagRawInt: rawDigits };
  RAW_INT_SENTINELS.add(obj);
  return obj;
}

function isRawIntSentinel(val: unknown): val is RawIntSentinel {
  return (
    val !== null &&
    typeof val === 'object' &&
    RAW_INT_SENTINELS.has(val) &&
    RAW_NUM_RE.test((val as RawIntSentinel).__airbagRawInt)
  );
}

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === 'object' && !Array.isArray(val) && !isRawIntSentinel(val);
}

/**
 * Linear-time JSON duplicate-key scanner (prevents parser-differential attacks
 * such as {"amount": 10, "amount": 999}).
 */
export function hasDuplicateJsonKeys(text: string): boolean {
  const stack: Array<{ kind: 'obj' | 'arr'; keys: Set<string>; expectingKey: boolean }> = [];
  let i = 0;
  const len = text.length;

  const skipWs = () => {
    while (i < len && (text[i] === ' ' || text[i] === '\t' || text[i] === '\n' || text[i] === '\r')) i++;
  };

  const readString = (): string | null => {
    if (text[i] !== '"') return null;
    i++;
    let out = '';
    while (i < len) {
      const ch = text[i]!;
      if (ch === '\\') {
        out += ch + (text[i + 1] ?? '');
        i += 2;
        continue;
      }
      if (ch === '"') {
        i++;
        return out;
      }
      out += ch;
      i++;
    }
    return null;
  };

  while (i < len) {
    skipWs();
    if (i >= len) break;
    const ch = text[i]!;
    const top = stack[stack.length - 1];

    if (ch === '{') {
      stack.push({ kind: 'obj', keys: new Set(), expectingKey: true });
      i++;
    } else if (ch === '}') {
      stack.pop();
      i++;
    } else if (ch === '[') {
      stack.push({ kind: 'arr', keys: new Set(), expectingKey: false });
      i++;
    } else if (ch === ']') {
      stack.pop();
      i++;
    } else if (ch === ',') {
      if (top && top.kind === 'obj') top.expectingKey = true;
      i++;
    } else if (ch === ':') {
      if (top && top.kind === 'obj') top.expectingKey = false;
      i++;
    } else if (ch === '"') {
      const rawStr = readString();
      if (rawStr === null) return false;
      if (top && top.kind === 'obj' && top.expectingKey) {
        // Decode JSON escape sequences (e.g. "\u0061mount" -> "amount") to prevent parser-differential bypasses.
        let decoded = rawStr;
        if (rawStr.includes('\\')) {
          try {
            const parsedKey = JSON.parse(`"${rawStr}"`);
            if (typeof parsedKey === 'string') decoded = parsedKey;
          } catch {
            return true; // Malformed escape treated defensively as suspicious
          }
        }
        if (top.keys.has(decoded)) return true;
        top.keys.add(decoded);
      }
    } else {
      i++;
    }
  }
  return false;
}

const UNSAFE_INT_RE = /^-?\d+$/;
const UNSAFE_DEC_INT_RE = /^-?\d+\.0+$/;
const RAW_NUM_RE = /^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/;

function stringifyPreservingRawInts(value: unknown): string {
  const nonce = randomBytes(8).toString('hex');
  const placeholderPrefix = `__AIRBAG_RAW_INT_${nonce}_`;
  const placeholders: string[] = [];

  const serialized = JSON.stringify(value, (_key, val) => {
    if (isRawIntSentinel(val)) {
      const token = `${placeholderPrefix}${placeholders.length}__`;
      placeholders.push(val.__airbagRawInt);
      return token;
    }
    return val;
  });

  if (placeholders.length === 0) return serialized;

  const placeholderRe = new RegExp(`"${placeholderPrefix}(\\d+)__"`, 'g');
  return serialized.replace(placeholderRe, (_match, idxStr: string) => {
    const raw = placeholders[Number(idxStr)] ?? '0';
    return RAW_NUM_RE.test(raw) ? raw : '0';
  });
}

function stripForbiddenKeysPreservingSentinels(val: unknown): void {
  if (isRawIntSentinel(val)) return;
  if (Array.isArray(val)) {
    for (let i = 0; i < val.length; i++) stripForbiddenKeysPreservingSentinels(val[i]);
    return;
  }
  if (isPlainObject(val)) {
    for (const k of Object.keys(val)) {
      if (FORBIDDEN_PATH_SEGMENTS.has(k)) {
        delete val[k];
      } else {
        stripForbiddenKeysPreservingSentinels(val[k]);
      }
    }
  }
}

function normalizeForDownstream(val: unknown): unknown {
  if (isRawIntSentinel(val)) return val.__airbagRawInt;
  if (Array.isArray(val)) return val.map(normalizeForDownstream);
  if (isPlainObject(val)) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val)) {
      if (FORBIDDEN_PATH_SEGMENTS.has(k)) continue;
      Object.defineProperty(out, k, {
        value: normalizeForDownstream(v),
        enumerable: true,
        configurable: true,
        writable: true,
      });
    }
    return out;
  }
  return val;
}

export function parseJsonLosslessCheck(rawJsonText: string): {
  ok: true;
  hasDuplicateKeys: boolean;
  parsed: unknown;
} {
  const dup = hasDuplicateJsonKeys(rawJsonText);
  const parsed = JSON.parse(rawJsonText, (_key, value, context) => {
    if (typeof value === 'number' && context?.source) {
      if (!Number.isFinite(value) && RAW_NUM_RE.test(context.source)) {
        return context.source;
      }
      if (!Number.isSafeInteger(value) && UNSAFE_INT_RE.test(context.source)) {
        return context.source;
      }
      if (!Number.isSafeInteger(value) && UNSAFE_DEC_INT_RE.test(context.source)) {
        return context.source.replace(/\.0+$/, '');
      }
    }
    return value;
  });
  return { ok: true, hasDuplicateKeys: dup, parsed: normalizeForDownstream(parsed) };
}

function parseWithRawSentinels(rawJsonText: string): unknown {
  const parsed = JSON.parse(rawJsonText, (_key, value, context) => {
    if (typeof value === 'number' && context?.source) {
      if (!Number.isFinite(value) && RAW_NUM_RE.test(context.source)) {
        return createRawIntSentinel(context.source);
      }
      if (!Number.isSafeInteger(value) && UNSAFE_INT_RE.test(context.source)) {
        return createRawIntSentinel(context.source);
      }
      if (!Number.isSafeInteger(value) && UNSAFE_DEC_INT_RE.test(context.source)) {
        return createRawIntSentinel(context.source);
      }
    }
    return value;
  });
  stripForbiddenKeysPreservingSentinels(parsed);
  return parsed;
}

function getNestedValue(obj: Record<string, unknown>, path: string): { found: boolean; value: unknown } {
  if (!isSafePath(path)) return { found: false, value: undefined };
  const parts = path.split('.');
  let cur: unknown = obj;
  for (const part of parts) {
    if (!isPlainObject(cur) || !Object.hasOwn(cur, part)) return { found: false, value: undefined };
    cur = cur[part];
  }
  return { found: true, value: cur };
}

function deleteNestedKey(obj: Record<string, unknown>, path: string): void {
  if (!isSafePath(path)) return;
  const parts = path.split('.');
  let cur: unknown = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    const part = parts[i]!;
    if (!isPlainObject(cur) || !Object.hasOwn(cur, part)) return;
    cur = cur[part];
  }
  const last = parts[parts.length - 1]!;
  if (isPlainObject(cur) && Object.hasOwn(cur, last)) {
    delete cur[last];
  }
}

function setNestedValue(obj: Record<string, unknown>, path: string, value: unknown): void {
  if (!isSafePath(path)) {
    throw new Error(`Forbidden path segment in "${path}"`);
  }
  const parts = path.split('.');
  let cur: Record<string, unknown> = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    const part = parts[i]!;
    if (!Object.hasOwn(cur, part) || !isPlainObject(cur[part])) {
      Object.defineProperty(cur, part, { value: {}, enumerable: true, configurable: true, writable: true });
    }
    cur = cur[part] as Record<string, unknown>;
  }
  Object.defineProperty(cur, parts[parts.length - 1]!, {
    value,
    enumerable: true,
    configurable: true,
    writable: true,
  });
}

export function applyResponseOps(
  rawJsonText: string,
  ops: AirbagOp[]
): { ok: true; body: string; appliedOps: string[] } | { ok: false; reason: 'duplicate_key' | 'invalid_json' | 'op_failed'; detail: string } {
  if (ops.length > 20) {
    return { ok: false, reason: 'op_failed', detail: 'DSL rule exceeds maximum of 20 operations' };
  }

  if (hasDuplicateJsonKeys(rawJsonText)) {
    return { ok: false, reason: 'duplicate_key', detail: 'Duplicate JSON key detected; refusing to transform' };
  }

  let current: unknown;
  try {
    current = parseWithRawSentinels(rawJsonText);
  } catch (err) {
    return {
      ok: false,
      reason: 'invalid_json',
      detail: err instanceof Error ? err.message : String(err),
    };
  }

  const appliedOps: string[] = [];
  for (const op of ops) {
    if (op.op === 'route_map') {
      appliedOps.push(`route_map:${op.to_path}`);
      continue;
    }

    if (!isPlainObject(current)) {
      return { ok: false, reason: 'op_failed', detail: `Op ${op.op} requires a JSON object` };
    }

    if (op.op === 'unwrap') {
      if (!isSafePath(op.from)) {
        return { ok: false, reason: 'op_failed', detail: `Forbidden envelope key "${op.from}"` };
      }
      const inner = Object.hasOwn(current, op.from) ? current[op.from] : undefined;
      if (!isPlainObject(inner)) {
        return { ok: false, reason: 'op_failed', detail: `Envelope key "${op.from}" missing or not an object` };
      }
      current = { ...inner };
      appliedOps.push(`unwrap:${op.from}`);
    } else if (op.op === 'rename') {
      if (!isSafePath(op.from) || !isSafePath(op.to)) {
        return { ok: false, reason: 'op_failed', detail: `Forbidden key in rename "${op.from}" -> "${op.to}"` };
      }
      if (!Object.hasOwn(current, op.from)) {
        return { ok: false, reason: 'op_failed', detail: `Source key "${op.from}" missing for rename` };
      }
      if (op.from !== op.to && Object.hasOwn(current, op.to)) {
        return { ok: false, reason: 'op_failed', detail: `Target key "${op.to}" already exists; refusing silent clobber` };
      }
      const next: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(current)) {
        const targetKey = k === op.from ? op.to : k;
        Object.defineProperty(next, targetKey, { value: v, enumerable: true, configurable: true, writable: true });
      }
      current = next;
      appliedOps.push(`rename:${op.from}->${op.to}`);
    } else if (op.op === 'move_path') {
      if (!isSafePath(op.from) || !isSafePath(op.to)) {
        return { ok: false, reason: 'op_failed', detail: `Forbidden path in move_path` };
      }
      const src = getNestedValue(current, op.from);
      if (!src.found) {
        return { ok: false, reason: 'op_failed', detail: `Source path "${op.from}" missing for move_path` };
      }
      if (op.from === op.to) {
        appliedOps.push(`move_path:${op.from}->${op.to}`);
        continue;
      }
      if (op.to.startsWith(`${op.from}.`) || op.from.startsWith(`${op.to}.`)) {
        return { ok: false, reason: 'op_failed', detail: `Cannot move "${op.from}" into ancestor/descendant "${op.to}"` };
      }
      if (getNestedValue(current, op.to).found) {
        return { ok: false, reason: 'op_failed', detail: `Target path "${op.to}" already exists; refusing silent clobber` };
      }
      setNestedValue(current, op.to, src.value);
      deleteNestedKey(current, op.from);
      appliedOps.push(`move_path:${op.from}->${op.to}`);
    } else if (op.op === 'pick') {
      const next: Record<string, unknown> = {};
      for (const key of op.keys) {
        if (!isSafePath(key)) {
          return { ok: false, reason: 'op_failed', detail: `Forbidden key in pick "${key}"` };
        }
        if (Object.hasOwn(current, key)) {
          Object.defineProperty(next, key, { value: current[key], enumerable: true, configurable: true, writable: true });
        }
      }
      current = next;
      appliedOps.push(`pick:${op.keys.join(',')}`);
    } else if (op.op === 'default_null_opt') {
      if (!isSafePath(op.path)) {
        return { ok: false, reason: 'op_failed', detail: `Forbidden path in default_null_opt "${op.path}"` };
      }
      const existing = getNestedValue(current, op.path);
      if (!existing.found || existing.value === undefined) {
        setNestedValue(current, op.path, op.value);
      }
      appliedOps.push(`default_null_opt:${op.path}`);
    }
  }

  return {
    ok: true,
    body: stringifyPreservingRawInts(current),
    appliedOps,
  };
}
