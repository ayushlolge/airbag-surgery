import { z } from 'zod';

const AirbagOpSchema = z.discriminatedUnion('op', [
  z.object({ op: z.literal('unwrap'), from: z.string().min(1) }),
  z.object({ op: z.literal('rename'), from: z.string().min(1), to: z.string().min(1) }),
  z.object({ op: z.literal('move_path'), from: z.string().min(1), to: z.string().min(1) }),
  z.object({ op: z.literal('pick'), keys: z.array(z.string().min(1)).min(1) }),
  z.object({ op: z.literal('route_map'), to_path: z.string().startsWith('/') }),
  z.object({
    op: z.literal('default_null_opt'),
    path: z.string().min(1),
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
      to_path: z.string().startsWith('/'),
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

function isRawIntSentinel(val: unknown): val is RawIntSentinel {
  return (
    val !== null &&
    typeof val === 'object' &&
    !Array.isArray(val) &&
    Object.keys(val).length === 1 &&
    typeof (val as Record<string, unknown>).__airbagRawInt === 'string'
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
      const str = readString();
      if (str === null) return false;
      if (top && top.kind === 'obj' && top.expectingKey) {
        if (top.keys.has(str)) return true;
        top.keys.add(str);
      }
    } else {
      i++;
    }
  }
  return false;
}

const UNSAFE_INT_RE = /^-?\d+$/;

function stringifyPreservingRawInts(value: unknown): string {
  const placeholderPrefix = '__AIRBAG_RAW_INT_';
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

  return serialized.replace(/"__AIRBAG_RAW_INT_(\d+)__"/g, (_match, idxStr: string) => {
    return placeholders[Number(idxStr)] ?? '0';
  });
}

function normalizeForDownstream(val: unknown): unknown {
  if (isRawIntSentinel(val)) return val.__airbagRawInt;
  if (Array.isArray(val)) return val.map(normalizeForDownstream);
  if (isPlainObject(val)) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] = normalizeForDownstream(v);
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
    if (typeof value === 'number' && !Number.isSafeInteger(value) && context?.source && UNSAFE_INT_RE.test(context.source)) {
      return context.source;
    }
    return value;
  });
  return { ok: true, hasDuplicateKeys: dup, parsed: normalizeForDownstream(parsed) };
}

function parseWithRawSentinels(rawJsonText: string): unknown {
  return JSON.parse(rawJsonText, (_key, value, context) => {
    if (typeof value === 'number' && !Number.isSafeInteger(value) && context?.source && UNSAFE_INT_RE.test(context.source)) {
      return { __airbagRawInt: context.source } satisfies RawIntSentinel;
    }
    return value;
  });
}

function getNestedValue(obj: Record<string, unknown>, path: string): { found: boolean; value: unknown } {
  const parts = path.split('.');
  let cur: unknown = obj;
  for (const part of parts) {
    if (!isPlainObject(cur) || !(part in cur)) return { found: false, value: undefined };
    cur = cur[part];
  }
  return { found: true, value: cur };
}

function deleteNestedKey(obj: Record<string, unknown>, path: string): void {
  const parts = path.split('.');
  let cur: unknown = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    if (!isPlainObject(cur)) return;
    cur = cur[parts[i]!];
  }
  if (isPlainObject(cur)) {
    delete cur[parts[parts.length - 1]!];
  }
}

function setNestedValue(obj: Record<string, unknown>, path: string, value: unknown): void {
  const parts = path.split('.');
  let cur: Record<string, unknown> = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    const part = parts[i]!;
    if (!isPlainObject(cur[part])) {
      cur[part] = {};
    }
    cur = cur[part] as Record<string, unknown>;
  }
  cur[parts[parts.length - 1]!] = value;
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
      const inner = current[op.from];
      if (!isPlainObject(inner)) {
        return { ok: false, reason: 'op_failed', detail: `Envelope key "${op.from}" missing or not an object` };
      }
      current = { ...inner };
      appliedOps.push(`unwrap:${op.from}`);
    } else if (op.op === 'rename') {
      if (!(op.from in current)) {
        return { ok: false, reason: 'op_failed', detail: `Source key "${op.from}" missing for rename` };
      }
      const next: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(current)) {
        next[k === op.from ? op.to : k] = v;
      }
      current = next;
      appliedOps.push(`rename:${op.from}->${op.to}`);
    } else if (op.op === 'move_path') {
      const src = getNestedValue(current, op.from);
      if (!src.found) {
        return { ok: false, reason: 'op_failed', detail: `Source path "${op.from}" missing for move_path` };
      }
      setNestedValue(current, op.to, src.value);
      deleteNestedKey(current, op.from);
      appliedOps.push(`move_path:${op.from}->${op.to}`);
    } else if (op.op === 'pick') {
      const next: Record<string, unknown> = {};
      for (const key of op.keys) {
        if (key in current) next[key] = current[key];
      }
      current = next;
      appliedOps.push(`pick:${op.keys.join(',')}`);
    } else if (op.op === 'default_null_opt') {
      if (!(op.path in current) || current[op.path] === undefined) {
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
