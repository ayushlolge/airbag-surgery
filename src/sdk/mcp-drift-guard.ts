export interface ToolDriftAlert {
  code: 'MCP_SILENT_EMPTY_DRIFT';
  toolName: string;
  argKeys: string[];
  expectedArgKeys: string[];
  baselineNonEmptyCount: number;
  consecutiveEmptyCount: number;
  message: string;
}

export type McpGuardResult<T> =
  | { ok: true; value: T; alert: null }
  | { ok: false; value: T; alert: ToolDriftAlert };

export interface McpDriftGuardOptions {
  minHealthySamples?: number;
  emptyAlertThreshold?: number;
  maxTrackedTools?: number;
  onAlert?: (alert: ToolDriftAlert) => void;
}

export interface ToolStats {
  nonEmptyCount: number;
  consecutiveEmptyCount: number;
  lastArgKeys: string[];
  expectedArgKeys: string[];
}

export interface McpCallToolResult {
  content: Array<{ type: 'text'; text: string }>;
  isError?: boolean;
}

function isEmptyJsonText(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed) return true;
  if (trimmed === '{}' || trimmed === '[]' || trimmed === 'null') return true;
  try {
    const parsed: unknown = JSON.parse(trimmed);
    return isEmptyToolResult(parsed);
  } catch {
    return false;
  }
}

function isEmptyToolResultInner(value: unknown, seen: WeakSet<object>, depth: number): boolean {
  if (value === null || value === undefined || value === '') return true;
  if (Array.isArray(value)) return value.length === 0;
  if (typeof value !== 'object') return false;
  if (value instanceof Date || value instanceof RegExp) return false;
  if (depth > 8 || seen.has(value)) return false;
  seen.add(value);

  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length === 0) return true;

  // Handle MCP CallToolResult `{ content: [{ type: 'text', text: '{}' }] }`
  // Skip explicit error tool responses (`isError: true`) — errors are not silent empty drift.
  if (obj.isError === true) return false;
  if (Array.isArray(obj.content)) {
    if (obj.content.length === 0) return true;
    const allEmptyBlocks = obj.content.every((block) => {
      if (block === null || typeof block !== 'object') return false;
      const b = block as { type?: unknown; text?: unknown };
      return b.type === 'text' && typeof b.text === 'string' && isEmptyJsonText(b.text);
    });
    if (allEmptyBlocks) return true;
  }

  // Handle nested envelope shapes like `{ data: { items: [] } }`, `{ results: { rows: [] } }`
  return keys.every((k) => isEmptyToolResultInner(obj[k], seen, depth + 1));
}

export function isEmptyToolResult(value: unknown): boolean {
  return isEmptyToolResultInner(value, new WeakSet<object>(), 0);
}

export function buildMcpDriftErrorResult(alert: ToolDriftAlert): McpCallToolResult {
  return {
    isError: true,
    content: [
      {
        type: 'text',
        text: `[AIRBAG ${alert.code}] ${alert.message} Do NOT treat this empty response as "no results found"; inspect the upstream tool schema.`,
      },
    ],
  };
}

/**
 * Lightweight zero-dependency guard for AI-agent MCP tool handlers & stdio proxies.
 * Catches silent tool-schema drift where an upstream tool ignores renamed arguments
 * (e.g. `query -> search_query`) and returns empty `{}` / `[]` instead of an error,
 * without false-alarming on tools whose baseline is legitimately empty.
 */
export class McpDriftGuard {
  private readonly minHealthySamples: number;
  private readonly emptyAlertThreshold: number;
  private readonly maxTrackedTools: number;
  private readonly onAlert?: (alert: ToolDriftAlert) => void;
  private readonly stats = new Map<string, ToolStats>();

  constructor(options: McpDriftGuardOptions = {}) {
    this.minHealthySamples = Math.max(1, options.minHealthySamples ?? 3);
    this.emptyAlertThreshold = Math.max(1, options.emptyAlertThreshold ?? 1);
    this.maxTrackedTools = Math.max(1, options.maxTrackedTools ?? 500);
    this.onAlert = options.onAlert;
  }

  observeResult<T>(toolName: string, args: Record<string, unknown>, value: T): McpGuardResult<T> {
    const argKeys = Object.keys(args).sort();
    let stat = this.stats.get(toolName);
    if (stat) {
      // Refresh LRU position so active healthy tools aren't evicted by one-off tools.
      this.stats.delete(toolName);
      this.stats.set(toolName, stat);
    } else {
      if (this.stats.size >= this.maxTrackedTools) {
        const oldestKey = this.stats.keys().next().value;
        if (oldestKey !== undefined) this.stats.delete(oldestKey);
      }
      stat = { nonEmptyCount: 0, consecutiveEmptyCount: 0, lastArgKeys: argKeys, expectedArgKeys: [] };
      this.stats.set(toolName, stat);
    }

    if (isEmptyToolResult(value)) {
      stat.consecutiveEmptyCount++;
      if (
        stat.nonEmptyCount >= this.minHealthySamples &&
        stat.consecutiveEmptyCount >= this.emptyAlertThreshold
      ) {
        const argHint =
          stat.expectedArgKeys.length > 0 && stat.expectedArgKeys.join(',') !== argKeys.join(',')
            ? ` (caller args [${argKeys.join(', ') || 'none'}] differ from baseline [${stat.expectedArgKeys.join(', ')}])`
            : ` (args: ${argKeys.join(', ') || 'none'})`;
        const alert: ToolDriftAlert = {
          code: 'MCP_SILENT_EMPTY_DRIFT',
          toolName,
          argKeys,
          expectedArgKeys: [...stat.expectedArgKeys],
          baselineNonEmptyCount: stat.nonEmptyCount,
          consecutiveEmptyCount: stat.consecutiveEmptyCount,
          message: `Tool "${toolName}" returned empty result after ${stat.nonEmptyCount} non-empty baseline calls${argHint}. Possible silent argument-schema drift.`,
        };
        this.onAlert?.(alert);
        return { ok: false, value, alert };
      }
      return { ok: true, value, alert: null };
    }

    stat.nonEmptyCount++;
    stat.consecutiveEmptyCount = 0;
    stat.lastArgKeys = argKeys;
    if (stat.expectedArgKeys.length === 0 && argKeys.length > 0) {
      stat.expectedArgKeys = [...argKeys];
    }
    return { ok: true, value, alert: null };
  }

  async call<T>(
    toolName: string,
    args: Record<string, unknown>,
    handler: (args: Record<string, unknown>) => Promise<T> | T
  ): Promise<McpGuardResult<T>> {
    const value = await handler(args);
    return this.observeResult(toolName, args, value);
  }

  /**
   * Drop-in wrapper for MCP SDK tool handlers. On silent empty drift, converts the
   * empty payload into an explicit `isError: true` MCP CallToolResult so agents never
   * hallucinate "no results found".
   */
  wrapToolHandler(
    toolName: string,
    handler: (args: Record<string, unknown>) => Promise<McpCallToolResult> | McpCallToolResult,
    mode: 'enforce' | 'shadow' = 'enforce'
  ): (args: Record<string, unknown>) => Promise<McpCallToolResult> {
    return async (args: Record<string, unknown>) => {
      const res = await this.call(toolName, args, handler);
      if (!res.ok && mode === 'enforce') {
        return buildMcpDriftErrorResult(res.alert);
      }
      return res.value;
    };
  }

  exportSnapshot(): Array<{ toolName: string; stats: ToolStats }> {
    return [...this.stats.entries()].map(([toolName, s]) => ({
      toolName,
      stats: {
        nonEmptyCount: s.nonEmptyCount,
        consecutiveEmptyCount: s.consecutiveEmptyCount,
        lastArgKeys: [...s.lastArgKeys],
        expectedArgKeys: [...s.expectedArgKeys],
      },
    }));
  }

  hydrateSnapshot(snapshot: Array<{ toolName: string; stats: ToolStats }>): void {
    this.stats.clear();
    if (!Array.isArray(snapshot)) return;
    for (const entry of snapshot.slice(-this.maxTrackedTools)) {
      if (!entry || typeof entry.toolName !== 'string' || !entry.stats) continue;
      this.stats.set(entry.toolName, {
        nonEmptyCount: Math.max(0, Number(entry.stats.nonEmptyCount) || 0),
        consecutiveEmptyCount: Math.max(0, Number(entry.stats.consecutiveEmptyCount) || 0),
        lastArgKeys: Array.isArray(entry.stats.lastArgKeys) ? entry.stats.lastArgKeys.map(String) : [],
        expectedArgKeys: Array.isArray(entry.stats.expectedArgKeys) ? entry.stats.expectedArgKeys.map(String) : [],
      });
    }
  }

  getToolStats(toolName: string): ToolStats | null {
    const s = this.stats.get(toolName);
    return s
      ? {
          ...s,
          lastArgKeys: [...s.lastArgKeys],
          expectedArgKeys: [...s.expectedArgKeys],
        }
      : null;
  }

  reset(): void {
    this.stats.clear();
  }
}
