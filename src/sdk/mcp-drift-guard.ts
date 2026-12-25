export interface ToolDriftAlert {
  code: 'MCP_SILENT_EMPTY_DRIFT';
  toolName: string;
  argKeys: string[];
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

interface ToolStats {
  nonEmptyCount: number;
  consecutiveEmptyCount: number;
  lastArgKeys: string[];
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

export function isEmptyToolResult(value: unknown): boolean {
  if (value === null || value === undefined || value === '') return true;
  if (Array.isArray(value)) return value.length === 0;
  if (typeof value !== 'object') return false;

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

  // Handle common envelope shapes like `{ items: [] }`, `{ results: [] }`, `{ data: {} }`
  return keys.every((k) => {
    const v = obj[k];
    if (v === null || v === undefined || v === '') return true;
    if (Array.isArray(v)) return v.length === 0;
    if (typeof v === 'object') return Object.keys(v as Record<string, unknown>).length === 0;
    return false;
  });
}

/**
 * Lightweight zero-dependency guard for AI-agent MCP tool handlers.
 * Catches silent tool-schema drift where an upstream tool ignores renamed arguments
 * (e.g. `query -> search_query`) and returns empty `{}` / `[]` instead of HTTP 400,
 * without false-alarming on tools whose baseline is legitimately empty.
 */
export class McpDriftGuard {
  private readonly minHealthySamples: number;
  private readonly emptyAlertThreshold: number;
  private readonly maxTrackedTools: number;
  private readonly onAlert?: (alert: ToolDriftAlert) => void;
  private readonly stats = new Map<string, ToolStats>();

  constructor(options: McpDriftGuardOptions = {}) {
    this.minHealthySamples = options.minHealthySamples ?? 3;
    this.emptyAlertThreshold = options.emptyAlertThreshold ?? 1;
    this.maxTrackedTools = Math.max(1, options.maxTrackedTools ?? 500);
    this.onAlert = options.onAlert;
  }

  async call<T>(
    toolName: string,
    args: Record<string, unknown>,
    handler: (args: Record<string, unknown>) => Promise<T> | T
  ): Promise<McpGuardResult<T>> {
    const value = await handler(args);
    const argKeys = Object.keys(args).sort();

    let stat = this.stats.get(toolName);
    if (!stat) {
      if (this.stats.size >= this.maxTrackedTools) {
        const oldestKey = this.stats.keys().next().value;
        if (oldestKey !== undefined) this.stats.delete(oldestKey);
      }
      stat = { nonEmptyCount: 0, consecutiveEmptyCount: 0, lastArgKeys: argKeys };
      this.stats.set(toolName, stat);
    }

    if (isEmptyToolResult(value)) {
      stat.consecutiveEmptyCount++;
      if (
        stat.nonEmptyCount >= this.minHealthySamples &&
        stat.consecutiveEmptyCount >= this.emptyAlertThreshold
      ) {
        const alert: ToolDriftAlert = {
          code: 'MCP_SILENT_EMPTY_DRIFT',
          toolName,
          argKeys,
          baselineNonEmptyCount: stat.nonEmptyCount,
          consecutiveEmptyCount: stat.consecutiveEmptyCount,
          message: `Tool "${toolName}" returned empty result after ${stat.nonEmptyCount} non-empty baseline calls (args: ${argKeys.join(', ') || 'none'}). Possible silent argument-schema drift.`,
        };
        this.onAlert?.(alert);
        return { ok: false, value, alert };
      }
      return { ok: true, value, alert: null };
    }

    stat.nonEmptyCount++;
    stat.consecutiveEmptyCount = 0;
    stat.lastArgKeys = argKeys;
    return { ok: true, value, alert: null };
  }

  getToolStats(toolName: string): ToolStats | null {
    const s = this.stats.get(toolName);
    return s ? { ...s, lastArgKeys: [...s.lastArgKeys] } : null;
  }

  reset(): void {
    this.stats.clear();
  }
}
