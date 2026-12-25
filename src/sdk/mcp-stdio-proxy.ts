import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { buildMcpDriftErrorResult, McpDriftGuard, type ToolDriftAlert } from './mcp-drift-guard.js';

export interface McpGuardCliArgs {
  shadow: boolean;
  minHealthySamples: number;
  emptyAlertThreshold: number;
  command: string;
  commandArgs: string[];
}

export function parseMcpGuardArgs(
  argv: string[]
): { ok: true; args: McpGuardCliArgs } | { ok: false; error: string } {
  let shadow = false;
  let minHealthySamples = 3;
  let emptyAlertThreshold = 1;

  const sepIdx = argv.indexOf('--');
  const flagPart = sepIdx === -1 ? argv : argv.slice(0, sepIdx);
  const cmdPart = sepIdx === -1 ? [] : argv.slice(sepIdx + 1);

  for (let i = 0; i < flagPart.length; i++) {
    const flag = flagPart[i]!;
    if (flag === '--shadow') shadow = true;
    else if (flag === '--min-healthy' && flagPart[i + 1]) minHealthySamples = Number(flagPart[++i]!);
    else if (flag === '--threshold' && flagPart[i + 1]) emptyAlertThreshold = Number(flagPart[++i]!);
    else return { ok: false, error: `Unknown or incomplete flag: ${flag}` };
  }

  if (!Number.isInteger(minHealthySamples) || minHealthySamples < 1 || minHealthySamples > 1000) {
    return { ok: false, error: `Invalid --min-healthy value: ${minHealthySamples}` };
  }
  if (!Number.isInteger(emptyAlertThreshold) || emptyAlertThreshold < 1 || emptyAlertThreshold > 100) {
    return { ok: false, error: `Invalid --threshold value: ${emptyAlertThreshold}` };
  }
  if (cmdPart.length === 0 || !cmdPart[0]) {
    return { ok: false, error: 'Missing target MCP server command after "--"' };
  }

  return {
    ok: true,
    args: {
      shadow,
      minHealthySamples,
      emptyAlertThreshold,
      command: cmdPart[0],
      commandArgs: cmdPart.slice(1),
    },
  };
}

interface PendingToolCall {
  toolName: string;
  args: Record<string, unknown>;
}

/**
 * Pure JSON-RPC line interceptor for MCP stdio transport.
 * Correlates `tools/call` request IDs with their responses and runs `McpDriftGuard`
 * with zero modification to non-drifted lines and zero stdout log pollution.
 */
export class McpJsonRpcInterceptor {
  private readonly guard: McpDriftGuard;
  private readonly mode: 'enforce' | 'shadow';
  private readonly maxInFlight: number;
  private readonly pending = new Map<string, PendingToolCall>();

  constructor(options: {
    guard: McpDriftGuard;
    mode?: 'enforce' | 'shadow';
    maxInFlight?: number;
  }) {
    this.guard = options.guard;
    this.mode = options.mode ?? 'enforce';
    this.maxInFlight = Math.max(10, options.maxInFlight ?? 1000);
  }

  inspectClientLine(line: string): string {
    if (!line.trim()) return line;
    try {
      const msg = JSON.parse(line) as {
        id?: string | number;
        method?: string;
        params?: { name?: unknown; arguments?: unknown };
      };
      if (
        msg.method === 'tools/call' &&
        (typeof msg.id === 'string' || typeof msg.id === 'number') &&
        typeof msg.params?.name === 'string'
      ) {
        const key = String(msg.id);
        if (!this.pending.has(key) && this.pending.size >= this.maxInFlight) {
          const oldest = this.pending.keys().next().value;
          if (oldest !== undefined) this.pending.delete(oldest);
        }
        const argsObj =
          msg.params.arguments && typeof msg.params.arguments === 'object' && !Array.isArray(msg.params.arguments)
            ? (msg.params.arguments as Record<string, unknown>)
            : {};
        this.pending.set(key, { toolName: msg.params.name, args: argsObj });
      }
    } catch {
      // Forward unparsed lines transparently
    }
    return line;
  }

  inspectServerLine(line: string): { line: string; alert: ToolDriftAlert | null } {
    if (!line.trim()) return { line, alert: null };
    try {
      const msg = JSON.parse(line) as {
        id?: string | number;
        result?: unknown;
        error?: unknown;
      };
      if (msg.id === undefined || msg.error !== undefined || !('result' in msg)) {
        return { line, alert: null };
      }
      const key = String(msg.id);
      const call = this.pending.get(key);
      if (!call) return { line, alert: null };
      this.pending.delete(key);

      const check = this.guard.observeResult(call.toolName, call.args, msg.result);
      if (!check.ok) {
        if (this.mode === 'enforce') {
          const rewritten = {
            ...msg,
            result: buildMcpDriftErrorResult(check.alert),
          };
          return { line: JSON.stringify(rewritten), alert: check.alert };
        }
        return { line, alert: check.alert };
      }
    } catch {
      // Forward non-JSON/malformed server lines transparently
    }
    return { line, alert: null };
  }
}

/**
 * Spawn any MCP stdio server behind McpDriftGuard.
 * All Airbag diagnostics go strictly to `stderr` so MCP `stdout` stays 100% pure JSON-RPC.
 */
export function runMcpStdioProxy(args: McpGuardCliArgs): Promise<number> {
  const mode = args.shadow ? 'shadow' : 'enforce';
  const guard = new McpDriftGuard({
    minHealthySamples: args.minHealthySamples,
    emptyAlertThreshold: args.emptyAlertThreshold,
    onAlert: (alert) => {
      process.stderr.write(
        JSON.stringify({
          ts: new Date().toISOString(),
          level: 'warn',
          entryPoint: 'mcp_guard',
          mode,
          event: 'mcp_drift_detected',
          ...alert,
        }) + '\n'
      );
    },
  });
  const interceptor = new McpJsonRpcInterceptor({ guard, mode });

  const child = spawn(args.command, args.commandArgs, {
    stdio: ['pipe', 'pipe', 'inherit'],
  });

  const clientRl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  clientRl.on('line', (line) => {
    const out = interceptor.inspectClientLine(line);
    if (child.stdin.writable) child.stdin.write(out + '\n');
  });
  clientRl.on('close', () => {
    if (child.stdin.writable) child.stdin.end();
  });

  const serverRl = createInterface({ input: child.stdout, crlfDelay: Infinity });
  serverRl.on('line', (line) => {
    const res = interceptor.inspectServerLine(line);
    process.stdout.write(res.line + '\n');
  });

  const forwardStop = () => {
    child.kill('SIGTERM');
  };
  process.on('SIGINT', forwardStop);
  process.on('SIGTERM', forwardStop);

  return new Promise((resolveExit) => {
    child.on('error', (err) => {
      process.stderr.write(
        JSON.stringify({
          ts: new Date().toISOString(),
          level: 'error',
          entryPoint: 'mcp_guard',
          event: 'child_spawn_error',
          message: err.message,
        }) + '\n'
      );
      resolveExit(1);
    });
    child.on('close', (code) => {
      clientRl.close();
      serverRl.close();
      resolveExit(code ?? 0);
    });
  });
}
