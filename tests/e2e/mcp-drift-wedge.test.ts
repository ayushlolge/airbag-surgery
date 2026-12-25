import { spawn } from 'node:child_process';
import { resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { describe, expect, it } from 'vitest';
import { McpDriftGuard } from '../../src/sdk/mcp-drift-guard.js';
import { McpJsonRpcInterceptor, parseMcpGuardArgs } from '../../src/sdk/mcp-stdio-proxy.js';

describe('Wedge B — Standalone McpDriftGuard SDK & JSON-RPC stdio Firewall', () => {
  it('MB1: wrapToolHandler injects isError:true in enforce mode, preserves untouched in shadow, and round-trips snapshots', async () => {
    const guard = new McpDriftGuard({ minHealthySamples: 2, emptyAlertThreshold: 1 });
    let emptyNow = false;
    const wrapped = guard.wrapToolHandler('search_docs', async () => ({
      content: [{ type: 'text', text: emptyNow ? '{"items":[]}' : '{"items":[{"id":"d1"}]}' }],
    }));

    expect((await wrapped({ query: 'auth' })).isError).toBeUndefined();
    expect((await wrapped({ query: 'billing' })).isError).toBeUndefined();

    // Persist & hydrate into a fresh instance (cold restart!)
    const snap = guard.exportSnapshot();
    const guard2 = new McpDriftGuard({ minHealthySamples: 2, emptyAlertThreshold: 1 });
    guard2.hydrateSnapshot(snap);
    expect(guard2.getToolStats('search_docs')?.expectedArgKeys).toEqual(['query']);

    // Silent empty result with changed arg keys -> explicit isError:true + arg mismatch hint!
    emptyNow = true;
    const drifted = await guard2.wrapToolHandler('search_docs', async () => ({
      content: [{ type: 'text', text: '{"items":[]}' }],
    }))({ q: 'billing' });
    expect(drifted.isError).toBe(true);
    expect(drifted.content[0]!.text).toContain('MCP_SILENT_EMPTY_DRIFT');
    expect(drifted.content[0]!.text).toContain('differ from baseline [query]');

    // Shadow mode logs alert without rewriting result
    const shadowWrapped = guard.wrapToolHandler(
      'search_docs',
      async () => ({ content: [{ type: 'text', text: '{"items":[]}' }] }),
      'shadow'
    );
    const shadowRes = await shadowWrapped({ query: 'x' });
    expect(shadowRes.isError).toBeUndefined();
    expect(shadowRes.content[0]!.text).toBe('{"items":[]}');
  });

  it('MB2: parses mcp-guard CLI flags strictly and correlates JSON-RPC IDs cleanly', () => {
    expect(parseMcpGuardArgs([]).ok).toBe(false);
    expect(parseMcpGuardArgs(['--min-healthy', '0', '--', 'node', 's.js']).ok).toBe(false);
    expect(parseMcpGuardArgs(['--bogus', '--', 'node', 's.js']).ok).toBe(false);
    const parsed = parseMcpGuardArgs(['--shadow', '--min-healthy', '5', '--threshold', '2', '--', 'node', 'server.js']);
    expect(parsed.ok).toBe(true);

    const guard = new McpDriftGuard({ minHealthySamples: 1, emptyAlertThreshold: 1 });
    const ix = new McpJsonRpcInterceptor({ guard, mode: 'enforce' });
    // Healthy call #1
    ix.inspectClientLine(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'lookup', arguments: { id: 'a' } } }));
    const ok1 = ix.inspectServerLine(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: '{"found":true}' }] } }));
    expect(ok1.alert).toBeNull();
    // Unrelated tools/list response passes through untouched
    const listRes = ix.inspectServerLine(JSON.stringify({ jsonrpc: '2.0', id: 99, result: { tools: [] } }));
    expect(listRes.alert).toBeNull();
    // Error response passes through untouched
    ix.inspectClientLine(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'lookup', arguments: { id: 'b' } } }));
    const errRes = ix.inspectServerLine(JSON.stringify({ jsonrpc: '2.0', id: 2, error: { code: -32602, message: 'bad param' } }));
    expect(errRes.alert).toBeNull();
    // Drifted silent empty response #3 -> rewritten to isError:true
    ix.inspectClientLine(JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'lookup', arguments: { id: 'c' } } }));
    const driftRes = ix.inspectServerLine(JSON.stringify({ jsonrpc: '2.0', id: 3, result: { content: [{ type: 'text', text: '{}' }] } }));
    expect(driftRes.alert?.code).toBe('MCP_SILENT_EMPTY_DRIFT');
    expect((JSON.parse(driftRes.line) as { result: { isError: boolean } }).result.isError).toBe(true);
  });

  it('MB3: end-to-end stdio child process intercepts silent drift on mock-mcp-server without polluting stdout', async () => {
    const tsxCli = resolve(process.cwd(), 'node_modules/tsx/dist/cli.mjs');
    const cliEntry = resolve(process.cwd(), 'src/cli.ts');
    const mockServer = resolve(process.cwd(), 'examples/mock-mcp-server.ts');

    const child = spawn(
      process.execPath,
      [tsxCli, cliEntry, 'mcp-guard', '--min-healthy', '3', '--threshold', '1', '--', process.execPath, tsxCli, mockServer, '--drift-after', '3'],
      { stdio: ['pipe', 'pipe', 'pipe'] }
    );

    let stderrOut = '';
    child.stderr.on('data', (c: Buffer) => {
      stderrOut += c.toString('utf8');
    });

    const rl = createInterface({ input: child.stdout, crlfDelay: Infinity });
    const send = (id: number, query: string): Promise<{ result?: { isError?: boolean; content?: Array<{ text: string }> } }> =>
      new Promise((resLine) => {
        const onLine = (line: string) => {
          rl.off('line', onLine);
          resLine(JSON.parse(line) as { result?: { isError?: boolean; content?: Array<{ text: string }> } });
        };
        rl.on('line', onLine);
        child.stdin.write(
          JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'search_orders', arguments: { query } } }) + '\n'
        );
      });

    try {
      for (let i = 1; i <= 3; i++) {
        const r = await send(i, `ord_${i}`);
        expect(r.result?.isError).toBeUndefined();
        expect(r.result?.content?.[0]?.text).toContain(`ord_${i}`);
      }
      const drifted = await send(4, 'ord_4');
      expect(drifted.result?.isError).toBe(true);
      expect(drifted.result?.content?.[0]?.text).toContain('MCP_SILENT_EMPTY_DRIFT');
      expect(stderrOut).toContain('"event":"mcp_drift_detected"');
    } finally {
      child.stdin.end();
      rl.close();
      child.kill();
    }
  });
});
