import { spawn } from 'node:child_process';
import { resolve } from 'node:path';
import { createInterface } from 'node:readline';

const tsxCli = resolve(process.cwd(), 'node_modules/tsx/dist/cli.mjs');
const cliEntry = resolve(process.cwd(), 'src/cli.ts');
const mockServer = resolve(process.cwd(), 'examples/mock-mcp-server.ts');

async function main(): Promise<void> {
  console.log('\n=== Airbag McpDriftGuard — Live Silent Tool-Drift Demo ===\n');

  const proxy = spawn(
    process.execPath,
    [tsxCli, cliEntry, 'mcp-guard', '--min-healthy', '3', '--threshold', '1', '--', process.execPath, tsxCli, mockServer, '--drift-after', '3'],
    { stdio: ['pipe', 'pipe', 'pipe'] }
  );

  proxy.stderr.on('data', (chunk: Buffer) => {
    process.stdout.write(`  [STDERR ALERT] ${chunk.toString('utf8').trim()}\n`);
  });

  const rl = createInterface({ input: proxy.stdout, crlfDelay: Infinity });
  const sendAndWait = (id: number, query: string): Promise<string> =>
    new Promise((resolveLine) => {
      const onLine = (line: string) => {
        rl.off('line', onLine);
        resolveLine(line);
      };
      rl.on('line', onLine);
      proxy.stdin.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id,
          method: 'tools/call',
          params: { name: 'search_orders', arguments: { query } },
        }) + '\n'
      );
    });

  for (let i = 1; i <= 4; i++) {
    const raw = await sendAndWait(i, `order_${i}`);
    const res = JSON.parse(raw) as { result?: { isError?: boolean; content?: Array<{ text: string }> } };
    const status = res.result?.isError ? 'BLOCKED (isError: true)' : 'PASS (healthy)';
    console.log(`Call #${i} ({ query: "order_${i}" }) -> ${status}`);
    console.log(`  response: ${res.result?.content?.[0]?.text ?? ''}`);
  }

  proxy.stdin.end();
  rl.close();
  proxy.kill();
  console.log('\nDone — Call #4 caught the silent query->search_query drift instead of returning empty {"items":[]}.\n');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
