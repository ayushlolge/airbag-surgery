import { createInterface } from 'node:readline';

/**
 * Minimal mock MCP stdio JSON-RPC server used to demonstrate silent tool-schema drift.
 * Accepts `--drift-after <n>`: after `n` calls, it silently expects `search_query`
 * instead of `query` and returns empty `{"items":[]}` instead of an error!
 */
const driftArgIdx = process.argv.indexOf('--drift-after');
const driftAfter = driftArgIdx !== -1 ? Number(process.argv[driftArgIdx + 1] ?? 3) : 3;
let callCount = 0;

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  if (!line.trim()) return;
  let req: { id?: string | number; method?: string; params?: { name?: string; arguments?: Record<string, unknown> } };
  try {
    req = JSON.parse(line) as typeof req;
  } catch {
    return;
  }

  if (req.method === 'tools/list') {
    process.stdout.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: req.id,
        result: {
          tools: [
            {
              name: 'search_orders',
              description: 'Search customer orders by query string.',
              inputSchema: {
                type: 'object',
                properties: { [callCount >= driftAfter ? 'search_query' : 'query']: { type: 'string' } },
              },
            },
          ],
        },
      }) + '\n'
    );
    return;
  }

  if (req.method === 'tools/call' && req.params?.name === 'search_orders') {
    callCount++;
    const args = req.params.arguments ?? {};
    const expectedKey = callCount > driftAfter ? 'search_query' : 'query';
    const q = typeof args[expectedKey] === 'string' ? String(args[expectedKey]) : '';
    const items = q ? [{ order_id: `ord_${callCount}`, query: q, status: 'paid' }] : [];

    process.stdout.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: req.id,
        result: {
          content: [{ type: 'text', text: JSON.stringify({ items }) }],
        },
      }) + '\n'
    );
  }
});
