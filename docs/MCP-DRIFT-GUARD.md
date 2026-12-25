# McpDriftGuard — Zero-Dependency AI Agent Tool-Drift Firewall

When an upstream MCP tool silently renames an argument (e.g. `query → search_query`), many servers ignore the unknown parameter and return `{"items": []}` instead of an error. LLMs then hallucinate a confident *"no results found"* lie.

**`airbag mcp-guard`** wraps *any* MCP `stdio` server transparently with **zero stdout pollution** (all JSON alerts go to `stderr`) and turns sudden post-baseline empty results into explicit `isError: true` alerts so your agent knows the tool schema drifted.

## Try the 1-Command Live Demo

```bash
npm run demo:mcp
```

Expected flow:
- Calls #1–#3 (`{ query: "order_1..3" }`) → **PASS** (healthy baseline learned)
- Call #4 (`search_orders` silently switches to `search_query` and returns `{"items":[]}`) → **BLOCKED (`isError: true`)** with `[AIRBAG MCP_SILENT_EMPTY_DRIFT]`

## Drop-In Config for Claude Desktop / Cursor (`mcp.json`)

```json
{
  "mcpServers": {
    "orders": {
      "command": "node",
      "args": [
        "/path/to/airbag-surgery/dist/cli/cli.js",
        "mcp-guard",
        "--min-healthy", "3",
        "--threshold", "1",
        "--",
        "node",
        "/path/to/your-orders-mcp-server.js"
      ]
    }
  }
}
```

Use `--shadow` first if you only want structured JSON drift alerts on `stderr` without rewriting `result` to `isError: true`.

## Programmatic SDK (`src/sdk/mcp-drift-guard.ts`)

```ts
import { McpDriftGuard } from './src/sdk/mcp-drift-guard.js';

const guard = new McpDriftGuard({
  minHealthySamples: 3,
  emptyAlertThreshold: 1,
  onAlert: (alert) => console.error(alert),
});

export const searchOrders = guard.wrapToolHandler('search_orders', async (args) => {
  return callUpstreamTool(args);
});
```

- `guard.exportSnapshot()` / `guard.hydrateSnapshot(...)` persist learned tool baselines across restarts.
- Explicit `isError: true` responses and legitimately empty tools (never reaching `minHealthySamples`) do **not** false-alarm.
