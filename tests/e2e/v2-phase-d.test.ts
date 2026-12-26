import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { DriftDetector } from '../../src/drift/detector.js';
import { parsePolicyYaml } from '../../src/policy/loader.js';
import { PiiTokenizer } from '../../src/policy/tokenizer.js';
import { AirbagProxy } from '../../src/proxy/proxy.js';
import { McpDriftGuard } from '../../src/sdk/mcp-drift-guard.js';

const BASE_POLICY = parsePolicyYaml(readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8'));

describe('V2 Phase D — Nested Depth-2 Drift, Container Security Files & MCP Drift Guard', () => {
  it('D1: diffs depth-2 nested plain objects and heals customer.phone -> buyer.mobile end-to-end via move_path', async () => {
    const policy = {
      ...BASE_POLICY,
      endpoints: {
        ...BASE_POLICY.endpoints,
        'POST /v1/charge': {
          ...BASE_POLICY.endpoints['POST /v1/charge']!,
          safe_to_auto_shim: ['customer.phone'],
        },
      },
    };
    const v1 = {
      charge_id: 'ch_nest_1',
      status: 'paid',
      amount: 49.99,
      currency: 'USD',
      customer: { phone: '+1-555-0198', profile: { tier: 'gold', deep: { level: 3 } } },
      tooDeep: { d1: { d2: { d3: { d4: { d5: { d6: { d7: 1 } } } } } } },
      items: [{ sku: 'A1', qty: 1 }], // arrays must NEVER be flattened
    };
    const v2 = {
      charge_id: 'ch_nest_1',
      status: 'paid',
      amount: 49.99,
      currency: 'USD',
      buyer: { mobile: '+1-555-0198' },
      customer: { profile: { tier: 'gold', deep: { level: 3 } } },
      tooDeep: { d1: { d2: { d3: { d4: { d5: { d6: { d7: 1 } } } } } } },
      items: [{ sku: 'A1', qty: 1 }],
    };

    const detector = new DriftDetector();
    const cohort = detector.seedBaseline('POST /v1/charge', [v1], 200);
    expect(cohort.leaves['customer.phone']?.format).toBe('e164_phone');
    expect(cohort.leaves['customer.profile.tier']?.type).toBe('string'); // depth 2 flattened
    expect(cohort.leaves['customer.profile.deep.level']?.type).toBe('number'); // depth 3 flattened (MAX_LEAF_DEPTH=6)
    expect(cohort.leaves['tooDeep.d1.d2.d3.d4.d5.d6']?.type).toBe('object'); // depth 7 NOT flattened!
    expect(cohort.leaves['items']?.type).toBe('array');

    const proxy = new AirbagProxy({
      policy,
      upstreamBaseUrl: 'http://127.0.0.1:4100',
      detector,
      tokenizer: new PiiTokenizer('nested-e2e'),
      allowLoopbackFromAllowlist: true,
      fetchImpl: async () =>
        new Response(JSON.stringify(v2), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
    });

    const res = await proxy.forward({
      method: 'POST',
      path: '/v1/charge',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD' }),
    });
    expect(res.shimmed).toBe(true);
    const rules = proxy.getAllRules();
    expect(rules).toHaveLength(1);
    expect(rules[0]!.response_ops).toContainEqual({
      op: 'move_path',
      from: 'buyer.mobile',
      to: 'customer.phone',
    });
    const parsed = JSON.parse(res.body) as { customer: { phone: string } };
    expect(parsed.customer.phone).toBe('+1-555-0198');
  });

  it('D2: Dockerfile runs non-root node user with healthcheck and no secrets baked in', () => {
    const dfPath = resolve(process.cwd(), 'Dockerfile');
    const dcPath = resolve(process.cwd(), 'docker-compose.yml');
    const diPath = resolve(process.cwd(), '.dockerignore');
    expect(existsSync(dfPath)).toBe(true);
    expect(existsSync(dcPath)).toBe(true);
    expect(existsSync(diPath)).toBe(true);

    const df = readFileSync(dfPath, 'utf8');
    expect(df).toContain('FROM node:22-slim AS builder');
    expect(df).toContain('USER node');
    expect(df).toContain('HEALTHCHECK');
    expect(df).toContain('/api/health');
    expect(df).not.toMatch(/GITHUB_TOKEN|OPENAI_API_KEY|AIRBAG_ADMIN_TOKEN/);
  });

  it('D3: McpDriftGuard catches sudden silent empty drift after healthy baseline without false-alarming on empty tools', async () => {
    const alerts: string[] = [];
    const guard = new McpDriftGuard({
      minHealthySamples: 3,
      emptyAlertThreshold: 1,
      onAlert: (a) => alerts.push(a.code),
    });

    // Healthy baseline tool returns non-empty items 3 times
    for (let i = 0; i < 3; i++) {
      const ok = await guard.call('search_orders', { query: `order_${i}` }, async () => ({
        items: [{ id: `ord_${i}` }],
      }));
      expect(ok.ok).toBe(true);
      expect(ok.alert).toBeNull();
    }

    // Upstream renames `query` -> `search_query` and silently returns empty {}
    const drifted = await guard.call('search_orders', { query: 'order_4' }, async () => ({}));
    expect(drifted.ok).toBe(false);
    expect(drifted.alert?.code).toBe('MCP_SILENT_EMPTY_DRIFT');
    expect(drifted.alert?.argKeys).toEqual(['query']);
    expect(alerts).toEqual(['MCP_SILENT_EMPTY_DRIFT']);

    // Also catches MCP CallToolResult empty JSON text block
    const driftedMcp = await guard.call('search_orders', { query: 'order_5' }, async () => ({
      content: [{ type: 'text', text: '[]' }],
    }));
    expect(driftedMcp.ok).toBe(false);
    expect(driftedMcp.alert?.consecutiveEmptyCount).toBe(2);

    // Legitimately empty tool (never had 3 non-empty results) MUST NOT false-alarm
    for (let i = 0; i < 5; i++) {
      const legitEmpty = await guard.call('list_open_incidents', { env: 'prod' }, async () => []);
      expect(legitEmpty.ok).toBe(true);
      expect(legitEmpty.alert).toBeNull();
    }
  });
});
