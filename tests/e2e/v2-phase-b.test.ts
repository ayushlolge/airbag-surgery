import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { createStandaloneProxyServer, parseProxyCliArgs } from '../../src/cli/proxy-cmd.js';
import { EscalationBot } from '../../src/escalation/bot.js';
import { sendAlertWebhook, validateAlertWebhookUrl } from '../../src/escalation/webhook-notifier.js';
import { createControlPlaneServer } from '../../src/server/index.js';
import { createVendorServer } from '../../src/vendor/server.js';

describe('V2 Phase B — Standalone CLI Proxy, Shadow Pilot Report & Alert Webhooks', () => {
  it('B1: parses CLI proxy flags, rejects unallowlisted upstream, and proxies live in shadow mode', async () => {
    expect(parseProxyCliArgs([]).ok).toBe(false);
    const parsed = parseProxyCliArgs(['--upstream', 'http://127.0.0.1:4100', '--port', '0', '--shadow', '--allow-loopback']);
    expect(parsed.ok).toBe(true);

    // Reject unallowlisted upstream
    await expect(
      createStandaloneProxyServer({
        policyPath: 'airbag.policy.yaml',
        upstreamUrl: 'https://evil.example.com',
        port: 0,
        host: '127.0.0.1',
        shadow: true,
        allowLoopback: false,
      })
    ).rejects.toThrow(/upstream/);

    const vendor = createVendorServer();
    await vendor.app.listen({ port: 0, host: '127.0.0.1' });
    const vAddr = vendor.app.server.address();
    const vPort = typeof vAddr === 'object' && vAddr ? vAddr.port : 0;
    expect(vPort).toBeGreaterThan(0);

    const tempDir = mkdtempSync(join(tmpdir(), 'airbag-v2b-'));
    const tempPolicyPath = join(tempDir, 'policy.yaml');
    const baseYaml = readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8');
    const patchedYaml = baseYaml.replace(
      'upstream_allowlist:',
      `upstream_allowlist:\n  - http://127.0.0.1:${vPort}`
    );
    writeFileSync(tempPolicyPath, patchedYaml, 'utf8');

    const standalone = await createStandaloneProxyServer({
      policyPath: tempPolicyPath,
      upstreamUrl: `http://127.0.0.1:${vPort}`,
      port: 0,
      host: '127.0.0.1',
      shadow: true,
      allowLoopback: true,
    });
    try {
      const health = (await (await fetch(`${standalone.url}/_airbag/health`)).json()) as {
        ok: boolean;
        mode: string;
        llmCallsInHotPath: number;
      };
      expect(health.ok).toBe(true);
      expect(health.mode).toBe('shadow');
      expect(health.llmCallsInHotPath).toBe(0);

      const payRes = await fetch(`${standalone.url}/v1/charge`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Idempotency-Key': 'idem_b1_live' },
        body: JSON.stringify({ amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' }),
      });
      expect(payRes.status).toBe(200);

      const metricsText = await (await fetch(`${standalone.url}/_airbag/metrics`)).text();
      expect(metricsText).toContain('airbag_llm_hot_path_calls_total 0');

      const mdReport = await (await fetch(`${standalone.url}/_airbag/shadow-report?format=markdown`)).text();
      expect(mdReport).toContain('## Airbag Shadow Pilot Report');
    } finally {
      await standalone.app.close();
      await vendor.close();
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('B2: /api/shadow/report returns accurate JSON and Markdown summaries', async () => {
    const cp = await createControlPlaneServer({ vendorPort: 0 });
    await cp.app.listen({ port: 0, host: '127.0.0.1' });
    const addr = cp.app.server.address();
    const url = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`;
    try {
      await fetch(`${url}/api/proxy/mode`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'shadow' }),
      });
      await fetch(`${url}/api/vendor/mode`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'v2_structural' }),
      });
      await fetch(`${url}/api/checkout/pay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ amount: 49.99, currency: 'USD' }),
      });
      await fetch(`${url}/api/vendor/mode`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'v2_semantic' }),
      });
      await fetch(`${url}/api/checkout/pay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ amount: 49.99, currency: 'USD' }),
      });

      const jsonRep = (await (await fetch(`${url}/api/shadow/report`)).json()) as {
        mode: string;
        wouldShimCount: number;
        wouldBlockCount: number;
        markdownSummary: string;
      };
      expect(jsonRep.mode).toBe('shadow');
      expect(jsonRep.wouldShimCount).toBe(1);
      expect(jsonRep.wouldBlockCount).toBe(1);

      const mdRep = await (await fetch(`${url}/api/shadow/report?format=markdown`)).text();
      expect(mdRep).toContain('## Airbag Shadow Pilot Report');
      expect(mdRep).toContain('Would auto-shim: **1**');
      expect(mdRep).toContain('Would block (semantic/safety): **1**');
    } finally {
      await cp.close();
    }
  });

  it('B3: alert webhook blocks SSRF/HTTP URLs and fires once on new Issue (not duplicates)', async () => {
    expect(validateAlertWebhookUrl('http://169.254.169.254/latest/meta-data/').allowed).toBe(false);
    expect(validateAlertWebhookUrl('http://hooks.example.com/alert').allowed).toBe(false);
    expect(validateAlertWebhookUrl('https://hooks.slack.com/services/T0/B0/X').allowed).toBe(true);

    const blockedRes = await sendAlertWebhook(
      { webhookUrl: 'http://10.0.0.1/internal' },
      { issueNumber: 1, title: 't', severity: 'CRITICAL', endpointKey: 'POST /v1/charge', reason: 'r', url: '#1' }
    );
    expect(blockedRes.sent).toBe(false);

    const mockFetch = vi.fn<typeof fetch>().mockResolvedValue(new Response('ok', { status: 200 }));
    const bot = new EscalationBot({
      alertWebhook: {
        webhookUrl: 'https://hooks.slack.com/services/T0/B0/X',
        fetchImpl: mockFetch,
      },
    });
    const drift = {
      eventId: 'e1',
      signature: 'sig_once',
      endpointKey: 'POST /v1/charge',
      kind: 'semantic_magnitude' as const,
      severity: 'CRITICAL' as const,
      timestamp: new Date().toISOString(),
      baselineCohortId: 'v1',
      observedCohortId: 'v2',
      envelopeDetected: null,
      routeMovedTo: null,
      removedPaths: [],
      addedPaths: [],
      typeChanges: [],
      sanitizedSample: { amount: 4999 },
    };
    await bot.escalate({ drift, reason: '100x' });
    await bot.escalate({ drift, reason: '100x' }); // deduplicated — MUST NOT re-page Slack!
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });
});
