import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { createStandaloneProxyServer, parseProxyCliArgs } from '../../src/cli/proxy-cmd.js';
import { DriftDetector } from '../../src/drift/detector.js';
import { EscalationBot } from '../../src/escalation/bot.js';
import { createLogger, formatOverheadHistogramPrometheus, getOrCreateRequestId } from '../../src/observability/logger.js';
import { parsePolicyYaml } from '../../src/policy/loader.js';
import { PiiTokenizer } from '../../src/policy/tokenizer.js';
import { AirbagProxy } from '../../src/proxy/proxy.js';
import { createVendorServer } from '../../src/vendor/server.js';

const BASE_POLICY = parsePolicyYaml(readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8'));

describe('Stage 1 — Installable Shadow Pilot CLI, Nested Semantic Guards & Observability', () => {
  it('S1.1: structured JSON logger redacts secrets, sanitizes x-request-id, and emits bounded RED histogram', () => {
    expect(getOrCreateRequestId({ 'x-request-id': 'req_abc-123' })).toBe('req_abc-123');
    // Reject CRLF / invalid chars (log injection protection)
    const fallback = getOrCreateRequestId({ 'x-request-id': 'bad\r\ninjected' });
    expect(fallback).toMatch(/^[0-9a-f-]{36}$/);

    const lines: string[] = [];
    const logger = createLogger('cli_proxy', (l) => lines.push(l));
    logger.child('req_1').info('proxy_forward', {
      status: 200,
      authorization: 'Bearer secret_must_redact',
      github_token: 'ghp_must_redact',
    });
    expect(lines).toHaveLength(1);
    const parsed = JSON.parse(lines[0]!) as Record<string, unknown>;
    expect(parsed.entryPoint).toBe('cli_proxy');
    expect(parsed.requestId).toBe('req_1');
    expect(parsed.event).toBe('proxy_forward');
    expect(parsed.authorization).toBe('[REDACTED]');
    expect(parsed.github_token).toBe('[REDACTED]');

    const hist = formatOverheadHistogramPrometheus([0.2, 0.8, 3.5, 12.0]).join('\n');
    expect(hist).toContain('airbag_proxy_overhead_ms_bucket{le="0.25"} 1');
    expect(hist).toContain('airbag_proxy_overhead_ms_bucket{le="1"} 2');
    expect(hist).toContain('airbag_proxy_overhead_ms_bucket{le="+Inf"} 4');
    expect(hist).toContain('airbag_proxy_overhead_ms_count 4');
  });

  it('S1.2: shadow-compiled rules stay staged and never go live until explicitly promoted', async () => {
    const v1 = {
      charge_id: 'ch_st_1',
      status: 'paid',
      amount: 49.99,
      currency: 'USD',
      user_phone: '+1-555-0198',
      created_at: 1735130000,
    };
    const v2 = {
      data: {
        charge_id: 'ch_st_1',
        status: 'paid',
        amount: 49.99,
        currency: 'USD',
        customer_mobile: '+1-555-0198',
        created_at: 1735130000,
      },
    };
    const detector = new DriftDetector();
    detector.seedBaseline('POST /v1/charge', [v1], 200);

    const proxy = new AirbagProxy({
      policy: BASE_POLICY,
      upstreamBaseUrl: 'http://127.0.0.1:4100',
      detector,
      tokenizer: new PiiTokenizer('staged-shadow'),
      mode: 'shadow',
      allowLoopbackFromAllowlist: true,
      fetchImpl: async () => new Response(JSON.stringify(v2), { status: 200, headers: { 'content-type': 'application/json' } }),
    });

    const r1 = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(r1.shimmed).toBe(false);
    expect(r1.headers['x-airbag-mode']).toBe('shadow');
    expect(proxy.getAllRules()).toHaveLength(0);
    expect(proxy.getStagedShadowRules()).toHaveLength(1);
    expect(proxy.getShadowReport().wouldShimCount).toBe(1);

    // Flipping shadow -> enforce must NOT silently activate the unpromoted staged rule!
    proxy.setMode('enforce');
    expect(proxy.getAllRules()).toHaveLength(0);

    // Explicit promotion activates the rule cleanly
    const promoted = proxy.promoteShadowRule('POST /v1/charge');
    expect(promoted).not.toBeNull();
    expect(proxy.getStagedShadowRules()).toHaveLength(0);
    expect(proxy.getAllRules()).toHaveLength(1);
    const r2 = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(r2.shimmed).toBe(true);
  });

  it('S1.3: DriftDetector catches depth-2 nested semantic magnitude (100x) and epoch shifts', () => {
    const det = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['payment.currency'], maxMedianRatio: 5.0 } },
    });
    const seed = Array.from({ length: 50 }, (_, i) => ({
      id: `ord_${i}`,
      payment: { amount: 49.99, currency: 'USD' },
      meta: { created_at: 1735130000 + i },
    }));
    det.seedBaseline('POST /v1/charge', seed, 200);

    // Nested 100x USD jump + nested epoch s -> ms jump!
    const events = det.observe(
      'POST /v1/charge',
      { id: 'ord_99', payment: { amount: 4999, currency: 'USD' }, meta: { created_at: 1735130000000 } },
      { statusCode: 200 }
    );
    expect(events.some((e) => e.kind === 'semantic_magnitude' && e.semanticDetails?.field === 'payment.amount')).toBe(true);
    expect(events.some((e) => e.kind === 'semantic_epoch' && e.semanticDetails?.field === 'meta.created_at')).toBe(true);
  });

  it('S1.4: standalone proxy supports --seed, --state persistence, --admin-token, x-request-id & RED histogram', async () => {
    const vendor = createVendorServer();
    await vendor.app.listen({ port: 0, host: '127.0.0.1' });
    const vAddr = vendor.app.server.address();
    const vPort = typeof vAddr === 'object' && vAddr ? vAddr.port : 0;

    const dir = mkdtempSync(join(tmpdir(), 'airbag-s1-'));
    const policyPath = join(dir, 'policy.yaml');
    const seedPath = join(dir, 'seed.json');
    const statePath = join(dir, 'state.json');

    const baseYaml = readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8');
    writeFileSync(policyPath, baseYaml.replace('upstream_allowlist:', `upstream_allowlist:\n  - http://127.0.0.1:${vPort}`), 'utf8');
    writeFileSync(
      seedPath,
      JSON.stringify({
        'POST /v1/charge': Array.from({ length: 50 }, (_, i) => ({
          charge_id: `ch_${i}`,
          status: 'paid',
          amount: 49.99,
          currency: 'USD',
          user_phone: '+1-555-0198',
          created_at: 1735130000 + i,
        })),
      }),
      'utf8'
    );

    const parsed = parseProxyCliArgs([
      '--policy', policyPath,
      '--upstream', `http://127.0.0.1:${vPort}`,
      '--port', '0',
      '--seed', seedPath,
      '--state', statePath,
      '--admin-token', 'pilot-secret-token',
      '--shadow',
      '--allow-loopback',
    ]);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;

    const logs: string[] = [];
    const srv = await createStandaloneProxyServer(parsed.args, { logSink: (l) => logs.push(l) });
    try {
      // /_airbag/health stays public
      expect((await fetch(`${srv.url}/_airbag/health`)).status).toBe(200);
      // Admin endpoints require Bearer token
      expect((await fetch(`${srv.url}/_airbag/metrics`)).status).toBe(401);
      expect((await fetch(`${srv.url}/_airbag/shadow-report`)).status).toBe(401);

      // Forward a request with custom x-request-id
      const payRes = await fetch(`${srv.url}/v1/charge`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Idempotency-Key': 'idem_s1_1',
          'x-request-id': 'pilot-req-001',
        },
        body: JSON.stringify({ amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' }),
      });
      expect(payRes.status).toBe(200);
      expect(payRes.headers.get('x-request-id')).toBe('pilot-req-001');

      const metricsRes = await fetch(`${srv.url}/_airbag/metrics`, {
        headers: { Authorization: 'Bearer pilot-secret-token' },
      });
      expect(metricsRes.status).toBe(200);
      const metricsText = await metricsRes.text();
      expect(metricsText).toContain('airbag_proxy_overhead_ms_bucket');
      expect(metricsText).toContain('airbag_staged_shadow_rules 0');

      expect(logs.some((l) => l.includes('"requestId":"pilot-req-001"') && l.includes('"event":"proxy_forward"'))).toBe(true);
    } finally {
      await srv.app.close();
      await vendor.close();
    }

    // Verify state snapshot written cleanly on close
    expect(existsSync(statePath)).toBe(true);
    rmSync(dir, { recursive: true, force: true });
  });

  it('S1.5: EscalationBot surfaces webhook delivery failures via onWebhookFailure', async () => {
    const failures: Array<{ issueNumber: number; endpointKey: string; reason: string }> = [];
    const bot = new EscalationBot({
      alertWebhook: {
        webhookUrl: 'http://169.254.169.254/latest/meta-data/',
      },
      onWebhookFailure: (info) => failures.push(info),
    });
    await bot.escalate({
      drift: {
        eventId: 'e_wf',
        signature: 'sig_wf',
        endpointKey: 'POST /v1/charge',
        kind: 'semantic_magnitude',
        severity: 'CRITICAL',
        timestamp: new Date().toISOString(),
        baselineCohortId: 'v1',
        observedCohortId: 'v2',
        envelopeDetected: null,
        routeMovedTo: null,
        removedPaths: [],
        addedPaths: [],
        typeChanges: [],
        sanitizedSample: { amount: 4999 },
      },
      reason: '100x shift',
    });
    expect(failures).toHaveLength(1);
    expect(failures[0]!.endpointKey).toBe('POST /v1/charge');
  });
});
