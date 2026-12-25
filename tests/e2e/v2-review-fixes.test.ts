import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { DriftDetector } from '../../src/drift/detector.js';
import { sendAlertWebhook, validateAlertWebhookUrl } from '../../src/escalation/webhook-notifier.js';
import { StatePersistenceStore } from '../../src/persistence/store.js';
import { parsePolicyYaml } from '../../src/policy/loader.js';
import { checkUpstreamUrlAllowed, isPrivateOrReservedIp } from '../../src/policy/ssrf.js';
import { PiiTokenizer } from '../../src/policy/tokenizer.js';
import { AirbagProxy } from '../../src/proxy/proxy.js';
import { McpDriftGuard } from '../../src/sdk/mcp-drift-guard.js';
import { runCustomContractVerify } from '../../src/surgery/sandbox-runner.js';

const BASE_POLICY = parsePolicyYaml(readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8'));

describe('V2 Code Review Security & Correctness Regression Suite', () => {
  it('R1 (Critical): blocks webhook SSRF via localhost, trailing dot, credentials, and DNS rebinding', async () => {
    expect(validateAlertWebhookUrl('https://localhost/hook').allowed).toBe(false);
    expect(validateAlertWebhookUrl('https://localhost./hook').allowed).toBe(false);
    expect(validateAlertWebhookUrl('https://sub.localhost/hook').allowed).toBe(false);
    expect(validateAlertWebhookUrl('https://user:pass@hooks.slack.com/services/T/B/X').allowed).toBe(false);

    const dnsBlocked = await sendAlertWebhook(
      {
        webhookUrl: 'https://rebind.attacker.example/hook',
        dnsLookup: async () => [{ address: '169.254.169.254' }],
      },
      { issueNumber: 1, title: 't', severity: 'CRITICAL', endpointKey: 'POST /v1/charge', reason: 'r', url: '#1' }
    );
    expect(dnsBlocked.sent).toBe(false);
    expect(dnsBlocked.reason).toContain('169.254.169.254');

    // Extended IPv6 reserved ranges + credentialed upstream URL check
    expect(isPrivateOrReservedIp('fe90::1')).toBe(true);
    expect(isPrivateOrReservedIp('ff02::1')).toBe(true);
    expect(isPrivateOrReservedIp('64:ff9b::127.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('2002:7f00:0001::')).toBe(true);
    expect(isPrivateOrReservedIp('::127.0.0.1')).toBe(true);
    expect(
      checkUpstreamUrlAllowed(BASE_POLICY, 'http://user:pass@127.0.0.1:4100/v1/charge', {
        allowLoopbackFromAllowlist: true,
      }).allowed
    ).toBe(false);
  });

  it('R2 (Critical): blocks Node CLI flags (--env-file, -e, --import) and cwd-escaping scripts in runCustomContractVerify', () => {
    const dir = mkdtempSync(join(tmpdir(), 'airbag-r2-'));
    try {
      expect(runCustomContractVerify({ cwd: dir, args: ['--env-file=.env'] }).passed).toBe(false);
      expect(runCustomContractVerify({ cwd: dir, args: ['-e', 'console.log(1)'] }).passed).toBe(false);
      expect(runCustomContractVerify({ cwd: dir, args: ['--import', 'evil.mjs'] }).passed).toBe(false);
      expect(runCustomContractVerify({ cwd: dir, args: ['../outside.mjs'] }).passed).toBe(false);
      expect(runCustomContractVerify({ cwd: dir, args: ['notes.txt'] }).passed).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('R3 (Critical): shadow mode NEVER returns HTTP 422 on refused structural synthesis', async () => {
    const v1 = {
      charge_id: 'ch_s1',
      status: 'paid',
      amount: 49.99,
      currency: 'USD',
      user_phone: '+1-555-0198',
      created_at: 1735130000,
    };
    // Remove critical field `amount` -> synthesis MUST refuse, yet shadow mode MUST pass through untouched!
    const v2MissingAmount = {
      charge_id: 'ch_s1',
      status: 'paid',
      currency: 'USD',
      user_phone: '+1-555-0198',
      created_at: 1735130000,
    };

    const detector = new DriftDetector();
    detector.seedBaseline('POST /v1/charge', [v1], 200);
    const proxy = new AirbagProxy({
      policy: BASE_POLICY,
      upstreamBaseUrl: 'http://127.0.0.1:4100',
      detector,
      tokenizer: new PiiTokenizer('shadow-refuse'),
      mode: 'shadow',
      allowLoopbackFromAllowlist: true,
      fetchImpl: async () =>
        new Response(JSON.stringify(v2MissingAmount), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
    });

    const res = await proxy.forward({
      method: 'POST',
      path: '/v1/charge',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    });
    expect(res.status).toBe(200);
    expect(res.blocked).toBe(false);
    expect(res.headers['x-airbag-mode']).toBe('shadow');
    expect(res.headers['x-airbag-shadow-would-block']).toBeDefined();
    expect(proxy.getShadowReport().wouldBlockCount).toBe(1);
    expect(proxy.getDeadLetters()).toHaveLength(0);
  });

  it('R4 (Required): store rejects malformed rules, detector hydrates atomically and recomputes nonIntegerCount', () => {
    const dir = mkdtempSync(join(tmpdir(), 'airbag-r4-'));
    try {
      const snapPath = join(dir, 'bad.json');
      writeFileSync(
        snapPath,
        JSON.stringify({ version: 1, activeRules: [{ bogus: true }], retiredRules: [] }),
        'utf8'
      );
      expect(new StatePersistenceStore(snapPath).load()).toBeNull();

      const det = new DriftDetector();
      det.seedBaseline('POST /v1/charge', [{ charge_id: 'c1', amount: 10.5, currency: 'USD' }], 200);
      det.hydrateState({
        baselines: [det.getBaselineCohort('POST /v1/charge')!],
        numericStats: [
          {
            key: 'POST /v1/charge|amount|default',
            values: [...Array.from({ length: 500 }, () => 10.5), ...Array.from({ length: 500 }, () => 20)],
            nonIntegerCount: 9999, // bogus persisted count — must be recomputed from last 500 ints!
          },
        ],
        epochBaselines: [],
        enumBaselines: [],
      });
      expect(det.getStratumStats('POST /v1/charge', 'amount', 'default')?.decimalFraction).toBe(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('R5 (Nit): McpDriftGuard ignores explicit isError:true MCP responses', async () => {
    const guard = new McpDriftGuard({ minHealthySamples: 2, emptyAlertThreshold: 1 });
    await guard.call('fetch_doc', { id: '1' }, async () => ({ content: [{ type: 'text', text: '{"ok":true}' }] }));
    await guard.call('fetch_doc', { id: '2' }, async () => ({ content: [{ type: 'text', text: '{"ok":true}' }] }));
    const errRes = await guard.call('fetch_doc', { id: '3' }, async () => ({
      isError: true,
      content: [{ type: 'text', text: '' }],
    }));
    expect(errRes.ok).toBe(true);
    expect(errRes.alert).toBeNull();
  });
});
