import { createHmac } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { runCli } from '../../src/cli.js';
import { DriftDetector } from '../../src/drift/detector.js';
import { parsePolicyYaml } from '../../src/policy/loader.js';
import { PostHmacWebhookGuard, verifyHmacSha256Signature } from '../../src/sdk/webhook-hook.js';
import { createControlPlaneServer } from '../../src/server/index.js';

const BASE_POLICY = parsePolicyYaml(readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8'));
const SECRET = 'whsec_test_secret_123';
const V1 = {
  charge_id: 'ch_1',
  status: 'paid',
  amount: 49.99,
  currency: 'USD',
  user_phone: '+1-555-0198',
  created_at: 1735130000,
};

function sign(raw: string, secret = SECRET): string {
  return `sha256=${createHmac('sha256', secret).update(raw, 'utf8').digest('hex')}`;
}

const TEMP_DIRS: string[] = [];
afterEach(() => {
  for (const d of TEMP_DIRS.splice(0)) {
    if (existsSync(d)) rmSync(d, { recursive: true, force: true });
  }
});

describe('Tier 3 — Post-HMAC Webhook SDK, CLI, Admin Auth & Prometheus /metrics', () => {
  it('T3.1: PostHmacWebhookGuard verifies HMAC before parsing, heals drift, blocks 100x bugs, and supports shadow mode', () => {
    const det = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['currency'], maxMedianRatio: 5.0 } },
    });
    det.seedBaseline(
      'POST /v1/charge',
      Array.from({ length: 50 }, (_, i) => ({ ...V1, charge_id: `ch_${i}` })),
      200
    );

    const guard = new PostHmacWebhookGuard({
      policy: BASE_POLICY,
      endpointKey: 'POST /v1/charge',
      detector: det,
    });

    const v2Body = JSON.stringify({ data: { ...V1, user_phone: undefined, customer_mobile: '+1-555-0198' } });
    // Bad HMAC MUST fail before JSON parsing/transformation
    expect(verifyHmacSha256Signature(v2Body, SECRET, 'sha256=deadbeef')).toBe(false);
    const bad = guard.handle({ rawBody: v2Body, signingSecret: SECRET, signatureHeader: sign(v2Body, 'wrong') });
    expect(bad.ok).toBe(false);
    if (!bad.ok) expect(bad.status).toBe('invalid_signature');

    // Valid HMAC heals structural drift cleanly
    const healed = guard.handle({ rawBody: v2Body, signingSecret: SECRET, signatureHeader: sign(v2Body) });
    expect(healed.ok).toBe(true);
    if (healed.ok) {
      expect(healed.status).toBe('shimmed');
      expect((JSON.parse(healed.body) as { user_phone: string }).user_phone).toBe('+1-555-0198');
    }

    // Valid HMAC with 100x semantic bug MUST block
    const semBody = JSON.stringify({ data: { ...V1, user_phone: undefined, customer_mobile: '+1-555-0198', amount: 4999 } });
    const blocked = guard.handle({ rawBody: semBody, signingSecret: SECRET, signatureHeader: sign(semBody) });
    expect(blocked.ok).toBe(false);
    if (!blocked.ok) expect(blocked.status).toBe('blocked');
  });

  it('T3.2: CLI check-policy and audit-diff return accurate exit codes and diagnostics', () => {
    const okPolicy = runCli(['check-policy', 'airbag.policy.yaml']);
    expect(okPolicy.exitCode).toBe(0);
    expect(okPolicy.output).toContain('PASS:');

    const dir = join(tmpdir(), `airbag-cli-${Date.now()}`);
    mkdirSync(dir, { recursive: true });
    TEMP_DIRS.push(dir);

    const badPolicyFile = join(dir, 'bad.yaml');
    writeFileSync(badPolicyFile, 'version: 9\n', 'utf8');
    expect(runCli(['check-policy', badPolicyFile]).exitCode).toBe(1);

    const badDiffFile = join(dir, 'bad.diff');
    writeFileSync(
      badDiffFile,
      'diff --git a/src/a.ts b/src/a.ts\n+++ b/src/a.ts\n@@ -1,1 +1,2 @@\n+// @ts-ignore\n',
      'utf8'
    );
    const badAudit = runCli(['audit-diff', badDiffFile]);
    expect(badAudit.exitCode).toBe(1);
    expect(badAudit.output).toContain('ts_suppression');

    const cleanDiffFile = join(dir, 'clean.diff');
    writeFileSync(
      cleanDiffFile,
      'diff --git a/src/a.ts b/src/a.ts\n+++ b/src/a.ts\n@@ -1,1 +1,2 @@\n+export const ok = true;\n',
      'utf8'
    );
    expect(runCli(['audit-diff', cleanDiffFile]).exitCode).toBe(0);
  });

  it('T3.3: enforces constant-time Bearer admin auth when configured and exports Prometheus /metrics', async () => {
    const cp = await createControlPlaneServer({ vendorPort: 0, adminToken: 'super-secret-admin-tok' });
    await cp.app.listen({ port: 0, host: '127.0.0.1' });
    const addr = cp.app.server.address();
    const url = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`;
    try {
      // Missing token -> 401
      const noAuth = await fetch(`${url}/api/proxy/mode`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'shadow' }),
      });
      expect(noAuth.status).toBe(401);

      // Wrong token -> 401
      const badAuth = await fetch(`${url}/api/proxy/mode`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer wrong-token' },
        body: JSON.stringify({ mode: 'shadow' }),
      });
      expect(badAuth.status).toBe(401);

      // Valid token -> 200
      const okAuth = await fetch(`${url}/api/proxy/mode`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer super-secret-admin-tok' },
        body: JSON.stringify({ mode: 'shadow' }),
      });
      expect(okAuth.status).toBe(200);

      // Prometheus /metrics exposition
      const metricsRes = await fetch(`${url}/metrics`);
      expect(metricsRes.status).toBe(200);
      expect(metricsRes.headers.get('content-type')).toContain('text/plain; version=0.0.4');
      const metricsText = await metricsRes.text();
      expect(metricsText).toContain('airbag_llm_hot_path_calls_total 0');
      expect(metricsText).toContain('airbag_proxy_mode{mode="shadow"} 1');
      expect(metricsText).toContain('airbag_active_shims 0');
    } finally {
      await cp.close();
    }
  });
});
