import { createHmac } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseGitHubWebhookEvent, verifyGitHubWebhookSignature } from '../../src/github/webhook-receiver.js';
import { AuditLog } from '../../src/persistence/audit-log.js';
import { SlidingWindowRateLimiter } from '../../src/security/rate-limiter.js';
import { createControlPlaneServer } from '../../src/server/index.js';

function signGitHub(body: string, secret: string): string {
  return 'sha256=' + createHmac('sha256', secret).update(body, 'utf8').digest('hex');
}

describe('Stage 3 — Enterprise Ops Foundations (Audit Log, Rate Limiter, GitHub Webhooks, Live Policy API)', () => {
  it('S3.1: hash-chained AuditLog verifies intact chains and detects single-byte tampering', () => {
    const dir = mkdtempSync(join(tmpdir(), 'airbag-s3-audit-'));
    try {
      const logPath = join(dir, 'audit.jsonl');
      const log = new AuditLog(logPath);
      log.record({ actor: 'alice', action: 'policy_updated', target: 'airbag.policy.yaml', outcome: 'allowed' });
      log.record({ actor: 'bob', action: 'shadow_rule_promoted', target: 'POST /v1/charge', outcome: 'allowed' });
      log.record({ actor: 'mallory', action: 'admin_auth', target: 'api', outcome: 'denied' });

      expect(log.verifyChain()).toEqual({ valid: true, checkedCount: 3 });
      expect(log.listRecent(2).map((e) => e.actor)).toEqual(['mallory', 'bob']);

      // Tamper with entry #2 directly on disk
      const tampered = readFileSync(logPath, 'utf8').replace('"actor":"bob"', '"actor":"eve"');
      writeFileSync(logPath, tampered, 'utf8');

      const verifyRes = log.verifyChain();
      expect(verifyRes.valid).toBe(false);
      expect(verifyRes.brokenAtSeq).toBe(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('S3.2: SlidingWindowRateLimiter enforces window cap and bounds tracked keys under IP flood', () => {
    const limiter = new SlidingWindowRateLimiter({ maxRequests: 2, windowMs: 10_000, maxKeys: 50 });
    expect(limiter.check('1.2.3.4', 1000).allowed).toBe(true);
    expect(limiter.check('1.2.3.4', 2000).allowed).toBe(true);
    const blocked = limiter.check('1.2.3.4', 3000);
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSec).toBeGreaterThanOrEqual(1);
    // Allowed again once window expires
    expect(limiter.check('1.2.3.4', 12_000).allowed).toBe(true);

    // Bounded memory under 200 distinct spoofed IPs
    for (let i = 0; i < 200; i++) limiter.check(`10.0.0.${i}`, 20_000);
    expect(limiter.getTrackedKeyCount()).toBeLessThanOrEqual(50);
  });

  it('S3.3: GitHub webhook receiver verifies HMAC-SHA256 strictly and retires PR #2 shim on merged webhook', async () => {
    const secret = 'gh_wh_stage3_secret';
    expect(verifyGitHubWebhookSignature({ rawBody: '{}', signatureHeader: undefined, secret })).toBe(false);
    expect(verifyGitHubWebhookSignature({ rawBody: '{}', signatureHeader: 'sha256=deadbeef', secret })).toBe(false);
    expect(parseGitHubWebhookEvent('pull_request', { action: 'opened', pull_request: { merged: false } }).kind).toBe('ignored');

    const cp = await createControlPlaneServer({ vendorPort: 0, githubWebhookSecret: secret });
    await cp.app.listen({ port: 0, host: '127.0.0.1' });
    const addr = cp.app.server.address();
    const url = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`;
    try {
      // Bad signature -> 401
      const badRes = await fetch(`${url}/webhooks/github`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-github-event': 'ping', 'x-hub-signature-256': 'sha256=' + 'a'.repeat(64) },
        body: '{}',
      });
      expect(badRes.status).toBe(401);

      // Drive Act 1 -> PR #1 -> Drain PR #2
      await fetch(`${url}/api/vendor/mode`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ mode: 'v2_structural' }) });
      await fetch(`${url}/api/checkout/pay`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ amount: 49.99, currency: 'USD' }) });
      await fetch(`${url}/api/surgery/pr1`, { method: 'POST' });
      const drainData = (await (await fetch(`${url}/api/surgery/drain`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ v1Count: 0, v2Count: 240, drainDays: 14 }),
      })).json()) as { pr2?: { branch: string; number: number } };
      expect(drainData.pr2).toBeDefined();

      // Send valid signed PR #2 merged webhook
      const payload = JSON.stringify({
        action: 'closed',
        pull_request: {
          number: drainData.pr2!.number,
          merged: true,
          head: { ref: drainData.pr2!.branch },
          base: { ref: process.env.GITHUB_BASE_BRANCH ?? 'main' },
          merged_by: { login: 'release-engineer' },
        },
      });
      const whRes = await fetch(`${url}/webhooks/github`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-github-event': 'pull_request',
          'x-hub-signature-256': signGitHub(payload, secret),
        },
        body: payload,
      });
      expect(whRes.status).toBe(200);
      const whJson = (await whRes.json()) as { ok: boolean; matched: boolean; retiredRuleId: string };
      expect(whJson.matched).toBe(true);
      expect(whJson.retiredRuleId).toBeTruthy();

      // Confirm audit recorded the human merge via webhook with valid chain
      const auditJson = (await (await fetch(`${url}/api/audit`)).json()) as {
        integrity: { valid: boolean };
        entries: Array<{ action: string; actor: string }>;
      };
      expect(auditJson.integrity.valid).toBe(true);
      expect(auditJson.entries.some((e) => e.action === 'pr2_merged_via_webhook' && e.actor === 'release-engineer')).toBe(true);
    } finally {
      await cp.close();
    }
  }, 60_000);

  it('S3.4: Live Policy API rejects invalid YAML with 422, applies valid policy, enforces admin auth & rate limiting', async () => {
    const cp = await createControlPlaneServer({
      vendorPort: 0,
      adminToken: 's3-admin-tok',
      adminRateLimitMax: 4,
    });
    await cp.app.listen({ port: 0, host: '127.0.0.1' });
    const addr = cp.app.server.address();
    const url = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`;
    const auth = { Authorization: 'Bearer s3-admin-tok', 'Content-Type': 'application/json' };
    try {
      // Unauthenticated -> 401
      expect((await fetch(`${url}/api/policy`)).status).toBe(401);
      expect((await fetch(`${url}/api/audit`)).status).toBe(401);

      // Invalid YAML -> 422
      const badPolicy = await fetch(`${url}/api/policy`, {
        method: 'PUT',
        headers: auth,
        body: JSON.stringify({ yaml: 'version: 99\ndefault_action: allow_everything' }),
      });
      expect(badPolicy.status).toBe(422);

      // Valid YAML -> 200
      const validYaml = readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8');
      const okPolicy = await fetch(`${url}/api/policy`, {
        method: 'PUT',
        headers: auth,
        body: JSON.stringify({ yaml: validYaml }),
      });
      expect(okPolicy.status).toBe(200);

      // Exceed rate limit (max 4 requests/min) -> 429 with Retry-After!
      const rlRes = await fetch(`${url}/api/policy`, { headers: auth });
      expect(rlRes.status).toBe(429);
      expect(rlRes.headers.get('retry-after')).toBeTruthy();
    } finally {
      await cp.close();
    }
  }, 60_000);

  it('S3.5: demoMode locks PUT /api/policy with 403 DEMO_READONLY_POLICY on public demos', async () => {
    const cp = await createControlPlaneServer({ vendorPort: 0, demoMode: true });
    await cp.app.listen({ port: 0, host: '127.0.0.1' });
    const addr = cp.app.server.address();
    const url = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`;
    try {
      const res = await fetch(`${url}/api/policy`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ yaml: 'version: 1' }),
      });
      expect(res.status).toBe(403);
      const body = (await res.json()) as { error?: { code?: string } };
      expect(body.error?.code).toBe('DEMO_READONLY_POLICY');
      // Read routes stay open for interactive demo visitors
      expect((await fetch(`${url}/api/state`)).status).toBe(200);
    } finally {
      await cp.close();
    }
  }, 60_000);
});
