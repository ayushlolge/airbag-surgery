import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createControlPlaneServer, type ControlPlaneHandle } from '../../src/server/index.js';

describe('E2E 3-Act Demo Loop (Act 0 -> Act 1 -> Act 2 -> Act 3 PR #1 -> Drain PR #2)', () => {
  let cp: ControlPlaneHandle;

  beforeEach(async () => {
    cp = await createControlPlaneServer({ vendorPort: 0 });
    await cp.app.listen({ port: 0, host: '127.0.0.1' });
    const addr = cp.app.server.address();
    if (typeof addr === 'object' && addr) {
      cp.url = `http://127.0.0.1:${addr.port}`;
    }
  });

  afterEach(async () => {
    await cp.close();
  });

  it('completes the entire Airbag + Surgery lifecycle with 0 LLM hot-path calls', async () => {
    // Act 0: Healthy baseline (USD + JPY immunity)
    const pay0 = await fetch(`${cp.url}/api/checkout/pay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', phone: '+1-555-0198' }),
    });
    expect(pay0.status).toBe(200);
    const body0 = (await pay0.json()) as { shimmed: boolean; blocked: boolean; body: { user_phone: string } };
    expect(body0.shimmed).toBe(false);
    expect(body0.blocked).toBe(false);
    expect(body0.body.user_phone).toBe('+1-555-0198');

    const jpyBurst = await fetch(`${cp.url}/api/traffic/burst`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ count: 5, currency: 'JPY' }),
    });
    const jpyData = (await jpyBurst.json()) as { succeeded: number; blocked: number; llmCallsUsed: number };
    expect(jpyData.succeeded).toBe(5);
    expect(jpyData.blocked).toBe(0);
    expect(jpyData.llmCallsUsed).toBe(0);

    // Act 1: Structural drift -> instant deterministic Airbag shim
    await fetch(`${cp.url}/api/vendor/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'v2_structural' }),
    });

    const pay1 = await fetch(`${cp.url}/api/checkout/pay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', phone: '+1-555-0198' }),
    });
    expect(pay1.status).toBe(200);
    const body1 = (await pay1.json()) as {
      shimmed: boolean;
      headers: Record<string, string>;
      body: { user_phone: string };
    };
    expect(body1.shimmed).toBe(true);
    expect(body1.headers['x-airbag-transform-id']).toMatch(/^tr_/);
    expect(body1.body.user_phone).toBe('+1-555-0198');

    // Burst 20 requests -> 0 LLM calls
    const burst = await fetch(`${cp.url}/api/traffic/burst`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ count: 20, currency: 'USD' }),
    });
    const burstData = (await burst.json()) as { succeeded: number; shimmed: number; llmCallsUsed: number };
    expect(burstData.succeeded).toBe(20);
    expect(burstData.shimmed).toBe(20);
    expect(burstData.llmCallsUsed).toBe(0);

    // Dual-mode v2 caller bypass
    const v2Call = await fetch(`${cp.url}/api/checkout/pay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', callerVersion: 'v2' }),
    });
    const v2Data = (await v2Call.json()) as { shimmed: boolean; body: { data: { customer_mobile: string } } };
    expect(v2Data.shimmed).toBe(false);
    expect(v2Data.body.data.customer_mobile).toBe('+1-555-0198');

    // Act 2: Silent 100x HTTP 200 bug -> BLOCK + deduplicated Issue (triggered twice!)
    await fetch(`${cp.url}/api/vendor/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'v2_semantic' }),
    });

    for (let i = 0; i < 2; i++) {
      const semRes = await fetch(`${cp.url}/api/checkout/pay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ amount: 49.99, currency: 'USD' }),
      });
      expect(semRes.status).toBe(422);
      const semBody = (await semRes.json()) as { blocked: boolean; headers: Record<string, string> };
      expect(semBody.blocked).toBe(true);
      expect(semBody.headers['x-airbag-no-retry']).toBe('true');
    }

    const midState = (await (await fetch(`${cp.url}/api/state`)).json()) as {
      issues: Array<{ occurrences: number }>;
      trafficStats: { llmCallsInHotPath: number };
    };
    expect(midState.issues).toHaveLength(1);
    expect(midState.issues[0]?.occurrences).toBe(2);
    expect(midState.trafficStats.llmCallsInHotPath).toBe(0);

    // Act 3: Surgery PR #1 (uses verified 49.99 sample, NOT blocked 4999!)
    const pr1Res = await fetch(`${cp.url}/api/surgery/pr1`, { method: 'POST' });
    expect(pr1Res.status).toBe(200);
    const pr1 = (await pr1Res.json()) as {
      phase: string;
      checks: { typecheckPassed: boolean; antiGamingPassed: boolean; v2ContractPassed: boolean };
      diff: string;
    };
    expect(pr1.phase).toBe('pr1_migrate');
    expect(pr1.checks.typecheckPassed).toBe(true);
    expect(pr1.checks.antiGamingPassed).toBe(true);
    expect(pr1.checks.v2ContractPassed).toBe(true);
    expect(pr1.diff).toContain('X-Airbag-Schema-Version');
    const pr1Id = (pr1 as { prId?: string }).prId;

    // Guardrail regression: attempting to merge PR #1 via /api/surgery/pr2/merge MUST fail with 409!
    const badMerge = await fetch(`${cp.url}/api/surgery/pr2/merge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ prId: pr1Id }),
    });
    expect(badMerge.status).toBe(409);

    // Unknown API path returns JSON 404 (not SPA index.html) + CSP header present
    const notFoundApi = await fetch(`${cp.url}/api/does-not-exist`);
    expect(notFoundApi.status).toBe(404);
    expect(notFoundApi.headers.get('content-security-policy')).toContain("default-src 'self'");

    // Act 3 Drain -> PR #2 open (pending human merge)
    const drainRes = await fetch(`${cp.url}/api/surgery/drain`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ v1Count: 0, v2Count: 240, drainDays: 14 }),
    });
    const drainData = (await drainRes.json()) as {
      drainCheck: { eligibleForPr2: boolean };
      pr2: { prId: string; status: string; diff: string };
    };
    expect(drainData.drainCheck.eligibleForPr2).toBe(true);
    expect(drainData.pr2.status).toBe('open');
    expect(drainData.pr2.diff).toContain('deleted file mode 100644');

    // Explicit human-triggered PR #2 merge simulation
    const mergeRes = await fetch(`${cp.url}/api/surgery/pr2/merge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ prId: drainData.pr2.prId }),
    });
    const mergeData = (await mergeRes.json()) as { merged: boolean; retiredRuleId: string };
    expect(mergeData.merged).toBe(true);
    expect(mergeData.retiredRuleId).toBeTruthy();

    // Clean reset returns to Act 0
    const resetState = (await (await fetch(`${cp.url}/api/demo/reset`, { method: 'POST' })).json()) as {
      act: string;
      vendorMode: string;
      activeRules: unknown[];
      issues: unknown[];
    };
    expect(resetState.act).toBe('ACT_0_BASELINE');
    expect(resetState.vendorMode).toBe('v1');
    expect(resetState.activeRules).toEqual([]);
    expect(resetState.issues).toEqual([]);
  });
});
