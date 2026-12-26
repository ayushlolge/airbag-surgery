import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { createControlPlaneServer, type ControlPlaneHandle } from '../../src/server/index.js';
import { readJsonResponse } from '../../web/src/api.js';

const BASE_POLICY_YAML = readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8');

describe('Hackathon Readiness Fixes', () => {
  const handles: ControlPlaneHandle[] = [];

  afterEach(async () => {
    while (handles.length > 0) {
      await handles.pop()!.close();
    }
  });

  async function startServer(opts?: Parameters<typeof createControlPlaneServer>[0]) {
    const cp = await createControlPlaneServer({ vendorPort: 0, ...opts });
    await cp.app.listen({ port: 0, host: '127.0.0.1' });
    const addr = cp.app.server.address();
    if (typeof addr === 'object' && addr) {
      cp.url = `http://127.0.0.1:${addr.port}`;
    }
    handles.push(cp);
    return cp;
  }

  it('Task 1a: locks PUT /api/policy with 403 DEMO_POLICY_LOCKED when publicDemoReadonlyPolicy=true and adminToken is unset', async () => {
    const cp = await startServer({ publicDemoReadonlyPolicy: true });

    const getRes = await fetch(`${cp.url}/api/policy`);
    expect(getRes.status).toBe(200);

    const stateRes = await fetch(`${cp.url}/api/state`);
    const state = (await stateRes.json()) as { publicDemoReadonlyPolicy?: boolean };
    expect(state.publicDemoReadonlyPolicy).toBe(true);

    const putRes = await fetch(`${cp.url}/api/policy`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ yaml: BASE_POLICY_YAML }),
    });
    expect(putRes.status).toBe(403);
    const errBody = (await putRes.json()) as { error: { code: string } };
    expect(errBody.error.code).toBe('DEMO_POLICY_LOCKED');

    const getAfter = await fetch(`${cp.url}/api/policy`);
    const policyAfter = (await getAfter.json()) as { yaml: string };
    expect(policyAfter.yaml).toBe(BASE_POLICY_YAML);

    const auditRes = await fetch(`${cp.url}/api/audit`);
    const auditBody = (await auditRes.json()) as { entries: Array<{ action: string; outcome: string }> };
    expect(auditBody.entries.some((e) => e.action === 'policy_updated' && e.outcome === 'denied')).toBe(true);
  });

  it('Task 1b: allows Bearer-authenticated PUT /api/policy when adminToken is configured alongside publicDemoReadonlyPolicy=true', async () => {
    const cp = await startServer({
      publicDemoReadonlyPolicy: true,
      adminToken: 'secret-admin-token-123',
    });

    const stateRes = await fetch(`${cp.url}/api/state`);
    const state = (await stateRes.json()) as { publicDemoReadonlyPolicy?: boolean; adminAuthRequired?: boolean };
    expect(state.publicDemoReadonlyPolicy).toBe(false);
    expect(state.adminAuthRequired).toBe(true);

    const unauthPut = await fetch(`${cp.url}/api/policy`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ yaml: BASE_POLICY_YAML }),
    });
    expect(unauthPut.status).toBe(401);

    const badAuthPut = await fetch(`${cp.url}/api/policy`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer wrong-token',
      },
      body: JSON.stringify({ yaml: BASE_POLICY_YAML }),
    });
    expect(badAuthPut.status).toBe(401);

    const updatedYaml = BASE_POLICY_YAML.replace('zero_v1_days_before_pr2: 14', 'zero_v1_days_before_pr2: 21');
    const authPut = await fetch(`${cp.url}/api/policy`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer secret-admin-token-123',
      },
      body: JSON.stringify({ yaml: updatedYaml }),
    });
    expect(authPut.status).toBe(200);
    const body = (await authPut.json()) as {
      updated: boolean;
      summary: { zeroV1DaysBeforePr2: number };
    };
    expect(body.updated).toBe(true);
    expect(body.summary.zeroV1DaysBeforePr2).toBe(21);
  });

  it('Task 2: Dockerfile installs git, initializes main HEAD with demo-checkout, and configures node permissions for Act 3 worktrees', () => {
    const dockerfile = readFileSync(resolve(process.cwd(), 'Dockerfile'), 'utf8');
    expect(dockerfile).toContain('apt-get install -y --no-install-recommends git');
    expect(dockerfile).toContain('git init -b main /app');
    expect(dockerfile).toContain('safe.directory');
    expect(dockerfile).toContain('demo-checkout airbag.policy.yaml package.json tsconfig.json');
    expect(dockerfile).toContain('chown -R node:node /app/.git /app/.airbag-state /app/.airbag-worktrees /app/shims');

    const renderYaml = readFileSync(resolve(process.cwd(), 'render.yaml'), 'utf8');
    expect(renderYaml).toContain('runtime: docker');
    expect(renderYaml).toContain('healthCheckPath: /api/health');
    expect(renderYaml).toContain('PUBLIC_DEMO_READONLY_POLICY');
  });

  it('Task 3a: POST /api/demo/reset restores ACT_0_BASELINE, enforce mode, and clears dirty state', async () => {
    const cp = await startServer();

    await fetch(`${cp.url}/api/proxy/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'shadow' }),
    });
    await fetch(`${cp.url}/api/vendor/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'v2_semantic' }),
    });
    await fetch(`${cp.url}/api/proxy/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'enforce' }),
    });
    const blockedRes = await fetch(`${cp.url}/api/checkout/pay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', callerVersion: 'v1' }),
    });
    expect(blockedRes.status).toBe(422);

    await fetch(`${cp.url}/api/proxy/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'shadow' }),
    });

    const resetRes = await fetch(`${cp.url}/api/demo/reset`, { method: 'POST' });
    expect(resetRes.status).toBe(200);
    const snap = (await resetRes.json()) as {
      act: string;
      vendorMode: string;
      proxyMode: string;
      lastResponse: unknown;
      activeRules: unknown[];
      issues: unknown[];
      pullRequests: unknown[];
      deadLetters: unknown[];
      drainState: { v1Count: number; v2Count: number };
    };
    expect(snap.act).toBe('ACT_0_BASELINE');
    expect(snap.vendorMode).toBe('v1');
    expect(snap.proxyMode).toBe('enforce');
    expect(snap.lastResponse).toBeNull();
    expect(snap.activeRules).toHaveLength(0);
    expect(snap.issues).toHaveLength(0);
    expect(snap.pullRequests).toHaveLength(0);
    expect(snap.deadLetters).toHaveLength(0);
    expect(snap.drainState.v1Count).toBe(0);
  });

  it('Task 3b: App.tsx exposes top-bar Reset Demo, 1-click Guided Demo, and LOCAL WORKTREE · ZERO SECRETS badge', () => {
    const appSource = readFileSync(resolve(process.cwd(), 'web/src/App.tsx'), 'utf8');
    expect(appSource).toContain('LOCAL WORKTREE · ZERO SECRETS');
    expect(appSource).not.toContain('LOCAL PREVIEW · 0 DOCKER');
    expect(appSource).toContain('Reset Demo');
    expect(appSource).toContain('Run Guided Demo');
  });

  it('Review Fix #1: trusts X-Forwarded-For from trusted proxy subnets so Render reverse proxy does not collapse all judges into one rate-limit bucket', async () => {
    const cp = await startServer({ trustProxy: 'loopback,uniquelocal', adminRateLimitMax: 2 });

    const r1 = await fetch(`${cp.url}/api/vendor/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-forwarded-for': '203.0.113.10' },
      body: JSON.stringify({ mode: 'v1' }),
    });
    const r2 = await fetch(`${cp.url}/api/vendor/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-forwarded-for': '203.0.113.10' },
      body: JSON.stringify({ mode: 'v1' }),
    });
    const r3SameIp = await fetch(`${cp.url}/api/vendor/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-forwarded-for': '203.0.113.10' },
      body: JSON.stringify({ mode: 'v1' }),
    });
    const rOtherIp = await fetch(`${cp.url}/api/vendor/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-forwarded-for': '203.0.113.11' },
      body: JSON.stringify({ mode: 'v1' }),
    });

    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    expect(r3SameIp.status).toBe(429);
    expect(rOtherIp.status).toBe(200);
  });

  it('Review Fix #4: exposes adminAuthRequired in /api/state when adminToken is set and OpsPanel respects it', async () => {
    const cp = await startServer({ adminToken: 'secret-admin-token-123' });
    const stateRes = await fetch(`${cp.url}/api/state`);
    const state = (await stateRes.json()) as { adminAuthRequired?: boolean };
    expect(state.adminAuthRequired).toBe(true);

    const opsSource = readFileSync(resolve(process.cwd(), 'web/src/components/OpsPanel.tsx'), 'utf8');
    expect(opsSource).toContain('adminAuthRequired');
  });

  it('Review Fix #2 & #3: readJsonResponse handles HTML/error HTTP responses cleanly and App.tsx exposes aria-live guided progress', async () => {
    await expect(
      readJsonResponse(new Response('<html><body>502 Bad Gateway</body></html>', { status: 502 }))
    ).rejects.toThrow('502 Bad Gateway');

    await expect(
      readJsonResponse(new Response(JSON.stringify({ error: { message: 'Locked' } }), { status: 403 }))
    ).rejects.toThrow('Locked');

    const ok422 = await readJsonResponse<{ blocked: boolean }>(
      new Response(JSON.stringify({ blocked: true }), { status: 422 }),
      true
    );
    expect(ok422.blocked).toBe(true);

    const appSource = readFileSync(resolve(process.cwd(), 'web/src/App.tsx'), 'utf8');
    expect(appSource).toContain('useRef');
    expect(appSource).toContain('inFlightRef');
    expect(appSource).toContain('!drain.pr2');
    expect(appSource).toContain('aria-live="polite"');
    expect(appSource).toContain('Running Demo…');

    const opsSource = readFileSync(resolve(process.cwd(), 'web/src/components/OpsPanel.tsx'), 'utf8');
    const stylesSource = readFileSync(resolve(process.cwd(), 'web/src/styles.css'), 'utf8');
    expect(opsSource).toContain('className="ops-grid"');
    expect(stylesSource).toContain('.ops-grid');
  });
});
