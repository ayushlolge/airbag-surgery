import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { createControlPlaneServer, type ControlPlaneHandle } from '../../src/server/index.js';
import type { PullRequestRecord } from '../../src/surgery/engine.js';

const ROOT_DIR = process.cwd();
const POLICY_PATH = join(ROOT_DIR, 'airbag.policy.yaml');

const handles: ControlPlaneHandle[] = [];
const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), `airbag-sess-${prefix}-`));
  tempDirs.push(dir);
  return dir;
}

async function startCp(
  opts?: Parameters<typeof createControlPlaneServer>[0]
): Promise<ControlPlaneHandle> {
  const cp = await createControlPlaneServer({ vendorPort: 0, ...opts });
  await cp.app.listen({ port: 0, host: '127.0.0.1' });
  const addr = cp.app.server.address();
  if (typeof addr === 'object' && addr) {
    cp.url = `http://127.0.0.1:${addr.port}`;
  }
  handles.push(cp);
  return cp;
}

afterEach(async () => {
  while (handles.length > 0) {
    const h = handles.pop()!;
    await h.close().catch(() => undefined);
  }
  while (tempDirs.length > 0) {
    const d = tempDirs.pop()!;
    rmSync(d, { recursive: true, force: true });
  }
});

describe('Per-Session Isolation & Wave P1 Fixes', () => {
  it('isolates Teacher A vs Teacher B across vendorMode, Act 1, Act 2, Reset, and SSE streams', async () => {
    const cp = await startCp();
    const hA = { 'x-airbag-session': 'teacher_alpha_01', 'Content-Type': 'application/json' };
    const hB = { 'x-airbag-session': 'teacher_beta_002', 'Content-Type': 'application/json' };

    const ctrlA = new AbortController();
    const ctrlB = new AbortController();
    let sseA = '';
    let sseB = '';

    const listenSse = (sessionId: string, ctrl: AbortController, append: (s: string) => void) =>
      (async () => {
        try {
          const res = await fetch(`${cp.url}/api/events?session=${sessionId}`, { signal: ctrl.signal });
          expect(res.status).toBe(200);
          const reader = res.body!.getReader();
          const dec = new TextDecoder();
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            append(dec.decode(value, { stream: true }));
          }
        } catch {
          // Expected on abort
        }
      })();

    const taskA = listenSse('teacher_alpha_01', ctrlA, (s) => {
      sseA += s;
    });
    const taskB = listenSse('teacher_beta_002', ctrlB, (s) => {
      sseB += s;
    });
    await new Promise((r) => setTimeout(r, 120));

    // Teacher A enters Act 1 (v2_structural) and triggers shim
    await fetch(`${cp.url}/api/vendor/mode`, {
      method: 'POST',
      headers: hA,
      body: JSON.stringify({ mode: 'v2_structural' }),
    });
    const payA1 = await fetch(`${cp.url}/api/checkout/pay`, {
      method: 'POST',
      headers: hA,
      body: JSON.stringify({ amount: 49.99, currency: 'USD', callerVersion: 'v1' }),
    });
    expect(payA1.status).toBe(200);
    const bodyA1 = (await payA1.json()) as { shimmed: boolean };
    expect(bodyA1.shimmed).toBe(true);

    // Teacher B is STILL on Act 0 (v1 baseline, 0 active rules, 0 requests!)
    const stateB0 = (await (
      await fetch(`${cp.url}/api/state`, { headers: { 'x-airbag-session': 'teacher_beta_002' } })
    ).json()) as { act: string; vendorMode: string; activeRules: unknown[]; trafficStats: { totalRequests: number } };
    expect(stateB0.act).toBe('ACT_0_BASELINE');
    expect(stateB0.vendorMode).toBe('v1');
    expect(stateB0.activeRules).toHaveLength(0);
    expect(stateB0.trafficStats.totalRequests).toBe(0);

    // Teacher A enters Act 2 (semantic 100x block)
    await fetch(`${cp.url}/api/vendor/mode`, {
      method: 'POST',
      headers: hA,
      body: JSON.stringify({ mode: 'v2_semantic' }),
    });
    const payA2 = await fetch(`${cp.url}/api/checkout/pay`, {
      method: 'POST',
      headers: hA,
      body: JSON.stringify({ amount: 49.99, currency: 'USD', callerVersion: 'v1' }),
    });
    expect(payA2.status).toBe(422);

    // Teacher B pays on v1 baseline -> succeeds unshimmed!
    const payB = await fetch(`${cp.url}/api/checkout/pay`, {
      method: 'POST',
      headers: hB,
      body: JSON.stringify({ amount: 49.99, currency: 'USD', callerVersion: 'v1' }),
    });
    expect(payB.status).toBe(200);
    const bodyB = (await payB.json()) as { shimmed: boolean; blocked: boolean };
    expect(bodyB.shimmed).toBe(false);
    expect(bodyB.blocked).toBe(false);

    // Teacher B switches to v2_structural and resets -> Teacher A stays in Act 2!
    await fetch(`${cp.url}/api/vendor/mode`, {
      method: 'POST',
      headers: hB,
      body: JSON.stringify({ mode: 'v2_structural' }),
    });
    await fetch(`${cp.url}/api/demo/reset`, {
      method: 'POST',
      headers: { 'x-airbag-session': 'teacher_beta_002' },
    });

    const stateA = (await (
      await fetch(`${cp.url}/api/state`, { headers: { 'x-airbag-session': 'teacher_alpha_01' } })
    ).json()) as { act: string; vendorMode: string; activeRules: unknown[]; issues: unknown[] };
    expect(stateA.act).toBe('ACT_2_SEMANTIC_BLOCKED');
    expect(stateA.vendorMode).toBe('v2_semantic');
    expect(stateA.activeRules).toHaveLength(1);
    expect(stateA.issues).toHaveLength(1);

    // Default session remains completely untouched
    const stateDefault = (await (await fetch(`${cp.url}/api/state`)).json()) as {
      act: string;
      vendorMode: string;
      trafficStats: { totalRequests: number };
    };
    expect(stateDefault.act).toBe('ACT_0_BASELINE');
    expect(stateDefault.vendorMode).toBe('v1');
    expect(stateDefault.trafficStats.totalRequests).toBe(0);

    await new Promise((r) => setTimeout(r, 120));
    expect(sseA).toContain('ACT_2_SEMANTIC_BLOCKED');
    expect(sseB).not.toContain('ACT_2_SEMANTIC_BLOCKED');
    expect(sseB).not.toContain('v2_semantic');

    ctrlA.abort();
    ctrlB.abort();
    await Promise.allSettled([taskA, taskB]);
  });

  it('validates session IDs strictly (400 on invalid, default when absent)', async () => {
    const cp = await startCp();
    const badHeader = await fetch(`${cp.url}/api/state`, {
      headers: { 'x-airbag-session': '../evil' },
    });
    expect(badHeader.status).toBe(400);

    const tooShort = await fetch(`${cp.url}/api/state?session=abc`);
    expect(tooShort.status).toBe(400);

    const badEvents = await fetch(`${cp.url}/api/events?session=bad%20id!!`);
    expect(badEvents.status).toBe(400);

    const noSession = await fetch(`${cp.url}/api/state`);
    expect(noSession.status).toBe(200);
  });

  it('enforces bounded LRU eviction and TTL expiration without evicting default session', async () => {
    const cp = await startCp({ maxSessions: 2, sessionTtlMs: 1000 });

    // Seed default session state
    await fetch(`${cp.url}/api/vendor/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'v2_structural' }),
    });

    // Session 1 & Session 2 fill LRU pool
    await fetch(`${cp.url}/api/vendor/mode`, {
      method: 'POST',
      headers: { 'x-airbag-session': 'session_lru_001', 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'v2_semantic' }),
    });
    await fetch(`${cp.url}/api/vendor/mode`, {
      method: 'POST',
      headers: { 'x-airbag-session': 'session_lru_002', 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'v2_epoch_ms' }),
    });

    // Touch Session 1 so Session 2 becomes oldest
    await fetch(`${cp.url}/api/state`, { headers: { 'x-airbag-session': 'session_lru_001' } });

    // Session 3 evicts Session 2
    await fetch(`${cp.url}/api/state`, { headers: { 'x-airbag-session': 'session_lru_003' } });

    const s1 = (await (
      await fetch(`${cp.url}/api/state`, { headers: { 'x-airbag-session': 'session_lru_001' } })
    ).json()) as { vendorMode: string };
    const s2 = (await (
      await fetch(`${cp.url}/api/state`, { headers: { 'x-airbag-session': 'session_lru_002' } })
    ).json()) as { vendorMode: string };
    const def = (await (await fetch(`${cp.url}/api/state`)).json()) as { vendorMode: string };

    expect(s1.vendorMode).toBe('v2_semantic');
    expect(s2.vendorMode).toBe('v1'); // Evicted and recreated fresh
    expect(def.vendorMode).toBe('v2_structural'); // Never evicted

    // Wait past TTL (1000ms) -> next access recreates expired session cleanly
    await new Promise((r) => setTimeout(r, 1100));
    const s1Expired = (await (
      await fetch(`${cp.url}/api/state`, { headers: { 'x-airbag-session': 'session_lru_001' } })
    ).json()) as { vendorMode: string };
    expect(s1Expired.vendorMode).toBe('v1');
  });

  it('LIVE-02: masks visitor IPs in GET /api/audit when publicDemoReadonlyPolicy=true and no adminToken', async () => {
    const dir = makeTempDir('audit-mask');
    const cp = await startCp({
      publicDemoReadonlyPolicy: true,
      auditLogPath: join(dir, 'audit.jsonl'),
    });

    const rawYaml = readFileSync(POLICY_PATH, 'utf8');
    const deniedPut = await fetch(`${cp.url}/api/policy`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ yaml: rawYaml }),
    });
    expect(deniedPut.status).toBe(403);

    const auditRes = await fetch(`${cp.url}/api/audit`);
    expect(auditRes.status).toBe(200);
    const body = (await auditRes.json()) as {
      integrity: { valid: boolean };
      entries: Array<{ actor: string }>;
    };
    expect(body.integrity.valid).toBe(true);
    expect(body.entries.length).toBeGreaterThan(0);
    for (const entry of body.entries) {
      expect(entry.actor).toMatch(/^anon_[0-9a-f]{8}$/);
      expect(entry.actor).not.toContain('127.0.0.1');
    }

    // With AIRBAG_ADMIN_TOKEN set, authenticated admins see unmasked actors
    const dirAuth = makeTempDir('audit-unmask');
    const cpAuth = await startCp({
      publicDemoReadonlyPolicy: true,
      adminToken: 'tok_admin_12345',
      auditLogPath: join(dirAuth, 'audit.jsonl'),
    });
    await fetch(`${cpAuth.url}/api/proxy/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', authorization: 'Bearer tok_admin_12345' },
      body: JSON.stringify({ mode: 'shadow' }),
    });
    const authAudit = (await (
      await fetch(`${cpAuth.url}/api/audit`, {
        headers: { authorization: 'Bearer tok_admin_12345' },
      })
    ).json()) as { entries: Array<{ actor: string }> };
    expect(authAudit.entries[0]?.actor).toBe('127.0.0.1');
  });

  it('BUG-CN-10: post-charge persistence failure returns HTTP 200 instead of 500', async () => {
    const dir = makeTempDir('persist-fail');
    const collidingDir = join(dir, 'state-dir');
    mkdirSync(collidingDir);
    const cp = await startCp({ persistencePath: collidingDir });

    const res = await fetch(`${cp.url}/api/checkout/pay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD' }),
    });
    expect(cp.vendor.getStats().uniqueCharges).toBe(1);
    expect(res.status).toBe(200);
  });

  it('BUG-CN-04 + BUG-CN-15: concurrent PR #1 returns 409 and reset mid-flight cancels zombie PR #1', async () => {
    const cp = await startCp();
    await fetch(`${cp.url}/api/vendor/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'v2_structural' }),
    });
    const pay = await fetch(`${cp.url}/api/checkout/pay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', callerVersion: 'v1' }),
    });
    expect(pay.status).toBe(200);

    let release!: () => void;
    let startedResolve!: () => void;
    const started = new Promise<void>((r) => {
      startedResolve = r;
    });
    cp.surgery.runPr1Migration = async (input) => {
      startedResolve();
      await new Promise<void>((r) => {
        release = r;
      });
      const rec: PullRequestRecord = {
        prId: `pr1_${input.rule.rule_id}`,
        phase: 'pr1_migrate',
        number: 1,
        title: 'pr1',
        branch: 'airbag/test',
        baseBranch: 'main',
        url: '#pr-1',
        mode: 'local',
        status: 'open',
        bodyMarkdown: '',
        diff: '',
        filesChanged: [],
        checks: {
          typecheckPassed: true,
          typecheckOutput: 'ok',
          antiGamingPassed: true,
          antiGamingReport: {
            passed: true,
            violations: [],
            checkedFiles: [],
            baselineAssertions: 0,
            candidateAssertions: 0,
          },
          v2ContractPassed: true,
          v2ContractOutput: 'ok',
          retriesUsed: 0,
        },
        createdAt: new Date().toISOString(),
      };
      (cp.surgery as unknown as { pullRequests: PullRequestRecord[] }).pullRequests.push(rec);
      return rec;
    };

    const firstPr1 = fetch(`${cp.url}/api/surgery/pr1`, { method: 'POST' });
    await started;

    // Concurrent second PR #1 in same session -> immediate 409 SURGERY_IN_PROGRESS
    const secondPr1 = await fetch(`${cp.url}/api/surgery/pr1`, { method: 'POST' });
    expect(secondPr1.status).toBe(409);
    const secondBody = (await secondPr1.json()) as { error: { code: string } };
    expect(secondBody.error.code).toBe('SURGERY_IN_PROGRESS');

    // Reset mid-flight -> increments demoGeneration
    const resetRes = await fetch(`${cp.url}/api/demo/reset`, { method: 'POST' });
    expect(resetRes.status).toBe(200);

    // Let in-flight PR #1 complete -> cancelled with 409, zero zombie PRs left!
    release();
    const firstRes = await firstPr1;
    expect(firstRes.status).toBe(409);

    const state = (await (await fetch(`${cp.url}/api/state`)).json()) as {
      act: string;
      pullRequests: unknown[];
      activeRules: unknown[];
    };
    expect(state.act).toBe('ACT_0_BASELINE');
    expect(state.pullRequests).toHaveLength(0);
    expect(state.activeRules).toHaveLength(0);
  });
});
