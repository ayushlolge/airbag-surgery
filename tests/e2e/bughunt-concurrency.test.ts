import http from 'node:http';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { DriftDetector } from '../../src/drift/detector.js';
import type { DriftEvent } from '../../src/drift/types.js';
import { EscalationBot } from '../../src/escalation/bot.js';
import {
  createLogger,
  formatOverheadHistogramPrometheus,
  getOrCreateRequestId,
} from '../../src/observability/logger.js';
import { AuditLog } from '../../src/persistence/audit-log.js';
import { StatePersistenceStore } from '../../src/persistence/store.js';
import { loadPolicy } from '../../src/policy/loader.js';
import { PiiTokenizer } from '../../src/policy/tokenizer.js';
import { AirbagProxy } from '../../src/proxy/proxy.js';
import { SlidingWindowRateLimiter } from '../../src/security/rate-limiter.js';
import { createControlPlaneServer, type ControlPlaneHandle } from '../../src/server/index.js';

const ROOT_DIR = join(process.cwd());
const POLICY_PATH = join(ROOT_DIR, 'airbag.policy.yaml');

const tempDirs: string[] = [];
const handles: ControlPlaneHandle[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), `airbag-bughunt-${prefix}-`));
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

function makeSeedSamples(): Array<Record<string, unknown>> {
  const usd = Array.from({ length: 50 }, (_, i) => ({
    charge_id: `ch_seed_u${i}`,
    status: 'paid',
    amount: 49.99,
    currency: 'USD',
    user_phone: '+1-555-0198',
    created_at: 1735130000 + i,
    ledger_seq: '9007199254740993',
  }));
  return usd;
}

function makeSemanticDrift(sig: string): DriftEvent {
  return {
    eventId: `evt_${sig}`,
    signature: sig,
    endpointKey: 'POST /v1/charge',
    kind: 'semantic_magnitude',
    severity: 'CRITICAL',
    timestamp: new Date().toISOString(),
    baselineCohortId: 'v1',
    observedCohortId: 'cand',
    envelopeDetected: null,
    routeMovedTo: null,
    removedPaths: [],
    addedPaths: [],
    typeChanges: [],
    sanitizedSample: { amount: 4999, currency: 'USD' },
  };
}

function rawHttpRequest(options: {
  port: number;
  host?: string;
  method?: string;
  path?: string;
  headers?: Record<string, string>;
  body?: string;
  chunked?: boolean;
}): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const headers: Record<string, string> = { ...(options.headers ?? {}) };
    if (options.body !== undefined && !options.chunked && headers['Content-Length'] === undefined) {
      headers['Content-Length'] = String(Buffer.byteLength(options.body));
    }
    const req = http.request(
      {
        host: options.host ?? '127.0.0.1',
        port: options.port,
        method: options.method ?? 'GET',
        path: options.path ?? '/',
        headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('error', reject);
    if (options.body !== undefined) {
      if (options.chunked) {
        const mid = Math.ceil(options.body.length / 2);
        req.write(options.body.slice(0, mid));
        setTimeout(() => {
          req.write(options.body!.slice(mid));
          req.end();
        }, 5);
      } else {
        req.end(options.body);
      }
    } else {
      req.end();
    }
  });
}

function getPort(cp: ControlPlaneHandle): number {
  const addr = cp.app.server.address();
  if (typeof addr === 'object' && addr) return addr.port;
  throw new Error('Server address not bound');
}

afterEach(async () => {
  while (handles.length > 0) {
    const h = handles.pop()!;
    await h.close().catch(() => undefined);
  }
  while (tempDirs.length > 0) {
    const d = tempDirs.pop()!;
    try {
      chmodSync(d, 0o700);
    } catch {
      // Best-effort on Windows
    }
    rmSync(d, { recursive: true, force: true });
  }
});

describe('Iter 6 — Multi-user checkout races', () => {
  it('6.1: 40 concurrent v1/v2 checkouts while switching vendor & proxy modes keep stats consistent with no unhandled rejections', async () => {
    const cp = await startCp();
    const unhandled: unknown[] = [];
    const onUnhandled = (err: unknown) => unhandled.push(err);
    process.on('unhandledRejection', onUnhandled);

    try {
      const modes = ['v1', 'v2_structural', 'v2_semantic', 'v1'] as const;
      const tasks: Promise<Response>[] = [];

      for (let i = 0; i < 40; i++) {
        const callerVersion = i % 3 === 0 ? 'v2' : 'v1';
        tasks.push(
          fetch(`${cp.url}/api/checkout/pay`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              amount: 49.99,
              currency: 'USD',
              callerVersion,
              idempotencyKey: `race_idem_${i}`,
            }),
          })
        );
        if (i % 10 === 0) {
          const nextVendor = modes[(i / 10) % modes.length]!;
          tasks.push(
            fetch(`${cp.url}/api/vendor/mode`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ mode: nextVendor }),
            })
          );
        }
        if (i % 12 === 0) {
          const nextProxy = i % 24 === 0 ? 'shadow' : 'enforce';
          tasks.push(
            fetch(`${cp.url}/api/proxy/mode`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ mode: nextProxy }),
            })
          );
        }
      }

      const results = await Promise.all(tasks);
      for (const res of results) {
        expect(res.status).toBeLessThan(500);
      }

      const stats = cp.proxy.getTrafficStats();
      expect(stats.totalRequests).toBe(40);
      expect(stats.v1Requests + stats.v2HeaderRequests).toBe(40);
      expect(stats.llmCallsInHotPath).toBe(0);
      expect(unhandled).toHaveLength(0);
    } finally {
      process.off('unhandledRejection', onUnhandled);
    }
  });

  it('[BUG-CN-01] 6.2: concurrent structural drift requests should compile rule v1 ONCE (no version stampede overwrite)', async () => {
    const basePolicy = loadPolicy(POLICY_PATH);
    const detector = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: {
        'POST /v1/charge': {
          stratifyBy: ['currency'],
          maxMedianRatio: 5.0,
          epochYearRange: [2020, 2035],
        },
      },
    });
    detector.seedBaseline('POST /v1/charge', makeSeedSamples(), 200);

    const v2Payload = JSON.stringify({
      meta: { api_version: '2.0' },
      data: {
        charge_id: 'ch_2001',
        status: 'paid',
        amount: 49.99,
        currency: 'USD',
        customer_mobile: '+1-555-0198',
        created_at: 1735130000,
        ledger_seq: '9007199254740993',
      },
    });

    // Gate all 15 in-flight fetches so they ALL pass `const activeRule = this.activeRules.get(...)` before resolving
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    let inFlight = 0;

    const proxy = new AirbagProxy({
      policy: basePolicy,
      upstreamBaseUrl: 'http://127.0.0.1:4100',
      detector,
      tokenizer: new PiiTokenizer('race-test'),
      allowLoopbackFromAllowlist: true,
      fetchImpl: async () => {
        inFlight++;
        if (inFlight === 15) release();
        await gate;
        return new Response(v2Payload, {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      },
    });

    const results = await Promise.all(
      Array.from({ length: 15 }, () =>
        proxy.forward({
          method: 'POST',
          path: '/v1/charge',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' }),
        })
      )
    );

    const active = proxy.getActiveRule('POST /v1/charge');
    const distinctRuleIds = new Set(results.map((r) => r.ruleId).filter(Boolean));
    expect(active).not.toBeNull();
    // Bug: all 15 requests saw `activeRule === null` before await, so all 15 re-synthesized v1..v15!
    expect(active?.version).toBe(1);
    expect(distinctRuleIds.size).toBe(1);
  });

  it('[BUG-CN-02] 6.3: concurrent EscalationBot.escalate() with identical signature should deduplicate to 1 issue (no alert storm)', async () => {
    const bot = new EscalationBot({
      github: { token: 'fake', owner: 'acme', repo: 'demo' },
      alertWebhook: { webhookUrl: 'http://127.0.0.1:1/never-called' },
    });
    // Stub Octokit issues.create with a 25ms async delay to simulate concurrent webhook/drift arrivals
    const fakeCreate = async () => {
      await new Promise((r) => setTimeout(r, 25));
      return { data: { number: Math.floor(Math.random() * 10000) + 100, html_url: 'https://github.test/i' } };
    };
    (bot as unknown as { octokit: { issues: { create: typeof fakeCreate } } }).octokit = {
      issues: { create: fakeCreate },
    };

    const drift = makeSemanticDrift('sig_concurrent_storm');
    const outcomes = await Promise.all(
      Array.from({ length: 10 }, () => bot.escalate({ drift, reason: '100x amount jump' }))
    );

    const createdCount = outcomes.filter((o) => !o.deduplicated).length;
    // Bug: because `issuesBySignature.set()` happens AFTER `await octokit.issues.create()`,
    // all 10 concurrent callers miss the dedup map and create multiple issues (up to hourly cap of 5)!
    expect(createdCount).toBe(1);
  });

  it('[BUG-CN-03] 6.4: POST /api/traffic/burst should persist compiled shims to disk just like /api/checkout/pay', async () => {
    const dir = makeTempDir('burst-persist');
    const statePath = join(dir, 'state.json');
    const cp = await startCp({ persistencePath: statePath });

    await fetch(`${cp.url}/api/vendor/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'v2_structural' }),
    });
    const burst = await fetch(`${cp.url}/api/traffic/burst`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ count: 5, currency: 'USD' }),
    });
    expect(burst.status).toBe(200);
    expect(cp.proxy.getAllRules()).toHaveLength(1);

    // Bug: POST /api/traffic/burst never calls persistNow(), so state.json still has 0 activeRules!
    const saved = new StatePersistenceStore(statePath).load();
    expect(saved?.activeRules).toHaveLength(1);
  });
});

describe('Iter 7 — Demo reset & Surgery race conditions', () => {
  async function enterAct1(cp: ControlPlaneHandle): Promise<void> {
    await fetch(`${cp.url}/api/vendor/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'v2_structural' }),
    });
    const res = await fetch(`${cp.url}/api/checkout/pay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', phone: '+1-555-0198' }),
    });
    expect(res.status).toBe(200);
  }

  it('[BUG-CN-04] 7.1: double-clicking POST /api/surgery/pr1 concurrently should NOT return 500 or duplicate PR #1 records', async () => {
    const cp = await startCp();
    await enterAct1(cp);

    const [r1, r2] = await Promise.all([
      fetch(`${cp.url}/api/surgery/pr1`, { method: 'POST' }),
      fetch(`${cp.url}/api/surgery/pr1`, { method: 'POST' }),
    ]);

    const statuses = [r1.status, r2.status];
    // Bug: no mutex/lock on SurgeryEngine.runPr1Migration(); same-ms calls collide on
    // branch/worktreeDir (HTTP 500), and different-ms calls push duplicate pr1_migrate records!
    expect(statuses).not.toContain(500);
    const pr1s = cp.surgery.listPullRequests().filter((p) => p.phase === 'pr1_migrate');
    expect(pr1s).toHaveLength(1);
  }, 90_000);

  it('7.2: PR #2 before PR #1 returns 409, double drain creates at most 1 PR #2, double merge returns 409', async () => {
    const cp = await startCp();

    // PR #2 before PR #1 must be rejected
    const earlyDrain = await fetch(`${cp.url}/api/surgery/drain`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ v1Count: 0, v2Count: 240, drainDays: 14 }),
    });
    expect(earlyDrain.status).toBe(409);

    await enterAct1(cp);
    const pr1Res = await fetch(`${cp.url}/api/surgery/pr1`, { method: 'POST' });
    expect(pr1Res.status).toBe(200);
    const pr1 = (await pr1Res.json()) as { prId: string };

    // Merging PR #1 directly must be rejected (409 INVALID_PR_PHASE)
    const badMerge = await fetch(`${cp.url}/api/surgery/pr2/merge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ prId: pr1.prId }),
    });
    expect(badMerge.status).toBe(409);

    // Concurrent drain calls
    const [d1, d2] = await Promise.all([
      fetch(`${cp.url}/api/surgery/drain`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ v1Count: 0, v2Count: 240, drainDays: 14 }),
      }),
      fetch(`${cp.url}/api/surgery/drain`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ v1Count: 0, v2Count: 240, drainDays: 14 }),
      }),
    ]);
    expect([200, 409]).toContain(d1.status);
    expect([200, 409]).toContain(d2.status);
    expect([d1.status, d2.status]).toContain(200);

    const pr2s = cp.surgery.listPullRequests().filter((p) => p.phase === 'pr2_delete_shim');
    expect(pr2s).toHaveLength(1);

    const pr2Id = pr2s[0]!.prId;
    const m1 = await fetch(`${cp.url}/api/surgery/pr2/merge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ prId: pr2Id }),
    });
    const m2 = await fetch(`${cp.url}/api/surgery/pr2/merge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ prId: pr2Id }),
    });
    expect(m1.status).toBe(200);
    expect(m2.status).toBe(409);
  }, 90_000);

  it('[BUG-CN-05] 7.3: POST /api/surgery/drain should persist PR #2 so it survives restart', async () => {
    const dir = makeTempDir('drain-persist');
    const statePath = join(dir, 'state.json');
    const cp = await startCp({ persistencePath: statePath });

    await enterAct1(cp);
    const pr1Res = await fetch(`${cp.url}/api/surgery/pr1`, { method: 'POST' });
    expect(pr1Res.status).toBe(200);

    const drainRes = await fetch(`${cp.url}/api/surgery/drain`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ v1Count: 0, v2Count: 240, drainDays: 14 }),
    });
    expect(drainRes.status).toBe(200);
    expect(cp.surgery.listPullRequests().some((p) => p.phase === 'pr2_delete_shim')).toBe(true);

    // Bug: POST /api/surgery/drain calls broadcastState() but NOT persistNow()!
    const saved = new StatePersistenceStore(statePath).load();
    expect(saved?.pullRequests.some((p) => p.phase === 'pr2_delete_shim')).toBe(true);
  }, 90_000);

  it('7.4: concurrent POST /api/demo/reset during POST /api/surgery/pr1 leaves no 500 or orphaned state', async () => {
    const cp = await startCp();
    await enterAct1(cp);

    const [pr1Res, resetRes] = await Promise.all([
      fetch(`${cp.url}/api/surgery/pr1`, { method: 'POST' }),
      fetch(`${cp.url}/api/demo/reset`, { method: 'POST' }),
    ]);

    expect([pr1Res.status, resetRes.status].every((s) => s < 500)).toBe(true);
    // Reset happened cleanly or PR #1 got 409; final state should be ACT_0_BASELINE if reset ran last
    const state = (await (await fetch(`${cp.url}/api/state`)).json()) as {
      act: string;
      activeRules: unknown[];
      pullRequests: unknown[];
    };
    if (state.activeRules.length === 0) {
      expect(state.pullRequests).toHaveLength(0);
    }
  }, 90_000);

  it('[BUG-CN-15] 7.4b: demo/reset during async PR #1 leaves zombie PR #1 inside ACT_0_BASELINE (torn state)', async () => {
    const cp = await startCp();
    await enterAct1(cp);

    // Simulate async network yield (e.g., OpenAI/GitHub API call) inside runPr1Migration
    let releasePr1!: () => void;
    const pr1Started = new Promise<void>((res) => {
      const orig = cp.surgery.runPr1Migration.bind(cp.surgery);
      cp.surgery.runPr1Migration = async (input) => {
        res();
        await new Promise<void>((r) => {
          releasePr1 = r;
        });
        // Simulate push of completed PR #1 after reset already ran
        const record = {
          prId: `pr1_${input.rule.rule_id}`,
          phase: 'pr1_migrate' as const,
          number: 1,
          title: 'zombie pr1',
          branch: 'airbag/zombie',
          baseBranch: 'main',
          url: '#pr-1',
          mode: 'local' as const,
          status: 'open' as const,
          bodyMarkdown: '',
          diff: '',
          filesChanged: [],
          checks: {
            typecheckPassed: true,
            typecheckOutput: 'ok',
            antiGamingPassed: true,
            antiGamingReport: { passed: true, violations: [], checkedFiles: [], baselineAssertions: 0, candidateAssertions: 0 },
            v2ContractPassed: true,
            v2ContractOutput: 'ok',
            retriesUsed: 0,
          },
          createdAt: new Date().toISOString(),
        };
        (cp.surgery as unknown as { pullRequests: typeof record[] }).pullRequests.push(record);
        void orig;
        return record;
      };
    });

    const pr1Fetch = fetch(`${cp.url}/api/surgery/pr1`, { method: 'POST' });
    await pr1Started;

    // Reset runs while PR #1 is awaiting OpenAI/GitHub!
    const resetRes = await fetch(`${cp.url}/api/demo/reset`, { method: 'POST' });
    expect(resetRes.status).toBe(200);

    // PR #1 finishes AFTER reset -> server cancels it cleanly with 409 SURGERY_CANCELLED
    releasePr1();
    const pr1Res = await pr1Fetch;
    expect(pr1Res.status).toBe(409);

    const state = (await (await fetch(`${cp.url}/api/state`)).json()) as {
      act: string;
      activeRules: unknown[];
      pullRequests: unknown[];
    };
    // Bug: state now has 0 activeRules (reset ran) AND 1 zombie PR #1 (ACT_3_PR1_OPEN)!
    expect(state.activeRules).toHaveLength(0);
    expect(state.pullRequests).toHaveLength(0);
  });

  it('7.5: concurrent PUT /api/policy with PUBLIC_DEMO_READONLY_POLICY=true vs false', async () => {
    const rawYaml = readFileSync(POLICY_PATH, 'utf8');
    const cpRo = await startCp({ publicDemoReadonlyPolicy: true });
    const roResults = await Promise.all(
      Array.from({ length: 10 }, () =>
        fetch(`${cpRo.url}/api/policy`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ yaml: rawYaml }),
        })
      )
    );
    expect(roResults.every((r) => r.status === 403)).toBe(true);

    const cpRw = await startCp({ publicDemoReadonlyPolicy: false });
    const rwResults = await Promise.all(
      Array.from({ length: 5 }, (_, i) =>
        fetch(`${cpRw.url}/api/policy`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            yaml: rawYaml.replace('zero_v1_days_before_pr2: 14', `zero_v1_days_before_pr2: ${10 + i}`),
          }),
        })
      )
    );
    expect(rwResults.every((r) => r.status === 200)).toBe(true);
    const getPolicy = (await (await fetch(`${cpRw.url}/api/policy`)).json()) as {
      yaml: string;
      summary: { zeroV1DaysBeforePr2: number };
    };
    // Active yaml and parsed summary must remain consistent (no torn write)
    expect(getPolicy.yaml).toContain(`zero_v1_days_before_pr2: ${getPolicy.summary.zeroV1DaysBeforePr2}`);
  });

  it('[BUG-CN-06] 7.6: POST /api/checkout/pay should use updated capability_header after live PUT /api/policy', async () => {
    const cp = await startCp({ publicDemoReadonlyPolicy: false });
    const rawYaml = readFileSync(POLICY_PATH, 'utf8');
    const updatedYaml = rawYaml.replace(
      'capability_header: "X-Airbag-Schema-Version"',
      'capability_header: "X-Custom-Contract-Ver"'
    );
    expect(updatedYaml).toContain('X-Custom-Contract-Ver');
    const put = await fetch(`${cp.url}/api/policy`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ yaml: updatedYaml }),
    });
    expect(put.status).toBe(200);

    await fetch(`${cp.url}/api/vendor/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'v2_structural' }),
    });

    const v2Pay = await fetch(`${cp.url}/api/checkout/pay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', callerVersion: 'v2' }),
    });
    const body = (await v2Pay.json()) as { callerVersion: string };
    // Bug: POST /api/checkout/pay reads `epPolicy` captured at startup instead of live `policy.endpoints[ENDPOINT_KEY]`,
    // so it sends `X-Airbag-Schema-Version: v2` instead of `X-Custom-Contract-Ver: v2`, causing proxy to classify it as v1!
    expect(body.callerVersion).toBe('v2');
  });
});

describe('Iter 8 — SSE fan-out & connection churn', () => {
  it('8.1: 40 simultaneous /api/events listeners churning mid-burst emit valid JSON frames and no MaxListeners warnings', async () => {
    const cp = await startCp();
    const warnings: Error[] = [];
    const onWarning = (w: Error) => warnings.push(w);
    process.on('warning', onWarning);

    try {
      const clients: Array<{ ctrl: AbortController; received: string; done: Promise<void> }> = [];
      const openClient = () => {
        const ctrl = new AbortController();
        const entry = { ctrl, received: '', done: Promise.resolve() };
        entry.done = (async () => {
          try {
            const res = await fetch(`${cp.url}/api/events`, { signal: ctrl.signal });
            const reader = res.body!.getReader();
            const dec = new TextDecoder();
            while (true) {
              const { done, value } = await reader.read();
              if (done) break;
              entry.received += dec.decode(value, { stream: true });
            }
          } catch {
            // Expected on abort
          }
        })();
        clients.push(entry);
        return entry;
      };

      // Open 40 concurrent SSE streams
      for (let i = 0; i < 40; i++) openClient();
      await new Promise((r) => setTimeout(r, 200));

      // Trigger burst while abruptly disconnecting half and reconnecting 10 new ones
      const burstP = fetch(`${cp.url}/api/traffic/burst`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ count: 15, currency: 'USD' }),
      });
      for (let i = 0; i < 20; i++) clients[i]!.ctrl.abort();
      const reconnected = Array.from({ length: 10 }, () => openClient());

      await burstP;
      await new Promise((r) => setTimeout(r, 200));

      // Every complete `data: {...}` frame on surviving + reconnected clients must be valid JSON
      let totalFrames = 0;
      for (const c of [...clients.slice(20), ...reconnected]) {
        const lines = c.received.split('\n');
        for (const line of lines) {
          if (!line.startsWith('data: ')) continue;
          const jsonStr = line.slice('data: '.length);
          expect(() => JSON.parse(jsonStr)).not.toThrow();
          totalFrames++;
        }
      }
      expect(totalFrames).toBeGreaterThanOrEqual(30);

      const maxListenerWarnings = warnings.filter((w) => w.name === 'MaxListenersExceededWarning');
      expect(maxListenerWarnings).toHaveLength(0);

      const t0 = Date.now();
      await cp.close();
      expect(Date.now() - t0).toBeLessThan(3000);

      for (const c of clients) c.ctrl.abort();
      await Promise.allSettled(clients.map((c) => c.done));
    } finally {
      process.off('warning', onWarning);
    }
  });

  it('[BUG-CN-07] 8.2: /api/events SSE response should include standard security headers and x-request-id', async () => {
    const cp = await startCp();
    const ctrl = new AbortController();
    try {
      const res = await fetch(`${cp.url}/api/events`, { signal: ctrl.signal });
      expect(res.status).toBe(200);
      // Bug: reply.hijack() bypasses Fastify's onSend hook, so /api/events omits all security headers!
      expect(res.headers.get('x-content-type-options')).toBe('nosniff');
      expect(res.headers.get('x-frame-options')).toBe('DENY');
      expect(res.headers.get('x-request-id')).toBeTruthy();
    } finally {
      ctrl.abort();
    }
  });
});

describe('Iter 9 — Persistence & restart crash resilience', () => {
  it('9.1: truncated JSON, corrupt JSON, and wrong schema version return null cleanly', () => {
    const dir = makeTempDir('corrupt-store');
    const file = join(dir, 'state.json');
    const store = new StatePersistenceStore(file);

    for (const bad of ['{truncated', 'not json', 'null', '123', '{"version":2,"activeRules":[]}', '{"version":"1","activeRules":[]}']) {
      writeFileSync(file, bad, 'utf8');
      expect(store.load()).toBeNull();
    }
  });

  it('[BUG-CN-08] 9.2: poisoned verifiedV2Samples/issues/pullRequests in state snapshot should NOT crash server startup', async () => {
    const dir = makeTempDir('poison-store');
    const file = join(dir, 'state.json');
    writeFileSync(
      file,
      JSON.stringify({
        version: 1,
        savedAt: new Date().toISOString(),
        proxyMode: 'enforce',
        activeRules: [],
        retiredRules: [],
        verifiedV2Samples: { 'POST /v1/charge': 'not-an-array' },
        issues: [null],
        pullRequests: [null],
      }),
      'utf8'
    );

    // Bug: StatePersistenceStore.load() skips Zod validation for verifiedV2Samples, issues, and pullRequests,
    // so EscalationBot.hydrateIssues() throws TypeError: Cannot read properties of null (reading 'signature') on startup!
    await expect(startCp({ persistencePath: file })).resolves.toBeDefined();
  });

  it('[BUG-CN-08b] 9.2b: poisoned verifiedV2Samples (non-array value) in state snapshot crashes server startup', async () => {
    const dir = makeTempDir('poison-samples');
    const file = join(dir, 'state.json');
    writeFileSync(
      file,
      JSON.stringify({
        version: 1,
        savedAt: new Date().toISOString(),
        proxyMode: 'enforce',
        activeRules: [],
        retiredRules: [],
        verifiedV2Samples: { 'POST /v1/charge': 'not-an-array' },
        issues: [],
        pullRequests: [],
      }),
      'utf8'
    );

    // Bug: proxy.hydrateState() calls arr.slice(-20) on unvalidated verifiedV2Samples entry -> TypeError!
    await expect(startCp({ persistencePath: file })).resolves.toBeDefined();
  });

  it('[BUG-CN-09] 9.3: AuditLog.verifyChain() should NOT throw TypeError on JSONL line containing null', () => {
    const dir = makeTempDir('audit-null');
    const auditFile = join(dir, 'audit.jsonl');
    writeFileSync(auditFile, 'null\n', 'utf8');

    const audit = new AuditLog(auditFile);
    // Bug: Object.keys(entry) throws TypeError: Cannot convert undefined or null to object when JSONL line is `null`!
    const result = audit.verifyChain();
    expect(result.valid).toBe(false);
  });

  it('[BUG-CN-10] 9.4: persistence failure (path is a directory) during POST /api/checkout/pay should degrade gracefully instead of 500 after charging upstream', async () => {
    const dir = makeTempDir('ro-dir');
    const collidingDir = join(dir, 'state-is-a-dir');
    mkdirSync(collidingDir);
    const cp = await startCp({ persistencePath: collidingDir });

    const res = await fetch(`${cp.url}/api/checkout/pay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD' }),
    });

    // Upstream charge already executed!
    expect(cp.vendor.getStats().uniqueCharges).toBe(1);
    // Bug: persistNow() has no try/catch, so renameSync fails with EISDIR/EPERM and returns HTTP 500 AFTER charging!
    expect(res.status).toBe(200);
  });

  it('9.5: 20 concurrent atomic saves never collide on temp filenames and leave valid JSON', async () => {
    const dir = makeTempDir('atomic-saves');
    const file = join(dir, 'state.json');
    const store = new StatePersistenceStore(file);

    const errs: unknown[] = [];
    await Promise.all(
      Array.from({ length: 20 }, async (_, i) => {
        try {
          store.save({
            proxyMode: i % 2 === 0 ? 'enforce' : 'shadow',
            activeRules: [],
            retiredRules: [],
            verifiedV2Samples: {},
            issues: [],
            pullRequests: [],
          });
        } catch (err) {
          errs.push(err);
        }
      })
    );

    expect(errs).toHaveLength(0);
    const loaded = store.load();
    expect(loaded).not.toBeNull();
    expect(loaded?.version).toBe(1);
  });
});

describe('Iter 10 — HTTP robustness, rate limiting & auth edge cases', () => {
  it('[BUG-CN-11] 10.1: X-Forwarded-For spoofing under trustProxy:true completely bypasses admin rate limiter', async () => {
    const cp = await startCp({ adminRateLimitMax: 3, trustProxy: true });
    const statuses: number[] = [];

    for (let i = 0; i < 6; i++) {
      const res = await fetch(`${cp.url}/api/policy`, {
        headers: { 'X-Forwarded-For': `198.51.100.${i + 1}` },
      });
      statuses.push(res.status);
    }

    // With trustProxy:true, client-supplied XFF rotates rate-limit key on every request — zero 429s!
    // (When trustProxy:false, 429 fires starting at request #4.)
    expect(statuses.filter((s) => s === 429).length).toBeGreaterThan(0);
  });

  it('10.2: IPv6-mapped IPv4 (::ffff:127.0.0.1) vs 127.0.0.1 share distinct keys in SlidingWindowRateLimiter', () => {
    const rl = new SlidingWindowRateLimiter({ maxRequests: 2, windowMs: 60_000 });
    expect(rl.check('127.0.0.1', 1000).allowed).toBe(true);
    expect(rl.check('127.0.0.1', 1001).allowed).toBe(true);
    expect(rl.check('127.0.0.1', 1002).allowed).toBe(false);
    // Same host via IPv6-mapped representation gets a fresh bucket
    expect(rl.check('::ffff:127.0.0.1', 1003).allowed).toBe(true);
  });

  it('10.3: malformed JSON, wrong Content-Type, oversized body, wrong HTTP methods, and chunked missing Content-Length', async () => {
    const cp = await startCp();
    const port = getPort(cp);

    const badJson = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/api/checkout/pay',
      headers: { 'Content-Type': 'application/json' },
      body: '{bad',
    });
    expect(badJson.status).toBe(400);

    const badCt = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/api/checkout/pay',
      headers: { 'Content-Type': 'text/plain' },
      body: '{"amount":10}',
    });
    // Fastify parses text/plain as string so Zod returns 422 (or 415 on stricter frameworks)
    expect([415, 422]).toContain(badCt.status);

    const hugeBody = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/api/checkout/pay',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 10, note: 'x'.repeat(1_200_000) }),
    });
    expect(hugeBody.status).toBe(413);

    const wrongMethod = await rawHttpRequest({
      port,
      method: 'DELETE',
      path: '/api/health',
    });
    expect([404, 405]).toContain(wrongMethod.status);

    const chunkedOk = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/api/checkout/pay',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD' }),
      chunked: true,
    });
    expect(chunkedOk.status).toBe(200);
  });

  it('10.4: admin Bearer token edge cases (empty, whitespace, Latin-1/emoji Unicode, wrong length, lowercase bearer)', async () => {
    const token = 'airbag-secret-é-tok';
    const cp = await startCp({ adminToken: token });

    const cases: Array<{ header?: string; expected: number }> = [
      { expected: 401 },
      { header: '', expected: 401 },
      { header: 'Bearer ', expected: 401 },
      { header: 'Bearer    ', expected: 401 },
      { header: `bearer ${token}`, expected: 401 },
      { header: `Bearer ${token}x`, expected: 401 },
      { header: `Bearer airbag-secret-e-tok`, expected: 401 },
      { header: `Bearer ${token}`, expected: 200 },
    ];

    for (const c of cases) {
      const headers: Record<string, string> = {};
      if (c.header !== undefined) headers.authorization = c.header;
      const res = await fetch(`${cp.url}/api/policy`, { headers });
      expect(res.status).toBe(c.expected);
    }

    // Also verify multi-byte emoji token via Fastify inject doesn't crash timingSafeEqual
    const cpEmoji = await startCp({ adminToken: 'secret-🔑-tok' });
    const emojiBad = await cpEmoji.app.inject({
      method: 'GET',
      url: '/api/policy',
      headers: { authorization: 'Bearer secret-key-tok' },
    });
    expect(emojiBad.statusCode).toBe(401);
  });

  it('[BUG-CN-12] 10.5: POST /api/checkout/pay and POST /api/traffic/burst remain unauthenticated & unthrottled even when AIRBAG_ADMIN_TOKEN is set', async () => {
    const cp = await startCp({ adminToken: 'super-secret-token', adminRateLimitMax: 2 });

    // Admin route IS protected
    const policyRes = await fetch(`${cp.url}/api/policy`);
    expect(policyRes.status).toBe(401);

    // Burst route triggers 5 upstream charges per call with ZERO auth and ZERO rate limiting!
    const burstRes = await fetch(`${cp.url}/api/traffic/burst`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ count: 5, currency: 'USD' }),
    });
    expect(burstRes.status).toBe(401);
  });

  it('[BUG-CN-13] 10.6a: Prometheus histogram emits NaN/Infinity sum on non-finite overhead sample', () => {
    const histLines = formatOverheadHistogramPrometheus([1.2, NaN, Infinity]);
    const sumLine = histLines.find((l) => l.startsWith('airbag_proxy_overhead_ms_sum '));
    expect(sumLine).not.toContain('NaN');
    expect(sumLine).not.toContain('Infinity');
  });

  it('[BUG-CN-14] 10.6b: logger sanitizeFields fails to redact nested secret keys', () => {
    // Request ID sanitization should reject CRLF / oversized strings
    const crlfId = getOrCreateRequestId({ 'x-request-id': 'ok\r\nX-Injected: 1' });
    expect(crlfId).not.toContain('\r');
    expect(crlfId).not.toContain('\n');

    // Nested secret redaction check
    const logged: string[] = [];
    const logger = createLogger('control_plane', (line) => logged.push(line));
    logger.info('test_event', { authorization: 'top-secret', headers: { authorization: 'nested-secret' } });
    expect(logged[0]).not.toContain('top-secret');
    expect(logged[0]).not.toContain('nested-secret');
  });

  it('10.7: /metrics endpoint enforces strictly bounded Prometheus label cardinality', async () => {
    const cp = await startCp();
    const res = await fetch(`${cp.url}/metrics`);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('text/plain; version=0.0.4');
    const text = await res.text();
    expect(text).toContain('airbag_llm_hot_path_calls_total 0');
    expect(text.endsWith('\n')).toBe(true);
    expect(text).not.toContain('NaN');
    expect(text).not.toContain('Infinity');
    const metricLines = text.split('\n').filter((l) => l && !l.startsWith('#'));
    // Strictly bounded (< 30 series)
    expect(metricLines.length).toBeLessThan(30);
    expect(existsSync(POLICY_PATH)).toBe(true);
  });
});
