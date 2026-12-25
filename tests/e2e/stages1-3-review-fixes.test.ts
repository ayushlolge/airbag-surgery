import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseProxyCliArgs } from '../../src/cli/proxy-cmd.js';
import { DriftDetector } from '../../src/drift/detector.js';
import { parseGitHubWebhookEvent } from '../../src/github/webhook-receiver.js';
import { AuditLog } from '../../src/persistence/audit-log.js';
import { SlidingWindowRateLimiter } from '../../src/security/rate-limiter.js';
import { createControlPlaneServer } from '../../src/server/index.js';
import type { CompiledShimRule } from '../../src/shim/dsl.js';
import { planAstMigration } from '../../src/surgery/ast-migrator.js';

describe('Stages 1–3 Independent Code Review Regression Suite', () => {
  it('CR1: GET /api/shadow/report requires Bearer admin token when AIRBAG_ADMIN_TOKEN is set', async () => {
    const cp = await createControlPlaneServer({ vendorPort: 0, adminToken: 'cr1-secret-token' });
    await cp.app.listen({ port: 0, host: '127.0.0.1' });
    const addr = cp.app.server.address();
    const url = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`;
    try {
      expect((await fetch(`${url}/api/shadow/report`)).status).toBe(401);
      expect(
        (await fetch(`${url}/api/shadow/report`, { headers: { Authorization: 'Bearer cr1-secret-token' } })).status
      ).toBe(200);
    } finally {
      await cp.close();
    }
  });

  it('CR2/CR3: AST migrator refuses partial nested move_path leaf renames and flags multi-interface collisions', () => {
    const repo = mkdtempSync(join(tmpdir(), 'airbag-cr-ast-'));
    try {
      const appDir = join(repo, 'app/src');
      mkdirSync(appDir, { recursive: true });
      writeFileSync(
        join(repo, 'app/tsconfig.json'),
        JSON.stringify({ compilerOptions: { target: 'ES2022', module: 'NodeNext', moduleResolution: 'NodeNext', strict: true, types: [], skipLibCheck: true, noEmit: true }, include: ['src/**/*.ts'] }),
        'utf8'
      );
      writeFileSync(
        join(appDir, 'models.ts'),
        'export interface Customer { phone: string; }\nexport interface Vendor { phone: string; }\n',
        'utf8'
      );

      // Multi-interface collision -> MUST flag, NOT rewrite both interfaces blindly!
      const renameRule: CompiledShimRule = {
        rule_id: 'shim_col',
        version: 1,
        endpoint: 'POST /v1/x',
        capability_header: 'X-Airbag-Schema-Version',
        response_ops: [{ op: 'rename', from: 'mobile', to: 'phone' }],
        bigint_safe: true,
        expires_after_zero_v1_days: 14,
        created_at: new Date().toISOString(),
        verified_samples: 1,
        rationale: [],
        active: true,
      };
      const plan1 = planAstMigration({ workRoot: repo, checkoutDir: 'app', rule: renameRule });
      expect(plan1.edits).toHaveLength(0);
      expect(plan1.untypedBoundariesFlagged.some((m) => m.includes('ambiguous interface property'))).toBe(true);

      // Nested move_path -> MUST skip safely with diagnostic
      const moveRule: CompiledShimRule = {
        ...renameRule,
        rule_id: 'shim_mv',
        response_ops: [{ op: 'move_path', from: 'buyer.contact.mobile', to: 'user.phone' }],
      };
      const plan2 = planAstMigration({ workRoot: repo, checkoutDir: 'app', rule: moveRule });
      expect(plan2.edits).toHaveLength(0);
      expect(plan2.untypedBoundariesFlagged.some((m) => m.includes('Nested move_path'))).toBe(true);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it('CR4: in-memory AuditLog stays CHAIN VERIFIED after >500 entries and detects injected JSONL fields on disk', () => {
    const mem = new AuditLog();
    for (let i = 0; i < 520; i++) {
      mem.record({ actor: 'ops', action: 'tick', target: `t_${i}`, outcome: 'allowed' });
    }
    const verifyMem = mem.verifyChain();
    expect(verifyMem.valid).toBe(true);
    expect(verifyMem.truncated).toBe(true);

    const dir = mkdtempSync(join(tmpdir(), 'airbag-cr4-'));
    try {
      const p = join(dir, 'audit.jsonl');
      const disk = new AuditLog(p);
      disk.record({ actor: 'alice', action: 'a', target: 'b', outcome: 'allowed', details: { x: 1, y: 2 } });
      const existing = JSON.parse(readFileSync(p, 'utf8').trim()) as Record<string, unknown>;
      const injected = JSON.stringify({ ...existing, injected: true }) + '\n';
      writeFileSync(p, injected, 'utf8');
      expect(disk.verifyChain().valid).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('CR5: DriftDetector does NOT double-fire magnitude on epoch jump & handles nested success anchor', () => {
    const det = new DriftDetector({ minSemanticSampleFloor: 50 });
    const seed = Array.from({ length: 50 }, (_, i) => ({
      payment: { charge_id: `ch_${i}`, status: 'paid' },
      created_at: 1735130000 + i,
    }));
    det.seedBaseline('POST /v1/charge', seed, 200);

    // Epoch s -> ms should emit ONLY semantic_epoch (NOT semantic_magnitude!)
    const epEvents = det.observe(
      'POST /v1/charge',
      { payment: { charge_id: 'ch_99', status: 'paid' }, created_at: 1735130000000 },
      { statusCode: 200 }
    );
    expect(epEvents.some((e) => e.kind === 'semantic_epoch')).toBe(true);
    expect(epEvents.some((e) => e.kind === 'semantic_magnitude')).toBe(false);

    // Healthy nested payload with an `error` sibling must NOT falsely fire semantic_error_envelope
    const nestedErrOk = det.observe(
      'POST /v1/charge',
      { payment: { charge_id: 'ch_100', status: 'paid' }, error: 'non_fatal_warning', created_at: 1735130060 },
      { statusCode: 200 }
    );
    expect(nestedErrOk.some((e) => e.kind === 'semantic_error_envelope')).toBe(false);
  });

  it('CR6: webhook checks baseBranch & expectedRepo; CLI rejects --flag-as-value; LRU limiter protects blocked keys', () => {
    expect(
      parseGitHubWebhookEvent(
        'pull_request',
        { action: 'closed', repository: { full_name: 'other/repo' }, pull_request: { merged: true, head: { ref: 'b' }, base: { ref: 'main' } } },
        { baseBranch: 'main', expectedRepo: 'myorg/myrepo' }
      ).kind
    ).toBe('ignored');
    expect(
      parseGitHubWebhookEvent(
        'pull_request',
        { action: 'closed', repository: { full_name: 'myorg/myrepo' }, pull_request: { merged: true, head: { ref: 'b' }, base: { ref: 'develop' } } },
        { baseBranch: 'main', expectedRepo: 'myorg/myrepo' }
      ).kind
    ).toBe('ignored');

    expect(parseProxyCliArgs(['--policy', '--upstream', 'http://127.0.0.1:4100']).ok).toBe(false);

    const limiter = new SlidingWindowRateLimiter({ maxRequests: 1, windowMs: 60_000, maxKeys: 10 });
    expect(limiter.check('attacker', 1000).allowed).toBe(true);
    expect(limiter.check('attacker', 1100).allowed).toBe(false); // refreshes LRU
    for (let i = 0; i < 9; i++) limiter.check(`new_${i}`, 1200 + i);
    // Attacker must STILL be blocked (not evicted by 9 newcomers!)
    expect(limiter.check('attacker', 1500).allowed).toBe(false);
  });
});
