import { createHmac } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import Fastify from 'fastify';
import { describe, expect, it } from 'vitest';
import { createStandaloneProxyServer, parseProxyCliArgs } from '../../src/cli/proxy-cmd.js';
import { DriftDetector } from '../../src/drift/detector.js';
import { sendAlertWebhook, validateAlertWebhookUrl } from '../../src/escalation/webhook-notifier.js';
import { parseGitHubWebhookEvent, verifyGitHubWebhookSignature } from '../../src/github/webhook-receiver.js';
import { AuditLog } from '../../src/persistence/audit-log.js';
import { StatePersistenceStore } from '../../src/persistence/store.js';
import { parsePolicyYaml } from '../../src/policy/loader.js';
import { checkUpstreamUrlAllowed, isPrivateOrReservedIp } from '../../src/policy/ssrf.js';
import { PiiTokenizer } from '../../src/policy/tokenizer.js';
import { AirbagProxy } from '../../src/proxy/proxy.js';
import { McpDriftGuard } from '../../src/sdk/mcp-drift-guard.js';
import { PostHmacWebhookGuard, verifyHmacSha256Signature } from '../../src/sdk/webhook-hook.js';
import { SlidingWindowRateLimiter } from '../../src/security/rate-limiter.js';
import { createControlPlaneServer } from '../../src/server/index.js';
import { applyResponseOps, hasDuplicateJsonKeys, type CompiledShimRule } from '../../src/shim/dsl.js';
import { checkDiffAntiGaming } from '../../src/surgery/anti-gaming.js';
import { applySpanEdits, planAstMigration } from '../../src/surgery/ast-migrator.js';
import { runCustomContractVerify } from '../../src/surgery/sandbox-runner.js';

const BASE_YAML = readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8');
const BASE_POLICY = parsePolicyYaml(BASE_YAML);

describe('Hardening Rounds 11–20 — Full-Project Adversarial Testing & Debugging', () => {
  it('Round 11: preserves binary/non-JSON responses, handles problem+json & oversized payloads via standalone proxy', async () => {
    const upstream = Fastify({ logger: false });
    const rawPng = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0xfe, 0x00, 0x01]);
    upstream.get('/asset.png', async (_req, reply) => {
      return reply.type('image/png').send(rawPng);
    });
    upstream.get('/problem', async (_req, reply) => {
      return reply.code(400).type('application/problem+json').send(JSON.stringify({ title: 'Bad Input', status: 400 }));
    });
    upstream.get('/huge', async (_req, reply) => {
      return reply.type('application/json').send('{"pad":"' + 'x'.repeat(2 * 1024 * 1024 + 512) + '"}');
    });
    await upstream.listen({ port: 0, host: '127.0.0.1' });
    const uAddr = upstream.server.address();
    const uPort = typeof uAddr === 'object' && uAddr ? uAddr.port : 0;

    const dir = mkdtempSync(join(tmpdir(), 'airbag-r11-'));
    const polPath = join(dir, 'policy.yaml');
    writeFileSync(polPath, BASE_YAML.replace('upstream_allowlist:', `upstream_allowlist:\n  - http://127.0.0.1:${uPort}`), 'utf8');

    const proxySrv = await createStandaloneProxyServer({
      policyPath: polPath,
      upstreamUrl: `http://127.0.0.1:${uPort}`,
      port: 0,
      host: '127.0.0.1',
      shadow: true,
      allowLoopback: true,
    });
    try {
      const binRes = await fetch(`${proxySrv.url}/asset.png`);
      expect(binRes.status).toBe(200);
      const binBuf = Buffer.from(await binRes.arrayBuffer());
      expect(binBuf.equals(rawPng)).toBe(true);

      const probRes = await fetch(`${proxySrv.url}/problem`);
      expect(probRes.status).toBe(400);
      expect(await probRes.text()).toContain('Bad Input');

      const hugeRes = await fetch(`${proxySrv.url}/huge`);
      expect(hugeRes.status).toBe(413);
    } finally {
      await proxySrv.app.close();
      await upstream.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('Round 12: shadow stacked drift (v1 -> v2 -> v3) reports wouldBlock & policy tightening purges staged rules', async () => {
    const v1 = { charge_id: 'ch_1', status: 'paid', amount: 49.99, currency: 'USD', user_phone: '+1-555-0198', created_at: 1735130000 };
    const v2 = { data: { charge_id: 'ch_1', status: 'paid', amount: 49.99, currency: 'USD', customer_mobile: '+1-555-0198', created_at: 1735130000 } };
    const v3 = { data: { charge_id: 'ch_1', status: 'paid', amount: 49.99, currency: 'USD', primary_contact_uri: 'tel:123', created_at: 1735130000 } };

    let phase: 'v2' | 'v3' = 'v2';
    const detector = new DriftDetector();
    detector.seedBaseline('POST /v1/charge', [v1], 200);
    const proxy = new AirbagProxy({
      policy: BASE_POLICY,
      upstreamBaseUrl: 'http://127.0.0.1:4100',
      detector,
      tokenizer: new PiiTokenizer('r12'),
      mode: 'shadow',
      allowLoopbackFromAllowlist: true,
      fetchImpl: async () => new Response(JSON.stringify(phase === 'v2' ? v2 : v3), { status: 200, headers: { 'content-type': 'application/json' } }),
    });

    const r2 = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(r2.status).toBe(200);
    expect(r2.blocked).toBe(false);
    expect(proxy.getStagedShadowRules()).toHaveLength(1);

    // Stacked v3 drift breaks staged ops -> shadow MUST dry-run and record wouldBlock (never 422!)
    phase = 'v3';
    const r3 = await proxy.forward({ method: 'POST', path: '/v1/charge', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(r3.status).toBe(200);
    expect(r3.blocked).toBe(false);
    expect(r3.headers['x-airbag-shadow-would-block']).toBe('shim_op_failed');
    expect(proxy.getShadowReport().wouldBlockCount).toBe(1);

    // Tighten policy (remove route alias / endpoint) -> staged rule MUST be purged immediately!
    const tightened = { ...BASE_POLICY, endpoints: {} };
    proxy.setPolicy(tightened);
    expect(proxy.getStagedShadowRules()).toHaveLength(0);
    expect(proxy.promoteShadowRule('POST /v1/charge')).toBeNull();
  });

  it('Round 13: multi-key stratum collisions, nested envelope semantic checks & epoch double-fire guard', () => {
    const det = new DriftDetector({
      minSemanticSampleFloor: 50,
      endpointConfigs: { 'POST /v1/charge': { stratifyBy: ['region', 'tier'], maxMedianRatio: 5.0 } },
    });
    const seedA = Array.from({ length: 50 }, (_, i) => ({
      id: `a_${i}`,
      region: 'USD:EU',
      tier: 'west',
      payment: { amount: 10.0 },
      meta: { created_at: 1735130000 + i },
    }));
    const seedB = Array.from({ length: 50 }, (_, i) => ({
      id: `b_${i}`,
      region: 'USD',
      tier: 'EU:west',
      payment: { amount: 1000.0 },
      meta: { created_at: 1735130000 + i },
    }));
    det.seedBaseline('POST /v1/charge', [...seedA, ...seedB], 200);

    // 1000.0 is normal for (USD, EU:west) — MUST NOT false-alarm due to colon collision with (USD:EU, west)!
    const okB = det.observe(
      'POST /v1/charge',
      { id: 'b_ok', region: 'USD', tier: 'EU:west', payment: { amount: 1000.0 }, meta: { created_at: 1735130060 } },
      { statusCode: 200 }
    );
    expect(okB.some((e) => e.kind === 'semantic_magnitude')).toBe(false);

    // 100x jump on (USD:EU, west) MUST fire!
    const badA = det.observe(
      'POST /v1/charge',
      { id: 'a_bad', region: 'USD:EU', tier: 'west', payment: { amount: 1000 }, meta: { created_at: 1735130060 } },
      { statusCode: 200 }
    );
    expect(badA.some((e) => e.kind === 'semantic_magnitude' && e.semanticDetails?.field === 'payment.amount')).toBe(true);

    // Nested epoch ns overflow fires semantic_epoch ONLY (never magnitude double-fire!)
    const epJump = det.observe(
      'POST /v1/charge',
      { id: 'a_ep', region: 'USD:EU', tier: 'west', payment: { amount: 10.0 }, meta: { created_at: 1735130000000000000 } },
      { statusCode: 200 }
    );
    expect(epJump.some((e) => e.kind === 'semantic_epoch')).toBe(true);
    expect(epJump.some((e) => e.kind === 'semantic_magnitude')).toBe(false);
  });

  it('Round 14: JSON escape dup-keys, signed int64 bounds, sentinel spoof & PII redaction', () => {
    expect(hasDuplicateJsonKeys('{"amount": 10, "\\u0061mount": 999}')).toBe(true);
    expect(hasDuplicateJsonKeys('{"a":{"b":1,"\\u0062":2}}')).toBe(true);

    // Signed 64-bit min/max preserved verbatim
    const bigRes = applyResponseOps('{"id":"x","max":9223372036854775807,"min":-9223372036854775808}', [
      { op: 'rename', from: 'id', to: 'ref' },
    ]);
    expect(bigRes.ok).toBe(true);
    if (bigRes.ok) {
      expect(bigRes.body).toContain('9223372036854775807');
      expect(bigRes.body).toContain('-9223372036854775808');
    }

    // Raw-int sentinel spoof must remain safely JSON-escaped (never spliced raw!)
    const spoofRes = applyResponseOps('{"evil":{"__airbagRawInt":"1,\\"admin\\":true"}}', [
      { op: 'pick', keys: ['evil'] },
    ]);
    expect(spoofRes.ok).toBe(true);
    if (spoofRes.ok) {
      const parsed = JSON.parse(spoofRes.body) as { admin?: unknown };
      expect(parsed.admin).toBeUndefined();
    }

    // PII tokenizer redacts email, phone, JWT, PAN while preserving numeric ledger_seq
    const tok = new PiiTokenizer('r14');
    const out = tok.tokenizePayload({
      email: 'alice@example.com',
      phone: '(415) 555-0198',
      jwt: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signaturepart',
      pan: '4111-1111-1111-1111',
      ledger_seq: '9007199254740993',
    });
    expect(out.value.email).toContain('@tokenized.invalid');
    expect(out.value.phone).not.toBe('(415) 555-0198');
    expect(out.value.jwt).toBe('[REDACTED_SECRET]');
    expect(out.value.pan).toBe('[REDACTED_PAN]');
    expect(out.value.ledger_seq).toBe('9007199254740993');
  });

  it('Round 15: comprehensive SSRF IPv4/IPv6/DNS matrix & GitHub webhook tampering checks', async () => {
    const blockedIps = [
      '127.0.0.1',
      '10.0.0.1',
      '172.16.0.1',
      '192.168.1.1',
      '169.254.169.254',
      '100.64.0.1',
      '224.0.0.1',
      '::1',
      '::',
      '0:0:0:0:0:0:0:1',
      '::ffff:127.0.0.1',
      '0:0:0:0:0:ffff:7f00:1',
      '0:0:0:0:0:ffff:169.254.169.254',
      'fe80::1',
      'fe90::1',
      'ff02::1',
      'fc00::1',
      'fd12:3456::1',
      '64:ff9b::10.0.0.1',
      '2002:7f00:0001::',
      '::127.0.0.1',
    ];
    for (const ip of blockedIps) {
      expect(isPrivateOrReservedIp(ip), `Expected ${ip} blocked`).toBe(true);
    }

    expect(validateAlertWebhookUrl('https://user:pass@hooks.example.com/a').allowed).toBe(false);
    expect(validateAlertWebhookUrl('https://localhost./a').allowed).toBe(false);
    expect(validateAlertWebhookUrl('https://evil.localhost/a').allowed).toBe(false);
    expect(checkUpstreamUrlAllowed(BASE_POLICY, 'http://admin:pw@127.0.0.1:4100/v1/charge', { allowLoopbackFromAllowlist: true }).allowed).toBe(false);

    // Mixed good + private DNS record MUST fail closed!
    const mixedDns = await sendAlertWebhook(
      {
        webhookUrl: 'https://dual.attacker.example/hook',
        dnsLookup: async () => [{ address: '93.184.216.34' }, { address: '169.254.169.254' }],
      },
      { issueNumber: 1, title: 't', severity: 'CRITICAL', endpointKey: 'POST /v1/charge', reason: 'r', url: '#1' }
    );
    expect(mixedDns.sent).toBe(false);

    // GitHub webhook strict HMAC checks (whitespace, wrong length, wrong repo/base)
    const secret = 's_r15';
    const goodSig = 'sha256=' + createHmac('sha256', secret).update('{}').digest('hex');
    expect(verifyGitHubWebhookSignature({ rawBody: '{}', signatureHeader: ` ${goodSig}`, secret })).toBe(false);
    expect(verifyGitHubWebhookSignature({ rawBody: '{}', signatureHeader: 'sha256=1234', secret })).toBe(false);
    expect(verifyGitHubWebhookSignature({ rawBody: '{}', signatureHeader: goodSig, secret })).toBe(true);
    expect(parseGitHubWebhookEvent('pull_request', { action: 'closed', repository: { full_name: 'x/y' }, pull_request: { merged: false, head: { ref: 'b' }, base: { ref: 'main' } } }).kind).toBe('ignored');
  });

  it('Round 16: AuditLog canonical key-order stability, tamper detection & store validation', () => {
    const dir = mkdtempSync(join(tmpdir(), 'airbag-r16-'));
    try {
      const logPath = join(dir, 'audit.jsonl');
      const log = new AuditLog(logPath);
      log.record({ actor: 'ops', action: 'test', target: 'x', outcome: 'allowed', details: { b: 2, a: 1 } });
      log.record({ actor: 'ops', action: 'test2', target: 'y', outcome: 'allowed', details: { nested: { z: 9, y: 8 } } });
      expect(log.verifyChain().valid).toBe(true);

      // Reorder nested keys inside `details` on disk — recursive canonicalization keeps chain VALID!
      const lines = readFileSync(logPath, 'utf8').trim().split('\n');
      const first = JSON.parse(lines[0]!) as { details: Record<string, number> };
      first.details = { a: 1, b: 2 };
      writeFileSync(logPath, [JSON.stringify(first), lines[1]!].join('\n') + '\n', 'utf8');
      expect(new AuditLog(logPath).verifyChain().valid).toBe(true);

      // Delete line 1 (break chain) -> INVALID!
      writeFileSync(logPath, lines[1]! + '\n', 'utf8');
      expect(new AuditLog(logPath).verifyChain().valid).toBe(false);

      // Store rejects corrupted JSON & wrong version
      const snap = join(dir, 'snap.json');
      writeFileSync(snap, '{not json', 'utf8');
      expect(new StatePersistenceStore(snap).load()).toBeNull();
      writeFileSync(snap, JSON.stringify({ version: 2, activeRules: [] }), 'utf8');
      expect(new StatePersistenceStore(snap).load()).toBeNull();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('Round 17: CLI flag fuzzing, --seed safety & LRU rate-limiter expiry pruning', async () => {
    expect(parseProxyCliArgs(['--upstream', 'http://127.0.0.1:4100', '--port', '-1']).ok).toBe(false);
    expect(parseProxyCliArgs(['--upstream', 'http://127.0.0.1:4100', '--port', '70000']).ok).toBe(false);
    expect(parseProxyCliArgs(['--upstream', 'http://127.0.0.1:4100', '--port', 'abc']).ok).toBe(false);
    expect(parseProxyCliArgs(['--admin-token', '--shadow', '--upstream', 'http://127.0.0.1:4100']).ok).toBe(false);
    expect(parseProxyCliArgs(['--bogus', '1', '--upstream', 'http://127.0.0.1:4100']).ok).toBe(false);

    // --seed rejects unknown endpoints cleanly
    const dir = mkdtempSync(join(tmpdir(), 'airbag-r17-'));
    const polPath = join(dir, 'p.yaml');
    const seedPath = join(dir, 'seed.json');
    writeFileSync(polPath, BASE_YAML, 'utf8');
    writeFileSync(seedPath, JSON.stringify({ 'POST /evil': [{ a: 1 }] }), 'utf8');
    await expect(
      createStandaloneProxyServer({
        policyPath: polPath,
        upstreamUrl: 'http://127.0.0.1:4100',
        port: 0,
        host: '127.0.0.1',
        shadow: true,
        allowLoopback: true,
        seedPath,
      })
    ).rejects.toThrow(/unknown or disallowed endpoint/);
    rmSync(dir, { recursive: true, force: true });

    // Rate limiter prunes expired entries before evicting active blocked keys
    const rl = new SlidingWindowRateLimiter({ maxRequests: 1, windowMs: 10_000, maxKeys: 10 });
    for (let i = 0; i < 9; i++) rl.check(`old_${i}`, 1000);
    rl.check('hot_bad', 9000);
    expect(rl.check('hot_bad', 9500).allowed).toBe(false);
    // At t=12000 all old_* entries expired; adding new_1 prunes them without evicting hot_bad
    rl.check('new_1', 12000);
    expect(rl.check('hot_bad', 12500).allowed).toBe(false);
  });

  it('Round 18: AST migrator TemplateHead/alias/shorthand/overlap/escape & Anti-Gaming gates', () => {
    const repo = mkdtempSync(join(tmpdir(), 'airbag-r18-'));
    try {
      mkdirSync(join(repo, 'svc/src/__tests__'), { recursive: true });
      writeFileSync(
        join(repo, 'svc/tsconfig.json'),
        JSON.stringify({ compilerOptions: { target: 'ES2022', module: 'NodeNext', moduleResolution: 'NodeNext', strict: true, types: [], skipLibCheck: true, noEmit: true }, include: ['src/**/*.ts'] }),
        'utf8'
      );
      writeFileSync(
        join(repo, 'svc/src/order.ts'),
        [
          'export interface Order { order_phone: string; }',
          'export function getUrl(id: string): string { return `/v1/orders/${id}`; }',
          'export function readAlias(o: Order): string { const { order_phone: p } = o; return p; }',
          'export function makeOrder(order_phone: string): Order { return { order_phone }; }',
        ].join('\n'),
        'utf8'
      );
      writeFileSync(
        join(repo, 'svc/src/__tests__/helper.ts'),
        'export const touchedCheck = "/v1/orders/test";',
        'utf8'
      );

      const rule: CompiledShimRule = {
        rule_id: 'shim_r18',
        version: 1,
        endpoint: 'GET /v1/orders',
        route_rewrite: { to_path: '/v2/orders', allowlisted_host_only: true },
        capability_header: 'X-Airbag-Schema-Version',
        response_ops: [{ op: 'rename', from: 'contact_mobile', to: 'order_phone' }],
        bigint_safe: true,
        expires_after_zero_v1_days: 14,
        created_at: new Date().toISOString(),
        verified_samples: 1,
        rationale: [],
        active: true,
      };

      // Traversal checkoutDir rejected
      expect(() => planAstMigration({ workRoot: repo, checkoutDir: '../outside', rule })).toThrow(/escapes/);

      const plan = planAstMigration({ workRoot: repo, checkoutDir: 'svc', rule });
      expect(plan.filesTouched).toEqual(['svc/src/order.ts']);
      expect(plan.edits.some((e) => e.replacement.includes('/v2/orders'))).toBe(true);
      expect(plan.edits.some((e) => e.replacement === 'contact_mobile: order_phone')).toBe(true);

      // Conflicting overlapping spans MUST throw
      expect(() =>
        applySpanEdits(repo, 'svc', [
          { file: 'svc/src/order.ts', start: 0, end: 10, replacement: 'A', rationale: '1' },
          { file: 'svc/src/order.ts', start: 5, end: 15, replacement: 'B', rationale: '2' },
        ])
      ).toThrow(/Conflicting overlapping/);

      // Sandbox runner & Anti-Gaming checks
      expect(runCustomContractVerify({ cwd: repo, args: ['-r', 'foo.js'] }).passed).toBe(false);
      const ag = checkDiffAntiGaming({
        unifiedDiff: [
          'diff --git a/src/__tests__/helper.ts b/src/__tests__/helper.ts',
          '+++ b/src/__tests__/helper.ts',
          '@@ -1 +1 @@',
          '+// @ts-ignore',
          '+const x = y as unknown as string;',
          '+try { f(); } catch {}',
          '+it.skip("x", () => {});',
        ].join('\n'),
      });
      expect(ag.passed).toBe(false);
      expect(ag.violations.map((v) => v.rule)).toEqual(
        expect.arrayContaining(['unapproved_test_edit', 'ts_suppression', 'any_escape', 'empty_catch', 'test_skip'])
      );
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it('Round 19: McpDriftGuard bounds/reset & PostHmacWebhookGuard fail-closed HMAC check', async () => {
    const guard = new McpDriftGuard({ minHealthySamples: 2, emptyAlertThreshold: 1, maxTrackedTools: 10 });
    for (let i = 0; i < 20; i++) {
      await guard.call(`tool_${i}`, { q: 'hi' }, async () => ({ items: [i] }));
    }
    expect(guard.getToolStats('tool_0')).toBeNull(); // evicted at maxTrackedTools=10
    expect(guard.getToolStats('tool_19')?.nonEmptyCount).toBe(1);
    guard.reset();
    expect(guard.getToolStats('tool_19')).toBeNull();

    // PostHmacWebhookGuard verifies raw HMAC BEFORE parsing/shimming
    const secret = 'whsec_r19';
    const rawV1 = JSON.stringify({ charge_id: 'ch_1', status: 'paid', amount: 49.99, currency: 'USD', user_phone: '+1-555-0198', created_at: 1735130000 });
    const rawV2 = JSON.stringify({ data: { charge_id: 'ch_1', status: 'paid', amount: 49.99, currency: 'USD', customer_mobile: '+1-555-0198', created_at: 1735130000 } });
    const validSigV2 = 'sha256=' + createHmac('sha256', secret).update(rawV2).digest('hex');
    expect(verifyHmacSha256Signature(rawV2, secret, validSigV2)).toBe(true);
    expect(verifyHmacSha256Signature(rawV2, secret, 'sha256=' + '0'.repeat(64))).toBe(false);

    const det = new DriftDetector();
    det.seedBaseline('POST /v1/charge', [JSON.parse(rawV1) as Record<string, unknown>], 200);
    const sdk = new PostHmacWebhookGuard({
      policy: BASE_POLICY,
      endpointKey: 'POST /v1/charge',
      detector: det,
    });
    const bad = sdk.handle({ rawBody: rawV2, signingSecret: secret, signatureHeader: 'sha256=' + '0'.repeat(64) });
    expect(bad.ok).toBe(false);
    if (!bad.ok) expect(bad.status).toBe('invalid_signature');

    const ok = sdk.handle({ rawBody: rawV2, signingSecret: secret, signatureHeader: validSigV2 });
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.status).toBe('shimmed');
      expect((JSON.parse(ok.body) as { user_phone?: string }).user_phone).toBe('+1-555-0198');
    }
  });

  it('Round 20: 50-request concurrency soak, persisted audit chain integrity & clean restart recovery', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'airbag-r20-'));
    const snapPath = join(dir, 'state.json');
    const auditPath = join(dir, 'audit.jsonl');

    const cp1 = await createControlPlaneServer({ vendorPort: 0, persistencePath: snapPath, auditLogPath: auditPath });
    await cp1.app.listen({ port: 0, host: '127.0.0.1' });
    const a1 = cp1.app.server.address();
    const u1 = `http://127.0.0.1:${typeof a1 === 'object' && a1 ? a1.port : 0}`;
    try {
      await fetch(`${u1}/api/proxy/mode`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ mode: 'shadow' }) });
      await fetch(`${u1}/api/vendor/mode`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ mode: 'v2_structural' }) });
      const results = await Promise.all(
        Array.from({ length: 50 }, (_, i) =>
          fetch(`${u1}/api/checkout/pay`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ amount: i % 2 === 0 ? 49.99 : 7500, currency: i % 2 === 0 ? 'USD' : 'JPY' }),
          }).then((r) => r.status)
        )
      );
      expect(results.every((s) => s === 200)).toBe(true);

      const metrics = await (await fetch(`${u1}/metrics`)).text();
      expect(metrics).toContain('airbag_llm_hot_path_calls_total 0');
      expect(metrics).toContain('airbag_proxy_overhead_ms_bucket');

      const audit1 = cp1.auditLog.verifyChain();
      expect(audit1.valid).toBe(true);
    } finally {
      const t0 = performance.now();
      await cp1.close();
      expect(performance.now() - t0).toBeLessThan(3000);
    }

    // Restart from disk and verify audit chain & mode survive cleanly
    const cp2 = await createControlPlaneServer({ vendorPort: 0, persistencePath: snapPath, auditLogPath: auditPath });
    try {
      expect(cp2.proxy.getMode()).toBe('shadow');
      expect(cp2.auditLog.verifyChain().valid).toBe(true);
      expect(cp2.auditLog.listRecent(10).length).toBeGreaterThanOrEqual(1);
    } finally {
      await cp2.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
