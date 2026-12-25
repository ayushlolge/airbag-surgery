import { createHash, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import Fastify, { type FastifyInstance } from 'fastify';
import fastifyStatic from '@fastify/static';
import { z } from 'zod';
import { buildDriftContractExport } from '../drift/contract-export.js';
import { DriftDetector } from '../drift/detector.js';
import { EscalationBot, type EscalationIssue } from '../escalation/bot.js';
import { parseGitHubWebhookEvent, verifyGitHubWebhookSignature } from '../github/webhook-receiver.js';
import { createLogger, formatOverheadHistogramPrometheus, getOrCreateRequestId } from '../observability/logger.js';
import { AuditLog } from '../persistence/audit-log.js';
import { StatePersistenceStore } from '../persistence/store.js';
import { loadPolicy, parsePolicyYaml } from '../policy/loader.js';
import { PiiTokenizer } from '../policy/tokenizer.js';
import type { AirbagPolicy } from '../policy/types.js';
import { AirbagProxy } from '../proxy/proxy.js';
import type { DeadLetterRecord, ProxyEvent, TrafficStats } from '../proxy/types.js';
import { SlidingWindowRateLimiter } from '../security/rate-limiter.js';
import type { CompiledShimRule } from '../shim/dsl.js';
import { SurgeryEngine, type PullRequestRecord } from '../surgery/engine.js';
import { createVendorServer, type VendorMode, type VendorServerHandle } from '../vendor/server.js';

const HERE = dirname(fileURLToPath(import.meta.url));
// Support both `tsx src/server/index.ts` (2 levels down) and compiled `node dist/cli/server/index.js` (3 levels down).
const ROOT_DIR = existsSync(resolve(HERE, '../../airbag.policy.yaml'))
  ? resolve(HERE, '../..')
  : resolve(HERE, '../../..');
const ENDPOINT_KEY = 'POST /v1/charge';

const VendorModeSchema = z.enum([
  'v1',
  'v2_structural',
  'v2_semantic',
  'v2_epoch_ms',
  'v2_error_200',
  'v2_ambiguous',
  'v1_jpy',
]);

function loadDotEnvIfPresent(envPath: string): void {
  if (!existsSync(envPath)) return;
  const content = readFileSync(envPath, 'utf8');
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    const val = line.slice(eq + 1).trim();
    if (key && !process.env[key] && val) {
      process.env[key] = val;
    }
  }
}

function makeSeedSamples(): Array<Record<string, unknown>> {
  const usd = Array.from({ length: 50 }, (_, i) => ({
    charge_id: `ch_seed_u${i}`,
    status: 'paid',
    amount: Number((49.99 + (i % 3) * 0.01 - 0.01).toFixed(2)),
    currency: 'USD',
    user_phone: '+1-555-0198',
    created_at: 1735130000 + i,
    ledger_seq: '9007199254740993',
  }));
  const jpy = Array.from({ length: 50 }, (_, i) => ({
    charge_id: `ch_seed_j${i}`,
    status: 'paid',
    amount: 7500 + (i % 5) * 100,
    currency: 'JPY',
    user_phone: '+1-555-0198',
    created_at: 1735130000 + i,
    ledger_seq: '9007199254740993',
  }));
  return [...usd, ...jpy];
}

export interface ProofChecklist {
  noOpenApiRequired: boolean;
  sixOpDslActive: boolean;
  transformHeaderEmitted: boolean;
  semantic100xBlocked: boolean;
  noRetryHeaderSent: boolean;
  deduplicatedIssueCreated: boolean;
  pr1TscAndAntiGamingPassed: boolean;
  pr2ShimDeleted: boolean;
}

export interface ControlPlaneSnapshot {
  act: 'ACT_0_BASELINE' | 'ACT_1_SHIM_ACTIVE' | 'ACT_2_SEMANTIC_BLOCKED' | 'ACT_3_PR1_OPEN' | 'ACT_3_PR2_OPEN' | 'ACT_3_SHIM_RETIRED';
  vendorMode: VendorMode;
  proxyMode: 'enforce' | 'shadow';
  githubConnected: boolean;
  openaiConnected: boolean;
  policySummary: {
    defaultAction: string;
    safeToAutoShim: string[];
    criticalNeverAutoHeal: string[];
    knownRouteAliases: string[];
    capabilityHeader: string;
    zeroV1DaysBeforePr2: number;
  };
  trafficStats: TrafficStats;
  drainState: {
    v1Count: number;
    v2Count: number;
    drainDays: number;
    eligibleForPr2: boolean;
    v1Percent: number;
    v2Percent: number;
    reason: string;
  };
  baselineCohort: unknown;
  cohorts: unknown[];
  activeRules: CompiledShimRule[];
  stagedRules: CompiledShimRule[];
  retiredRules: Array<{ rule: CompiledShimRule; retiredAt: string; rollbackUntil: string }>;
  issues: EscalationIssue[];
  deadLetters: DeadLetterRecord[];
  pullRequests: PullRequestRecord[];
  events: ProxyEvent[];
  lastResponse: {
    status: number;
    callerVersion: 'v1' | 'v2';
    shimmed: boolean;
    blocked: boolean;
    ruleId: string | null;
    overheadMs: number;
    headers: Record<string, string>;
    body: unknown;
  } | null;
  proofChecklist: ProofChecklist;
}

export interface ControlPlaneHandle {
  app: FastifyInstance;
  vendor: VendorServerHandle;
  proxy: AirbagProxy;
  detector: DriftDetector;
  escalationBot: EscalationBot;
  surgery: SurgeryEngine;
  auditLog: AuditLog;
  url: string;
  close(): Promise<void>;
}

export async function createControlPlaneServer(options?: {
  vendorPort?: number;
  staticDistDir?: string;
  persistencePath?: string;
  auditLogPath?: string;
  adminToken?: string;
  githubWebhookSecret?: string;
  adminRateLimitMax?: number;
  demoMode?: boolean;
}): Promise<ControlPlaneHandle> {
  loadDotEnvIfPresent(resolve(ROOT_DIR, '.env'));
  const store = options?.persistencePath ? new StatePersistenceStore(options.persistencePath) : null;
  const auditLog = new AuditLog(options?.auditLogPath);
  const demoMode = options?.demoMode ?? process.env.AIRBAG_DEMO_MODE === '1';
  const adminLimiter = new SlidingWindowRateLimiter({
    maxRequests: options?.adminRateLimitMax ?? 120,
    windowMs: 60_000,
  });
  const rawAdminToken = options?.adminToken ?? process.env.AIRBAG_ADMIN_TOKEN;
  const adminToken = typeof rawAdminToken === 'string' && rawAdminToken.trim().length > 0 ? rawAdminToken.trim() : undefined;
  const deniedAuditLimiter = new SlidingWindowRateLimiter({ maxRequests: 1, windowMs: 10_000, maxKeys: 500 });
  const webhookLimiter = new SlidingWindowRateLimiter({ maxRequests: 60, windowMs: 60_000, maxKeys: 500 });
  const recordDeniedAudit = (actor: string, action: string, target: string, reason: string) => {
    // Throttle denied audit entries per IP to prevent sync disk-I/O flooding under brute force.
    if (deniedAuditLimiter.check(`${actor}|${action}`).allowed) {
      auditLog.record({ actor, action, target, outcome: 'denied', details: { reason } });
    }
  };
  const githubWebhookSecret = options?.githubWebhookSecret ?? process.env.GITHUB_WEBHOOK_SECRET ?? undefined;

  const vendor = createVendorServer();
  await vendor.app.listen({ port: options?.vendorPort ?? 0, host: '127.0.0.1' });
  const vAddr = vendor.app.server.address();
  if (typeof vAddr === 'object' && vAddr) {
    vendor.url = `http://127.0.0.1:${vAddr.port}`;
  }

  const policyPath = resolve(ROOT_DIR, 'airbag.policy.yaml');
  let activePolicyYaml = readFileSync(policyPath, 'utf8');
  const basePolicy: AirbagPolicy = loadPolicy(policyPath);
  let policy: AirbagPolicy = {
    ...basePolicy,
    upstream_allowlist: [...new Set([...basePolicy.upstream_allowlist, vendor.url])],
  };

  const epPolicy = policy.endpoints[ENDPOINT_KEY]!;
  const detector = new DriftDetector({
    minSemanticSampleFloor: 50,
    endpointConfigs: {
      [ENDPOINT_KEY]: {
        stratifyBy: epPolicy.stratify_by,
        maxMedianRatio: epPolicy.semantic_invariants.amount?.max_median_ratio ?? 5.0,
        epochYearRange: epPolicy.semantic_invariants.created_at?.epoch_year_range ?? [2020, 2035],
      },
    },
  });
  detector.seedBaseline(ENDPOINT_KEY, makeSeedSamples(), 200);

  const githubCfg =
    process.env.GITHUB_TOKEN && process.env.GITHUB_OWNER && process.env.GITHUB_REPO
      ? {
          token: process.env.GITHUB_TOKEN,
          owner: process.env.GITHUB_OWNER,
          repo: process.env.GITHUB_REPO,
          baseBranch: process.env.GITHUB_BASE_BRANCH ?? 'main',
        }
      : undefined;

  const openaiCfg = process.env.OPENAI_API_KEY
    ? { apiKey: process.env.OPENAI_API_KEY, model: process.env.OPENAI_MODEL ?? 'gpt-4o-mini' }
    : undefined;

  const events: ProxyEvent[] = [];
  const sseClients = new Set<{ raw: NodeJS.WritableStream; heartbeat: ReturnType<typeof setInterval> }>();
  let escEventSeq = 0;

  const dropSseClient = (client: { raw: NodeJS.WritableStream; heartbeat: ReturnType<typeof setInterval> }) => {
    clearInterval(client.heartbeat);
    sseClients.delete(client);
  };

  const cleanupSseClients = () => {
    for (const client of [...sseClients]) {
      clearInterval(client.heartbeat);
      const sock = client.raw as { end?: () => void; destroy?: () => void };
      try {
        sock.end?.();
        sock.destroy?.();
      } catch {
        // Ignore already-closed socket
      }
      sseClients.delete(client);
    }
  };

  const pushEvent = (event: ProxyEvent) => {
    events.push(event);
    if (events.length > 150) events.shift();
    const payload = `event: log\ndata: ${JSON.stringify(event)}\n\n`;
    for (const client of sseClients) {
      try {
        client.raw.write(payload);
      } catch {
        dropSseClient(client);
      }
    }
  };

  const logger = createLogger('control_plane');
  const escalationBot = new EscalationBot({
    github: githubCfg
      ? { token: githubCfg.token, owner: githubCfg.owner, repo: githubCfg.repo }
      : undefined,
    alertWebhook: process.env.ALERT_WEBHOOK_URL
      ? { webhookUrl: process.env.ALERT_WEBHOOK_URL }
      : undefined,
    onWebhookFailure: (info) => logger.warn('alert_webhook_failed', info),
  });

  let lastResponse: ControlPlaneSnapshot['lastResponse'] = null;
  let seenTransformHeader = false;
  let seenSemantic100x = false;
  let seenNoRetry = false;
  let drainV1Count = 0;
  let drainV2Count = 0;
  let drainDays = 0;

  const proxy = new AirbagProxy({
    policy,
    upstreamBaseUrl: vendor.url,
    detector,
    tokenizer: new PiiTokenizer('airbag-demo-session'),
    allowLoopbackFromAllowlist: true,
    onEvent: pushEvent,
    onEscalation: async (drift, reason, deadLetter) => {
      const { issue, deduplicated } = await escalationBot.escalate({ drift, reason, deadLetter });
      pushEvent({
        id: `esc_${++escEventSeq}`,
        timestamp: new Date().toISOString(),
        level: 'BLOCK',
        stage: 'escalation',
        message: deduplicated
          ? `Deduplicated Issue #${issue.number} (occurrences=${issue.occurrences}) — no alert storm`
          : `Opened ${issue.mode === 'github' ? 'GitHub' : 'local'} Issue #${issue.number}: ${issue.title}`,
        metadata: { issueId: issue.issueId, url: issue.url, deduplicated },
      });
    },
  });

  const surgery = new SurgeryEngine({
    repoRoot: ROOT_DIR,
    checkoutDir: 'demo-checkout',
    openai: openaiCfg,
    github: githubCfg,
    onEvent: pushEvent,
  });

  const persistNow = () => {
    if (!store) return;
    store.save({
      proxyMode: proxy.getMode(),
      activeRules: proxy.getAllRules(),
      retiredRules: proxy.getRetiredRules(),
      verifiedV2Samples: {
        [ENDPOINT_KEY]: proxy.getVerifiedV2Samples(ENDPOINT_KEY),
      },
      issues: escalationBot.listIssues(),
      pullRequests: surgery.listPullRequests(),
      detectorState: detector.exportState(),
    });
  };

  // Hydrate persisted state on startup if snapshot exists
  if (store) {
    const saved = store.load();
    if (saved) {
      proxy.setMode(saved.proxyMode);
      proxy.hydrateState({
        activeRules: saved.activeRules,
        retiredRules: saved.retiredRules,
        verifiedV2Samples: saved.verifiedV2Samples,
      });
      escalationBot.hydrateIssues(saved.issues);
      surgery.hydratePullRequests(saved.pullRequests);
      if (saved.detectorState) {
        detector.hydrateState(saved.detectorState);
      }
      pushEvent({
        id: 'init_restore',
        timestamp: new Date().toISOString(),
        level: 'INFO',
        stage: 'proxy',
        message: `Restored persisted snapshot (${saved.activeRules.length} shim(s), ${saved.issues.length} issue(s), mode=${saved.proxyMode})`,
      });
    }
  }

  const buildSnapshot = (): ControlPlaneSnapshot => {
    const activeRules = proxy.getAllRules();
    const retiredRules = proxy.getRetiredRules();
    const issues = escalationBot.listIssues();
    const prs = surgery.listPullRequests();
    const pr1 = prs.find((p) => p.phase === 'pr1_migrate');
    const pr2 = prs.find((p) => p.phase === 'pr2_delete_shim');

    let act: ControlPlaneSnapshot['act'] = 'ACT_0_BASELINE';
    if (retiredRules.length > 0) act = 'ACT_3_SHIM_RETIRED';
    else if (pr2) act = 'ACT_3_PR2_OPEN';
    else if (pr1) act = 'ACT_3_PR1_OPEN';
    else if (seenSemantic100x || lastResponse?.blocked) act = 'ACT_2_SEMANTIC_BLOCKED';
    else if (activeRules.length > 0) act = 'ACT_1_SHIM_ACTIVE';

    const refRule = activeRules[0] ?? retiredRules[0]?.rule;
    const drainCheck = refRule
      ? surgery.simulateDrainCheck({
          rule: refRule,
          v1RequestsSincePr1: drainV1Count,
          v2RequestsSincePr1: drainV2Count,
          drainDaysElapsed: drainDays,
          requiredDrainDays: epPolicy.drain_gate.zero_v1_days_before_pr2,
        })
      : {
          eligibleForPr2: false,
          v1Percent: 100,
          v2Percent: 0,
          reason: 'Open Surgery PR #1 first to begin dual-mode drain tracking.',
        };

    return {
      act,
      vendorMode: vendor.getMode(),
      proxyMode: proxy.getMode(),
      githubConnected: Boolean(githubCfg),
      openaiConnected: Boolean(openaiCfg),
      policySummary: {
        defaultAction: policy.default_action,
        safeToAutoShim: epPolicy.safe_to_auto_shim,
        criticalNeverAutoHeal: epPolicy.critical_never_auto_heal,
        knownRouteAliases: epPolicy.known_route_aliases,
        capabilityHeader: epPolicy.drain_gate.capability_header,
        zeroV1DaysBeforePr2: epPolicy.drain_gate.zero_v1_days_before_pr2,
      },
      trafficStats: proxy.getTrafficStats(),
      drainState: {
        v1Count: drainV1Count,
        v2Count: drainV2Count,
        drainDays,
        ...drainCheck,
      },
      baselineCohort: detector.getBaselineCohort(ENDPOINT_KEY),
      cohorts: detector.getCohorts(ENDPOINT_KEY),
      activeRules,
      stagedRules: proxy.getStagedShadowRules(),
      retiredRules,
      issues,
      deadLetters: proxy.getDeadLetters(),
      pullRequests: prs,
      events: [...events].slice(-80),
      lastResponse,
      proofChecklist: {
        noOpenApiRequired: true,
        sixOpDslActive: activeRules.length > 0 || retiredRules.length > 0,
        transformHeaderEmitted: seenTransformHeader,
        semantic100xBlocked: seenSemantic100x,
        noRetryHeaderSent: seenNoRetry,
        deduplicatedIssueCreated: issues.length > 0,
        pr1TscAndAntiGamingPassed: Boolean(pr1?.checks.typecheckPassed && pr1?.checks.antiGamingPassed),
        pr2ShimDeleted: Boolean(pr2 && retiredRules.length > 0),
      },
    };
  };

  const broadcastState = () => {
    const payload = `event: state\ndata: ${JSON.stringify(buildSnapshot())}\n\n`;
    for (const client of sseClients) {
      try {
        client.raw.write(payload);
      } catch {
        dropSseClient(client);
      }
    }
  };

  const app = Fastify({ logger: false });

  // Security headers & correlation IDs on every response
  app.addHook('onSend', async (req, reply) => {
    reply.header('x-request-id', getOrCreateRequestId(req.headers));
    reply.header('X-Content-Type-Options', 'nosniff');
    reply.header('X-Frame-Options', 'DENY');
    reply.header('Referrer-Policy', 'no-referrer');
    reply.header('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:");
  });

  app.addHook('onClose', async () => {
    cleanupSseClients();
  });

  // Optional constant-time Bearer token auth + bounded sliding-window rate limiter for admin routes.
  const requireAdmin = (
    req: { ip?: string; headers: Record<string, string | string[] | undefined> },
    reply: { code: (s: number) => { header: (k: string, v: string) => { send: (b: unknown) => unknown }; send: (b: unknown) => unknown } }
  ): boolean => {
    const clientKey = req.ip ?? 'local';
    const rl = adminLimiter.check(clientKey);
    if (!rl.allowed) {
      recordDeniedAudit(clientKey, 'admin_rate_limit', 'api', 'rate_limited');
      reply
        .code(429)
        .header('Retry-After', String(rl.retryAfterSec))
        .send({ error: { code: 'RATE_LIMITED', message: `Too many admin requests; retry in ${rl.retryAfterSec}s` } });
      return false;
    }
    if (!adminToken) return true;
    const rawAuth = req.headers.authorization;
    const header = Array.isArray(rawAuth) ? rawAuth[0] : rawAuth;
    if (!header || !header.startsWith('Bearer ')) {
      recordDeniedAudit(clientKey, 'admin_auth', 'api', 'missing_bearer');
      reply.code(401).send({ error: { code: 'UNAUTHORIZED', message: 'Valid Bearer admin token required' } });
      return false;
    }
    const provided = Buffer.from(header.slice('Bearer '.length).trim(), 'utf8');
    const expected = Buffer.from(adminToken, 'utf8');
    if (provided.length !== expected.length || !timingSafeEqual(provided, expected)) {
      recordDeniedAudit(clientKey, 'admin_auth', 'api', 'invalid_token');
      reply.code(401).send({ error: { code: 'UNAUTHORIZED', message: 'Invalid Bearer admin token' } });
      return false;
    }
    return true;
  };

  app.get('/api/health', async () => ({
    ok: true,
    vendorMode: vendor.getMode(),
    proxyMode: proxy.getMode(),
    llmCallsInHotPath: 0,
  }));

  // Standard Prometheus exposition format for production SRE scraping
  app.get('/metrics', async (_req, reply) => {
    const stats = proxy.getTrafficStats();
    const activeMode = proxy.getMode();
    const lines = [
      '# HELP airbag_requests_total Total requests routed through Airbag proxy.',
      '# TYPE airbag_requests_total counter',
      `airbag_requests_total{caller_version="v1"} ${stats.v1Requests}`,
      `airbag_requests_total{caller_version="v2"} ${stats.v2HeaderRequests}`,
      '# HELP airbag_shimmed_requests_total Requests healed deterministically by Ops DSL shims.',
      '# TYPE airbag_shimmed_requests_total counter',
      `airbag_shimmed_requests_total ${stats.shimmedRequests}`,
      '# HELP airbag_blocked_requests_total Requests blocked by semantic/policy/safety guards.',
      '# TYPE airbag_blocked_requests_total counter',
      `airbag_blocked_requests_total ${stats.blockedRequests}`,
      '# HELP airbag_llm_hot_path_calls_total LLM calls executed in runtime hot path (invariant: 0).',
      '# TYPE airbag_llm_hot_path_calls_total counter',
      `airbag_llm_hot_path_calls_total 0`,
      '# HELP airbag_active_shims Currently active deterministic shim rules.',
      '# TYPE airbag_active_shims gauge',
      `airbag_active_shims ${proxy.getAllRules().length}`,
      '# HELP airbag_retired_shims Retired shim rules inside 14d rollback window.',
      '# TYPE airbag_retired_shims gauge',
      `airbag_retired_shims ${proxy.getRetiredRules().length}`,
      '# HELP airbag_open_issues Deduplicated escalation issues currently tracked.',
      '# TYPE airbag_open_issues gauge',
      `airbag_open_issues ${escalationBot.listIssues().length}`,
      '# HELP airbag_dead_letters Bounded mutation dead-letter audit records.',
      '# TYPE airbag_dead_letters gauge',
      `airbag_dead_letters ${proxy.getDeadLetters().length}`,
      '# HELP airbag_overhead_p99_ms Rolling p99 proxy overhead in milliseconds (excluding upstream RTT).',
      '# TYPE airbag_overhead_p99_ms gauge',
      `airbag_overhead_p99_ms ${stats.p99OverheadMs}`,
      '# HELP airbag_proxy_mode Active proxy operating mode.',
      '# TYPE airbag_proxy_mode gauge',
      `airbag_proxy_mode{mode="enforce"} ${activeMode === 'enforce' ? 1 : 0}`,
      `airbag_proxy_mode{mode="shadow"} ${activeMode === 'shadow' ? 1 : 0}`,
      '# HELP airbag_staged_shadow_rules Shadow-mode compiled rules awaiting explicit promotion.',
      '# TYPE airbag_staged_shadow_rules gauge',
      `airbag_staged_shadow_rules ${proxy.getStagedShadowRules().length}`,
      ...formatOverheadHistogramPrometheus(proxy.getOverheadSamples()),
      '',
    ];
    return reply.header('Content-Type', 'text/plain; version=0.0.4; charset=utf-8').send(lines.join('\n'));
  });

  app.get('/api/shadow/report', async (req, reply) => {
    if (!requireAdmin(req, reply)) return reply;
    const query = (req.query ?? {}) as { format?: string };
    const report = proxy.getShadowReport();
    if (query.format === 'markdown') {
      return reply.header('Content-Type', 'text/markdown; charset=utf-8').send(report.markdownSummary);
    }
    return report;
  });

  // Polyglot Drift Contract Export (JSON-Schema + agent instructions for Python/Go/Java & coding agents)
  app.get('/api/drift/contracts', async (req, reply) => {
    if (!requireAdmin(req, reply)) return reply;
    return buildDriftContractExport({
      endpointKey: ENDPOINT_KEY,
      baselineCohort: detector.getBaselineCohort(ENDPOINT_KEY),
      driftEvents: proxy.getRecentDriftEvents(),
      rules: [...proxy.getAllRules(), ...proxy.getStagedShadowRules()],
    });
  });

  app.post('/api/shadow/promote', async (req, reply) => {
    if (!requireAdmin(req, reply)) return reply;
    const parsed = z.object({ endpoint: z.string().min(1) }).safeParse(req.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ error: { code: 'VALIDATION_ERROR', message: 'endpoint required' } });
    }
    const promoted = proxy.promoteShadowRule(parsed.data.endpoint);
    if (!promoted) {
      return reply.code(404).send({
        error: { code: 'NO_STAGED_RULE', message: `No staged shadow rule for ${parsed.data.endpoint}` },
      });
    }
    auditLog.record({
      actor: req.ip ?? 'admin',
      action: 'shadow_rule_promoted',
      target: parsed.data.endpoint,
      outcome: 'allowed',
      details: { ruleId: promoted.rule_id },
    });
    persistNow();
    broadcastState();
    return { promoted: true, rule: promoted };
  });

  // Live Policy Editor API (validates strictly via Zod; rejects invalid YAML with 422 without disrupting live policy)
  app.get('/api/policy', async (req, reply) => {
    if (!requireAdmin(req, reply)) return reply;
    return { yaml: activePolicyYaml, summary: buildSnapshot().policySummary };
  });

  app.put('/api/policy', async (req, reply) => {
    if (demoMode) {
      return reply.code(403).send({
        error: {
          code: 'DEMO_READONLY_POLICY',
          message: 'Policy editing is disabled on the public live demo. Run locally to edit airbag.policy.yaml.',
        },
      });
    }
    if (!requireAdmin(req, reply)) return reply;
    const parsed = z.object({ yaml: z.string().min(1).max(65_536) }).safeParse(req.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ error: { code: 'VALIDATION_ERROR', message: 'yaml string required (max 64KB)' } });
    }
    try {
      const prevYamlHash = createHash('sha256').update(activePolicyYaml, 'utf8').digest('hex').slice(0, 16);
      const nextYamlHash = createHash('sha256').update(parsed.data.yaml, 'utf8').digest('hex').slice(0, 16);
      const nextBase = parsePolicyYaml(parsed.data.yaml);
      policy = {
        ...nextBase,
        upstream_allowlist: [...new Set([...nextBase.upstream_allowlist, vendor.url])],
      };
      activePolicyYaml = parsed.data.yaml;
      proxy.setPolicy(policy);
      auditLog.record({
        actor: req.ip ?? 'admin',
        action: 'policy_updated',
        target: 'airbag.policy.yaml',
        outcome: 'allowed',
        details: { version: policy.version, endpoints: Object.keys(policy.endpoints), prevYamlHash, nextYamlHash },
      });
      broadcastState();
      return { updated: true, summary: buildSnapshot().policySummary };
    } catch (err) {
      auditLog.record({
        actor: req.ip ?? 'admin',
        action: 'policy_updated',
        target: 'airbag.policy.yaml',
        outcome: 'denied',
        details: { reason: err instanceof Error ? err.message : String(err) },
      });
      return reply.code(422).send({
        error: {
          code: 'INVALID_POLICY',
          message: err instanceof Error ? err.message : String(err),
        },
      });
    }
  });

  // Tamper-evident audit log endpoint with live SHA-256 chain integrity verification
  app.get('/api/audit', async (req, reply) => {
    if (!requireAdmin(req, reply)) return reply;
    const q = (req.query ?? {}) as { limit?: string };
    const limit = Math.min(200, Math.max(1, Number(q.limit ?? 50) || 50));
    return {
      integrity: auditLog.verifyChain(),
      entries: auditLog.listRecent(limit),
    };
  });

  // Scoped raw-body GitHub App webhook receiver (verifies HMAC-SHA256 BEFORE JSON parsing!)
  await app.register(async (scoped) => {
    scoped.addContentTypeParser('application/json', { parseAs: 'buffer' }, (_req, body, done) => {
      done(null, body);
    });
    scoped.post('/webhooks/github', { bodyLimit: 262_144 }, async (req, reply) => {
      const whRl = webhookLimiter.check(req.ip ?? 'github');
      if (!whRl.allowed) {
        return reply
          .code(429)
          .header('Retry-After', String(whRl.retryAfterSec))
          .send({ error: { code: 'RATE_LIMITED', message: 'Too many webhook requests' } });
      }
      if (!githubWebhookSecret) {
        return reply.code(503).send({
          error: { code: 'WEBHOOK_NOT_CONFIGURED', message: 'GITHUB_WEBHOOK_SECRET not configured' },
        });
      }
      const rawBuf = Buffer.isBuffer(req.body) ? req.body : Buffer.from(String(req.body ?? ''), 'utf8');
      const sigHeader = req.headers['x-hub-signature-256'];
      const sig = Array.isArray(sigHeader) ? sigHeader[0] : sigHeader;
      if (!verifyGitHubWebhookSignature({ rawBody: rawBuf, signatureHeader: sig, secret: githubWebhookSecret })) {
        recordDeniedAudit(req.ip ?? 'github', 'github_webhook', '/webhooks/github', 'invalid_signature');
        return reply.code(401).send({ error: { code: 'INVALID_SIGNATURE', message: 'HMAC-SHA256 verification failed' } });
      }
      let payload: unknown;
      try {
        payload = JSON.parse(rawBuf.toString('utf8'));
      } catch {
        return reply.code(400).send({ error: { code: 'INVALID_JSON', message: 'Malformed JSON body' } });
      }
      const evtHeader = req.headers['x-github-event'];
      const evtName = Array.isArray(evtHeader) ? evtHeader[0] : evtHeader;
      const parsedEvt = parseGitHubWebhookEvent(evtName, payload, {
        baseBranch: process.env.GITHUB_BASE_BRANCH ?? 'main',
        expectedRepo: githubCfg ? `${githubCfg.owner}/${githubCfg.repo}` : undefined,
      });
      if (parsedEvt.kind === 'ping') return { ok: true, event: 'ping' };
      if (parsedEvt.kind === 'ignored') return { ok: true, ignored: true, reason: parsedEvt.reason };

      // Human merged PR #2 on GitHub -> confirm merge and retire matching shim!
      const match = surgery
        .listPullRequests()
        .find((p) => p.phase === 'pr2_delete_shim' && p.status === 'open' && p.branch === parsedEvt.headBranch);
      if (!match) {
        return { ok: true, matched: false, branch: parsedEvt.headBranch };
      }
      surgery.markPrMerged(match.prId);
      const retired = proxy.retireRule(ENDPOINT_KEY);
      auditLog.record({
        actor: parsedEvt.mergedBy,
        action: 'pr2_merged_via_webhook',
        target: match.prId,
        outcome: 'allowed',
        details: { branch: parsedEvt.headBranch, prNumber: parsedEvt.prNumber, retiredRuleId: retired?.rule_id ?? null },
      });
      persistNow();
      broadcastState();
      return { ok: true, matched: true, retiredRuleId: retired?.rule_id ?? null };
    });
  });

  app.get('/api/state', async () => buildSnapshot());

  app.get('/api/events', async (req, reply) => {
    reply.hijack();
    reply.raw.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
    });
    reply.raw.write(`event: state\ndata: ${JSON.stringify(buildSnapshot())}\n\n`);

    const client: { raw: NodeJS.WritableStream; heartbeat: ReturnType<typeof setInterval> } = {
      raw: reply.raw,
      heartbeat: setInterval(() => {
        try {
          reply.raw.write(`: ping\n\n`);
        } catch {
          dropSseClient(client);
        }
      }, 15000),
    };
    sseClients.add(client);

    req.raw.on('close', () => {
      dropSseClient(client);
    });
  });

  const PaySchema = z.object({
    amount: z.number().positive().finite().default(49.99),
    currency: z.enum(['USD', 'EUR', 'GBP', 'JPY']).default('USD'),
    phone: z.string().min(4).max(32).default('+1-555-0198'),
    callerVersion: z.enum(['v1', 'v2']).default('v1'),
    idempotencyKey: z.string().min(1).optional(),
  });

  let paySeq = 0;
  app.post('/api/checkout/pay', async (req, reply) => {
    const parsed = PaySchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({
        error: { code: 'VALIDATION_ERROR', message: 'Invalid checkout request', details: parsed.error.flatten() },
      });
    }
    paySeq++;
    const { amount, currency, phone, callerVersion, idempotencyKey } = parsed.data;
    const reqHeaders: Record<string, string> = {
      'content-type': 'application/json',
      'idempotency-key': idempotencyKey ?? `idem_demo_${paySeq}_${Date.now().toString(36)}`,
    };
    const path = callerVersion === 'v2' ? '/v2/payments/charge' : '/v1/charge';
    if (callerVersion === 'v2') {
      reqHeaders[epPolicy.drain_gate.capability_header] = 'v2';
    }

    const res = await proxy.forward({
      method: 'POST',
      path,
      headers: reqHeaders,
      body: JSON.stringify({ amount, currency, user_phone: phone }),
    });

    if (res.headers['x-airbag-transform-id']) seenTransformHeader = true;
    if (res.headers['x-airbag-no-retry'] === 'true') seenNoRetry = true;
    if (res.blocked && res.driftEvents.some((e) => e.kind === 'semantic_magnitude')) {
      seenSemantic100x = true;
    }

    let parsedBody: unknown = res.body;
    try {
      parsedBody = JSON.parse(res.body);
    } catch {
      // keep raw
    }

    if (surgery.listPullRequests().some((p) => p.phase === 'pr1_migrate')) {
      if (callerVersion === 'v2') drainV2Count++;
      else drainV1Count++;
    }

    lastResponse = {
      status: res.status,
      callerVersion: res.callerVersion,
      shimmed: res.shimmed,
      blocked: res.blocked,
      ruleId: res.ruleId,
      overheadMs: res.overheadMs,
      headers: res.headers,
      body: parsedBody,
    };

    persistNow();
    broadcastState();
    return reply.code(res.status).send({
      ok: res.status >= 200 && res.status < 300,
      ...lastResponse,
    });
  });

  app.post('/api/traffic/burst', async (req, reply) => {
    const parsed = z
      .object({
        count: z.number().int().min(1).max(50).default(10),
        currency: z.enum(['USD', 'JPY']).default('USD'),
        callerVersion: z.enum(['v1', 'v2']).default('v1'),
      })
      .safeParse(req.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ error: { code: 'VALIDATION_ERROR', message: 'Invalid burst request' } });
    }

    let succeeded = 0;
    let shimmed = 0;
    let blocked = 0;
    const amount = parsed.data.currency === 'JPY' ? 7500 : 49.99;

    for (let i = 0; i < parsed.data.count; i++) {
      paySeq++;
      const headers: Record<string, string> = {
        'content-type': 'application/json',
        'idempotency-key': `idem_burst_${paySeq}_${i}`,
      };
      if (parsed.data.callerVersion === 'v2') {
        headers[epPolicy.drain_gate.capability_header] = 'v2';
      }
      const r = await proxy.forward({
        method: 'POST',
        path: parsed.data.callerVersion === 'v2' ? '/v2/payments/charge' : '/v1/charge',
        headers,
        body: JSON.stringify({ amount, currency: parsed.data.currency, user_phone: '+1-555-0198' }),
      });
      if (r.status >= 200 && r.status < 300) succeeded++;
      if (r.shimmed) {
        shimmed++;
        seenTransformHeader = true;
      }
      if (r.headers['x-airbag-no-retry'] === 'true') {
        seenNoRetry = true;
      }
      if (r.blocked) blocked++;
      if (surgery.listPullRequests().some((p) => p.phase === 'pr1_migrate')) {
        if (parsed.data.callerVersion === 'v2') drainV2Count++;
        else drainV1Count++;
      }
    }

    broadcastState();
    return { sent: parsed.data.count, succeeded, shimmed, blocked, llmCallsUsed: 0 };
  });

  app.post('/api/vendor/mode', async (req, reply) => {
    if (!requireAdmin(req, reply)) return reply;
    const parsed = z.object({ mode: VendorModeSchema }).safeParse(req.body);
    if (!parsed.success) {
      return reply.code(422).send({
        error: { code: 'VALIDATION_ERROR', message: 'Unknown vendor mode', details: parsed.error.flatten() },
      });
    }
    const previousMode = vendor.getMode();
    vendor.setMode(parsed.data.mode);

    // Switching back to pre-route-move modes clears active route rewrite so baseline works without reset.
    if (parsed.data.mode === 'v1' || parsed.data.mode === 'v1_jpy') {
      proxy.clearRouteRewriteForReset();
    }

    pushEvent({
      id: `mode_${Date.now().toString(36)}`,
      timestamp: new Date().toISOString(),
      level: parsed.data.mode === 'v1' || parsed.data.mode === 'v1_jpy' ? 'INFO' : 'WARN',
      stage: 'proxy',
      message: `Vendor switched: ${previousMode} -> ${parsed.data.mode}`,
    });
    persistNow();
    broadcastState();
    return { mode: parsed.data.mode, previousMode };
  });

  app.post('/api/proxy/mode', async (req, reply) => {
    if (!requireAdmin(req, reply)) return reply;
    const parsed = z.object({ mode: z.enum(['enforce', 'shadow']) }).safeParse(req.body);
    if (!parsed.success) {
      return reply.code(422).send({
        error: { code: 'VALIDATION_ERROR', message: 'proxy mode must be enforce or shadow' },
      });
    }
    const previousMode = proxy.getMode();
    proxy.setMode(parsed.data.mode);
    auditLog.record({
      actor: req.ip ?? 'admin',
      action: 'proxy_mode_changed',
      target: 'proxy',
      outcome: 'allowed',
      details: { from: previousMode, to: parsed.data.mode },
    });
    persistNow();
    broadcastState();
    return { mode: parsed.data.mode, previousMode };
  });

  app.post('/api/surgery/pr1', async (req, reply) => {
    if (!requireAdmin(req, reply)) return reply;
    const rule = proxy.getActiveRule(ENDPOINT_KEY);
    if (!rule) {
      return reply.code(409).send({
        error: {
          code: 'NO_ACTIVE_SHIM',
          message: 'No compiled structural shim available yet. Trigger Act 1 (v2_structural) first.',
        },
      });
    }
    const verifiedSamples = proxy.getVerifiedV2Samples(ENDPOINT_KEY);
    const v2Sample = verifiedSamples[verifiedSamples.length - 1];
    if (!v2Sample) {
      return reply.code(409).send({
        error: { code: 'NO_VERIFIED_V2_SAMPLE', message: 'No verified v2 sample captured yet.' },
      });
    }

    try {
      const pr1 = await surgery.runPr1Migration({ rule, v2Sample });
      drainV1Count = Math.max(drainV1Count, 12);
      drainV2Count = Math.max(drainV2Count, 18);
      drainDays = 0;
      persistNow();
      broadcastState();
      return pr1;
    } catch (err) {
      return reply.code(500).send({
        error: {
          code: 'SURGERY_FAILED',
          message: err instanceof Error ? err.message : String(err),
        },
      });
    }
  });

  app.post('/api/surgery/drain', async (req, reply) => {
    if (!requireAdmin(req, reply)) return reply;
    const parsed = z
      .object({
        v1Count: z.number().int().min(0).default(0),
        v2Count: z.number().int().min(0).default(240),
        drainDays: z.number().int().min(0).default(14),
      })
      .safeParse(req.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ error: { code: 'VALIDATION_ERROR', message: 'Invalid drain params' } });
    }

    const pr1 = surgery.listPullRequests().find((p) => p.phase === 'pr1_migrate');
    const rule = proxy.getActiveRule(ENDPOINT_KEY) ?? proxy.getRetiredRules()[0]?.rule;
    if (!pr1 || !rule) {
      return reply.code(409).send({
        error: { code: 'PR1_REQUIRED', message: 'Run Surgery PR #1 before simulating drain window.' },
      });
    }

    drainV1Count = parsed.data.v1Count;
    drainV2Count = parsed.data.v2Count;
    drainDays = parsed.data.drainDays;

    const drainCheck = surgery.simulateDrainCheck({
      rule,
      v1RequestsSincePr1: drainV1Count,
      v2RequestsSincePr1: drainV2Count,
      drainDaysElapsed: drainDays,
      requiredDrainDays: epPolicy.drain_gate.zero_v1_days_before_pr2,
    });

    let pr2: PullRequestRecord | undefined;
    if (drainCheck.eligibleForPr2 && !surgery.listPullRequests().some((p) => p.phase === 'pr2_delete_shim')) {
      pr2 = await surgery.runPr2DeleteShim({ rule, pr1, drainDaysElapsed: drainDays });
      proxy.markRulePendingRetirement(ENDPOINT_KEY);
    }

    broadcastState();
    return { drainCheck, pr2 };
  });

  app.post('/api/surgery/pr2/merge', async (req, reply) => {
    if (!requireAdmin(req, reply)) return reply;
    const parsed = z.object({ prId: z.string().min(1) }).safeParse(req.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ error: { code: 'VALIDATION_ERROR', message: 'prId required' } });
    }
    const target = surgery.listPullRequests().find((p) => p.prId === parsed.data.prId);
    if (!target) {
      return reply.code(404).send({ error: { code: 'PR_NOT_FOUND', message: 'Pull request not found' } });
    }
    // Enforce two-phase safety: only an OPEN PR #2 (after zero-v1 drain) may retire an active shim!
    if (target.phase !== 'pr2_delete_shim' || target.status !== 'open') {
      return reply.code(409).send({
        error: {
          code: 'INVALID_PR_PHASE',
          message: 'Only an open PR #2 (post zero-v1 drain) may retire the active Airbag shim.',
        },
      });
    }
    const merged = surgery.markPrMerged(parsed.data.prId);
    const retired = proxy.retireRule(ENDPOINT_KEY);
    auditLog.record({
      actor: req.ip ?? 'admin',
      action: 'pr2_merged',
      target: parsed.data.prId,
      outcome: 'allowed',
      details: { retiredRuleId: retired?.rule_id ?? null },
    });
    persistNow();
    broadcastState();
    return {
      merged: true,
      retiredRuleId: retired?.rule_id ?? null,
      rollbackUntil: merged?.rollbackUntil ?? null,
    };
  });

  app.post('/api/demo/reset', async (req, reply) => {
    if (!requireAdmin(req, reply)) return reply;
    vendor.reset();
    detector.reset();
    detector.seedBaseline(ENDPOINT_KEY, makeSeedSamples(), 200);
    proxy.resetAll();
    escalationBot.reset();
    surgery.reset();
    events.length = 0;
    lastResponse = null;
    seenTransformHeader = false;
    seenSemantic100x = false;
    seenNoRetry = false;
    drainV1Count = 0;
    drainV2Count = 0;
    drainDays = 0;
    pushEvent({
      id: `reset_${Date.now().toString(36)}`,
      timestamp: new Date().toISOString(),
      level: 'INFO',
      stage: 'proxy',
      message: 'Demo reset to Act 0 — 50 USD + 50 JPY healthy baseline seeded (no OpenAPI spec)',
    });
    persistNow();
    const snap = buildSnapshot();
    broadcastState();
    return snap;
  });

  // Serve built React UI if present; return JSON 404 for unknown /api/* paths
  const distDir = options?.staticDistDir ?? resolve(ROOT_DIR, 'dist/web');
  if (existsSync(distDir)) {
    await app.register(fastifyStatic, { root: distDir, prefix: '/' });
    app.setNotFoundHandler((req, reply) => {
      if (req.url.startsWith('/api/')) {
        return reply.code(404).send({
          error: { code: 'NOT_FOUND', message: `API route not found: ${req.method} ${req.url}` },
        });
      }
      return reply.sendFile('index.html');
    });
  } else {
    app.setNotFoundHandler((req, reply) => {
      return reply.code(404).send({
        error: { code: 'NOT_FOUND', message: `Route not found: ${req.method} ${req.url}` },
      });
    });
  }

  pushEvent({
    id: 'init_1',
    timestamp: new Date().toISOString(),
    level: 'INFO',
    stage: 'detector',
    message: 'Baseline cohort v1 frozen (N=50 USD + N=50 JPY) — zero OpenAPI spec required',
  });

  let closed = false;
  const handle: ControlPlaneHandle = {
    app,
    vendor,
    proxy,
    detector,
    escalationBot,
    surgery,
    auditLog,
    url: 'http://127.0.0.1:3100',
    close: async () => {
      if (closed) return;
      closed = true;
      // CRITICAL: Fastify's app.close() waits for keep-alive sockets BEFORE running onClose hooks!
      // Tear down SSE timers/streams FIRST to prevent a 30s+ shutdown deadlock.
      cleanupSseClients();
      app.server.closeAllConnections?.();
      await app.close();
      await vendor.close();
    },
  };

  return handle;
}

const isDirectEntry =
  process.argv[1] !== undefined &&
  resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));

if (isDirectEntry) {
  const port = Number(process.env.PORT ?? 3100);
  const host = process.env.HOST ?? '127.0.0.1';
  const vendorPort = Number(process.env.VENDOR_PORT ?? 4100);
  const cp = await createControlPlaneServer({
    vendorPort,
    persistencePath: resolve(ROOT_DIR, '.airbag-state/state-snapshot.json'),
    auditLogPath: process.env.AIRBAG_AUDIT_LOG_PATH ?? resolve(ROOT_DIR, '.airbag-state/audit.jsonl'),
  });
  await cp.app.listen({ port, host });
  console.log(`\n  Airbag + Surgery Control Plane running at http://${host}:${port}`);
  console.log(`  Mock Partner Pay Vendor API running at    ${cp.vendor.url}`);
  console.log(`  Mode: 0 LLM calls in runtime hot path · Zero Docker required\n`);

  const shutdown = async () => {
    await cp.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
