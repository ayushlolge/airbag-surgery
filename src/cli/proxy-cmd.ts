import { timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import Fastify, { type FastifyInstance } from 'fastify';
import { buildDriftContractExport } from '../drift/contract-export.js';
import { DriftDetector } from '../drift/detector.js';
import { EscalationBot } from '../escalation/bot.js';
import { createLogger, formatOverheadHistogramPrometheus, getOrCreateRequestId } from '../observability/logger.js';
import { StatePersistenceStore } from '../persistence/store.js';
import { loadPolicy } from '../policy/loader.js';
import { checkUpstreamUrlAllowed } from '../policy/ssrf.js';
import { PiiTokenizer } from '../policy/tokenizer.js';
import { AirbagProxy } from '../proxy/proxy.js';
import { SlidingWindowRateLimiter } from '../security/rate-limiter.js';

export interface ProxyCliArgs {
  policyPath: string;
  upstreamUrl: string;
  port: number;
  host: string;
  shadow: boolean;
  allowLoopback: boolean;
  allowUnauthenticatedAdmin?: boolean;
  statePath?: string;
  seedPath?: string;
  adminToken?: string;
}

export function parseProxyCliArgs(argv: string[]): { ok: true; args: ProxyCliArgs } | { ok: false; error: string } {
  let policyPath = 'airbag.policy.yaml';
  let upstreamUrl = '';
  let port = 8080;
  let host = '127.0.0.1';
  let shadow = false;
  let allowLoopback = false;
  let allowUnauthenticatedAdmin = false;
  let statePath: string | undefined;
  let seedPath: string | undefined;
  let adminToken: string | undefined;

  const readVal = (idx: number): string | null => {
    const next = argv[idx + 1];
    if (!next || next.startsWith('--')) return null;
    return next;
  };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i]!;
    if (flag === '--policy') {
      const v = readVal(i);
      if (!v) return { ok: false, error: 'Missing value for --policy' };
      policyPath = v;
      i++;
    } else if (flag === '--upstream') {
      const v = readVal(i);
      if (!v) return { ok: false, error: 'Missing value for --upstream' };
      upstreamUrl = v;
      i++;
    } else if (flag === '--port') {
      const v = readVal(i);
      if (!v) return { ok: false, error: 'Missing value for --port' };
      if (!/^\d+$/.test(v)) return { ok: false, error: `Invalid --port value: ${v}` };
      port = Number(v);
      i++;
    } else if (flag === '--host') {
      const v = readVal(i);
      if (!v) return { ok: false, error: 'Missing value for --host' };
      host = v;
      i++;
    } else if (flag === '--state') {
      const v = readVal(i);
      if (!v) return { ok: false, error: 'Missing value for --state' };
      statePath = v;
      i++;
    } else if (flag === '--seed') {
      const v = readVal(i);
      if (!v) return { ok: false, error: 'Missing value for --seed' };
      seedPath = v;
      i++;
    } else if (flag === '--admin-token') {
      const v = readVal(i);
      if (!v) return { ok: false, error: 'Missing value for --admin-token' };
      adminToken = v;
      i++;
    } else if (flag === '--shadow') shadow = true;
    else if (flag === '--allow-loopback') allowLoopback = true;
    else if (flag === '--allow-unauthenticated-admin') allowUnauthenticatedAdmin = true;
    else return { ok: false, error: `Unknown or incomplete flag: ${flag}` };
  }

  if (!upstreamUrl) {
    return { ok: false, error: 'Missing required --upstream <origin> flag' };
  }
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    return { ok: false, error: `Invalid --port value: ${port}` };
  }
  return {
    ok: true,
    args: {
      policyPath,
      upstreamUrl,
      port,
      host,
      shadow,
      allowLoopback,
      allowUnauthenticatedAdmin,
      statePath,
      seedPath,
      adminToken,
    },
  };
}

const FORBIDDEN_SEED_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_SEED_BYTES = 10 * 1024 * 1024;

function loadSeedFile(
  seedPath: string,
  detector: DriftDetector,
  allowedEndpoints: Record<string, unknown>,
  defaultEndpointKey?: string
): number {
  if (!existsSync(seedPath)) {
    throw new Error(`Seed file not found: ${seedPath}`);
  }
  const st = statSync(seedPath);
  if (st.size > MAX_SEED_BYTES) {
    throw new Error(`Seed file exceeds 10 MB limit: ${seedPath}`);
  }
  const parsed: unknown = JSON.parse(readFileSync(seedPath, 'utf8'));
  let seededEndpoints = 0;
  if (Array.isArray(parsed)) {
    if (!defaultEndpointKey) {
      throw new Error('Array seed file requires a single endpoint defined in airbag.policy.yaml');
    }
    if (detector.getBaselineCohort(defaultEndpointKey)) return 0; // preserve persisted baseline!
    const samples = parsed.filter((x): x is Record<string, unknown> => x !== null && typeof x === 'object' && !Array.isArray(x));
    if (samples.length > 0) {
      detector.seedBaseline(defaultEndpointKey, samples, 200);
      seededEndpoints++;
    }
  } else if (parsed !== null && typeof parsed === 'object') {
    for (const [epKey, val] of Object.entries(parsed as Record<string, unknown>)) {
      if (FORBIDDEN_SEED_KEYS.has(epKey) || !Object.hasOwn(allowedEndpoints, epKey)) {
        throw new Error(`Seed file references unknown or disallowed endpoint: ${epKey}`);
      }
      if (!Array.isArray(val) || detector.getBaselineCohort(epKey)) continue;
      const samples = val.filter((x): x is Record<string, unknown> => x !== null && typeof x === 'object' && !Array.isArray(x));
      if (samples.length > 0) {
        detector.seedBaseline(epKey, samples, 200);
        seededEndpoints++;
      }
    }
  } else {
    throw new Error('Seed file must be a JSON object mapping endpointKey -> samples[] or a JSON array of samples');
  }
  return seededEndpoints;
}

function sanitizeUpstreamForDisplay(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    return parsed.origin !== 'null' ? parsed.origin : `${parsed.protocol}//${parsed.host}`;
  } catch {
    return rawUrl.replace(/\/\/[^/@\s]+@/, '//[REDACTED]@');
  }
}

function isLoopbackBindHost(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

export async function createStandaloneProxyServer(
  args: ProxyCliArgs,
  options?: { logSink?: (line: string) => void }
): Promise<{
  app: FastifyInstance;
  proxy: AirbagProxy;
  url: string;
  persist(): void;
}> {
  const logger = createLogger('cli_proxy', options?.logSink);
  const policy = loadPolicy(args.policyPath);
  const safeUpstream = sanitizeUpstreamForDisplay(args.upstreamUrl);
  const ssrf = checkUpstreamUrlAllowed(policy, args.upstreamUrl, {
    allowLoopbackFromAllowlist: args.allowLoopback,
  });
  if (!ssrf.allowed) {
    throw new Error(`Refusing --upstream "${safeUpstream}": ${ssrf.reason} (must be in ${args.policyPath} upstream_allowlist)`);
  }

  const endpointConfigs: Record<string, { stratifyBy?: string[]; maxMedianRatio?: number; epochYearRange?: [number, number] }> = {};
  for (const [key, ep] of Object.entries(policy.endpoints)) {
    endpointConfigs[key] = {
      stratifyBy: ep.stratify_by,
      maxMedianRatio: ep.semantic_invariants.amount?.max_median_ratio,
      epochYearRange: ep.semantic_invariants.created_at?.epoch_year_range,
    };
  }

  const detector = new DriftDetector({ endpointConfigs });
  const store = args.statePath ? new StatePersistenceStore(args.statePath) : null;
  const rawAdminToken = args.adminToken ?? process.env.AIRBAG_ADMIN_TOKEN;
  const adminToken = typeof rawAdminToken === 'string' && rawAdminToken.trim().length > 0 ? rawAdminToken.trim() : undefined;
  if (!isLoopbackBindHost(args.host) && !adminToken && !args.allowUnauthenticatedAdmin) {
    throw new Error(
      `Refusing to bind --host ${args.host} without --admin-token (or explicit --allow-unauthenticated-admin)`
    );
  }
  const adminLimiter = new SlidingWindowRateLimiter({ maxRequests: 120, windowMs: 60_000 });

  // Hydrate persisted state BEFORE optional seed (only seed endpoints missing a persisted baseline).
  const saved = store?.load() ?? null;
  if (saved?.detectorState) {
    detector.hydrateState(saved.detectorState);
    logger.info('state_hydrated', { path: args.statePath, baselines: saved.detectorState.baselines.length });
  }
  if (args.seedPath) {
    const endpointKeys = Object.keys(policy.endpoints);
    const count = loadSeedFile(
      args.seedPath,
      detector,
      policy.endpoints,
      endpointKeys.length === 1 ? endpointKeys[0] : undefined
    );
    logger.info('baseline_seeded', { path: args.seedPath, endpoints: count });
  }

  const githubCfg =
    process.env.GITHUB_TOKEN && process.env.GITHUB_OWNER && process.env.GITHUB_REPO
      ? { token: process.env.GITHUB_TOKEN, owner: process.env.GITHUB_OWNER, repo: process.env.GITHUB_REPO }
      : undefined;

  const escalationBot = new EscalationBot({
    github: githubCfg,
    alertWebhook: process.env.ALERT_WEBHOOK_URL ? { webhookUrl: process.env.ALERT_WEBHOOK_URL } : undefined,
    onWebhookFailure: (info) => logger.warn('alert_webhook_failed', info),
  });
  if (saved?.issues) escalationBot.hydrateIssues(saved.issues);

  const proxy = new AirbagProxy({
    policy,
    upstreamBaseUrl: args.upstreamUrl,
    detector,
    tokenizer: new PiiTokenizer(),
    mode: args.shadow ? 'shadow' : saved?.proxyMode ?? 'enforce',
    allowLoopbackFromAllowlist: args.allowLoopback,
    onEscalation: async (drift, reason, deadLetter) => {
      const result = await escalationBot.escalate({ drift, reason, deadLetter });
      logger.warn('drift_escalated', {
        endpoint: drift.endpointKey,
        kind: drift.kind,
        issueNumber: result.issue.number,
        deduplicated: result.deduplicated,
      });
    },
  });
  if (saved) {
    proxy.hydrateState({
      activeRules: saved.activeRules,
      retiredRules: saved.retiredRules,
      verifiedV2Samples: saved.verifiedV2Samples,
    });
  }

  const persist = () => {
    if (!store) return;
    const verifiedV2Samples: Record<string, Array<Record<string, unknown>>> = {};
    for (const epKey of Object.keys(policy.endpoints)) {
      const arr = proxy.getVerifiedV2Samples(epKey);
      if (arr.length > 0) verifiedV2Samples[epKey] = arr;
    }
    store.save({
      proxyMode: proxy.getMode(),
      activeRules: proxy.getAllRules(),
      retiredRules: proxy.getRetiredRules(),
      verifiedV2Samples,
      issues: escalationBot.listIssues(),
      pullRequests: [],
      detectorState: detector.exportState(),
    });
  };

  const requireAdmin = (
    req: { ip?: string; headers: Record<string, string | string[] | undefined> },
    reply: { code: (s: number) => { header: (k: string, v: string) => { send: (b: unknown) => unknown }; send: (b: unknown) => unknown } }
  ): boolean => {
    const rl = adminLimiter.check(req.ip ?? 'local');
    if (!rl.allowed) {
      reply
        .code(429)
        .header('Retry-After', String(rl.retryAfterSec))
        .send({ error: { code: 'RATE_LIMITED', message: `Too many requests; retry in ${rl.retryAfterSec}s` } });
      return false;
    }
    if (!adminToken) return true;
    const rawAuth = req.headers.authorization;
    const header = Array.isArray(rawAuth) ? rawAuth[0] : rawAuth;
    if (!header || !header.startsWith('Bearer ')) {
      reply.code(401).send({ error: { code: 'UNAUTHORIZED', message: 'Valid Bearer admin token required' } });
      return false;
    }
    const provided = Buffer.from(header.slice('Bearer '.length).trim(), 'utf8');
    const expected = Buffer.from(adminToken, 'utf8');
    if (provided.length !== expected.length || !timingSafeEqual(provided, expected)) {
      reply.code(401).send({ error: { code: 'UNAUTHORIZED', message: 'Invalid Bearer admin token' } });
      return false;
    }
    return true;
  };

  const app = Fastify({ logger: false });
  app.addHook('onSend', async (_req, reply, payload) => {
    reply.header('x-content-type-options', 'nosniff');
    reply.header('x-frame-options', 'DENY');
    reply.header('referrer-policy', 'no-referrer');
    reply.header('content-security-policy', "default-src 'none'; frame-ancestors 'none'");
    return payload;
  });
  app.addHook('onClose', async () => {
    persist();
  });

  app.get('/_airbag/health', async () => ({
    ok: true,
    mode: proxy.getMode(),
    upstream: safeUpstream,
    llmCallsInHotPath: 0,
  }));

  app.get('/_airbag/metrics', async (req, reply) => {
    if (!requireAdmin(req, reply)) return reply;
    const m = proxy.getTrafficStats();
    const lines = [
      '# HELP airbag_requests_total Total requests handled by standalone proxy.',
      '# TYPE airbag_requests_total counter',
      `airbag_requests_total{caller_version="v1"} ${m.v1Requests}`,
      `airbag_requests_total{caller_version="v2"} ${m.v2HeaderRequests}`,
      '# HELP airbag_shimmed_requests_total Total requests transformed by deterministic DSL shim.',
      '# TYPE airbag_shimmed_requests_total counter',
      `airbag_shimmed_requests_total ${m.shimmedRequests}`,
      '# HELP airbag_blocked_requests_total Total unsafe requests fail-closed with HTTP 422.',
      '# TYPE airbag_blocked_requests_total counter',
      `airbag_blocked_requests_total ${m.blockedRequests}`,
      '# HELP airbag_staged_shadow_rules Shadow-mode compiled rules awaiting explicit promotion.',
      '# TYPE airbag_staged_shadow_rules gauge',
      `airbag_staged_shadow_rules ${proxy.getStagedShadowRules().length}`,
      '# HELP airbag_overhead_p99_ms Rolling p99 proxy overhead in milliseconds.',
      '# TYPE airbag_overhead_p99_ms gauge',
      `airbag_overhead_p99_ms ${m.p99OverheadMs}`,
      '# HELP airbag_llm_hot_path_calls_total LLM calls executed in runtime proxy hot path (must remain 0).',
      '# TYPE airbag_llm_hot_path_calls_total counter',
      'airbag_llm_hot_path_calls_total 0',
      ...formatOverheadHistogramPrometheus(proxy.getOverheadSamples()),
    ];
    return reply.type('text/plain; version=0.0.4; charset=utf-8').send(lines.join('\n') + '\n');
  });

  app.get('/_airbag/shadow-report', async (req, reply) => {
    if (!requireAdmin(req, reply)) return reply;
    const report = proxy.getShadowReport();
    const q = (req.query ?? {}) as { format?: string };
    if (q.format === 'markdown') {
      return reply.type('text/markdown; charset=utf-8').send(report.markdownSummary);
    }
    return report;
  });

  app.get('/_airbag/drift-contracts', async (req, reply) => {
    if (!requireAdmin(req, reply)) return reply;
    const endpoints = Object.keys(policy.endpoints);
    const rules = [...proxy.getAllRules(), ...proxy.getStagedShadowRules()];
    const events = proxy.getRecentDriftEvents();
    return {
      schemaVersion: '1.0',
      contracts: endpoints.map((epKey) =>
        buildDriftContractExport({
          endpointKey: epKey,
          baselineCohort: detector.getBaselineCohort(epKey),
          driftEvents: events,
          rules,
        })
      ),
    };
  });

  app.post('/_airbag/shadow/promote', async (req, reply) => {
    if (!requireAdmin(req, reply)) return reply;
    let endpoint = '';
    if (Buffer.isBuffer(req.body) && req.body.length > 0) {
      try {
        const parsed = JSON.parse(req.body.toString('utf8')) as { endpoint?: string };
        endpoint = typeof parsed.endpoint === 'string' ? parsed.endpoint : '';
      } catch {
        return reply.code(400).send({ error: { code: 'INVALID_JSON', message: 'Invalid JSON body' } });
      }
    } else if (req.body && typeof req.body === 'object') {
      endpoint = String((req.body as { endpoint?: unknown }).endpoint ?? '');
    }
    if (!endpoint) {
      return reply.code(422).send({ error: { code: 'VALIDATION_ERROR', message: 'endpoint required' } });
    }
    const promoted = proxy.promoteShadowRule(endpoint);
    if (!promoted) {
      return reply.code(404).send({ error: { code: 'NO_STAGED_RULE', message: `No staged shadow rule for ${endpoint}` } });
    }
    persist();
    logger.info('shadow_rule_promoted', { endpoint, ruleId: promoted.rule_id });
    return { promoted: true, rule: promoted };
  });

  const HOP_BY_HOP_HEADERS = new Set([
    'content-encoding',
    'transfer-encoding',
    'connection',
    'keep-alive',
    'content-length',
  ]);

  // Preserve raw bytes across arbitrary content types (no JSON re-serialization that breaks HMAC signatures).
  app.removeAllContentTypeParsers();
  app.addContentTypeParser('*', { parseAs: 'buffer' }, (_req, body, done) => {
    done(null, body);
  });

  app.all('/*', async (req, reply) => {
    const requestId = getOrCreateRequestId(req.headers);
    reply.header('x-request-id', requestId);
    const bodyText =
      req.body === undefined || req.body === null
        ? undefined
        : Buffer.isBuffer(req.body)
          ? req.body.length > 0
            ? req.body.toString('utf8')
            : undefined
          : typeof req.body === 'string'
            ? req.body
            : JSON.stringify(req.body);
    try {
      const res = await proxy.forward({
        method: req.method,
        path: req.url,
        headers: { ...req.headers, 'x-request-id': requestId },
        body: bodyText,
      });
      for (const [k, v] of Object.entries(res.headers)) {
        if (HOP_BY_HOP_HEADERS.has(k.toLowerCase())) continue;
        reply.header(k, v);
      }
      logger.info(
        'proxy_forward',
        {
          method: req.method,
          status: res.status,
          shimmed: res.shimmed,
          blocked: res.blocked,
          callerVersion: res.callerVersion,
          overheadMs: Number(res.overheadMs.toFixed(3)),
        },
        requestId
      );
      if (res.driftEvents.length > 0) persist();
      return reply.code(res.status).send(res.rawBodyBuffer ?? res.body);
    } catch (err) {
      logger.error(
        'proxy_error',
        { method: req.method, message: err instanceof Error ? err.message : String(err) },
        requestId
      );
      return reply.code(502).send({
        error: {
          code: 'AIRBAG_PROXY_ERROR',
          message: err instanceof Error ? err.message : String(err),
        },
      });
    }
  });

  await app.listen({ port: args.port, host: args.host });
  const addr = app.server.address();
  const url = typeof addr === 'object' && addr ? `http://${args.host}:${addr.port}` : `http://${args.host}:${args.port}`;
  logger.info('proxy_started', { url, mode: proxy.getMode(), upstream: args.upstreamUrl });
  return { app, proxy, url, persist };
}
