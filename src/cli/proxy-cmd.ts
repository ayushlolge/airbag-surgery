import Fastify, { type FastifyInstance } from 'fastify';
import { DriftDetector } from '../drift/detector.js';
import { loadPolicy } from '../policy/loader.js';
import { checkUpstreamUrlAllowed } from '../policy/ssrf.js';
import { PiiTokenizer } from '../policy/tokenizer.js';
import { AirbagProxy } from '../proxy/proxy.js';

export interface ProxyCliArgs {
  policyPath: string;
  upstreamUrl: string;
  port: number;
  host: string;
  shadow: boolean;
  allowLoopback: boolean;
}

export function parseProxyCliArgs(argv: string[]): { ok: true; args: ProxyCliArgs } | { ok: false; error: string } {
  let policyPath = 'airbag.policy.yaml';
  let upstreamUrl = '';
  let port = 8080;
  let host = '127.0.0.1';
  let shadow = false;
  let allowLoopback = false;

  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i]!;
    if (flag === '--policy' && argv[i + 1]) policyPath = argv[++i]!;
    else if (flag === '--upstream' && argv[i + 1]) upstreamUrl = argv[++i]!;
    else if (flag === '--port' && argv[i + 1]) port = Number(argv[++i]!);
    else if (flag === '--host' && argv[i + 1]) host = argv[++i]!;
    else if (flag === '--shadow') shadow = true;
    else if (flag === '--allow-loopback') allowLoopback = true;
    else return { ok: false, error: `Unknown or incomplete flag: ${flag}` };
  }

  if (!upstreamUrl) {
    return { ok: false, error: 'Missing required --upstream <origin> flag' };
  }
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    return { ok: false, error: `Invalid --port value: ${port}` };
  }
  return { ok: true, args: { policyPath, upstreamUrl, port, host, shadow, allowLoopback } };
}

export async function createStandaloneProxyServer(args: ProxyCliArgs): Promise<{
  app: FastifyInstance;
  proxy: AirbagProxy;
  url: string;
}> {
  const policy = loadPolicy(args.policyPath);
  const ssrf = checkUpstreamUrlAllowed(policy, args.upstreamUrl, {
    allowLoopbackFromAllowlist: args.allowLoopback,
  });
  if (!ssrf.allowed) {
    throw new Error(`Refusing --upstream "${args.upstreamUrl}": ${ssrf.reason} (must be in ${args.policyPath} upstream_allowlist)`);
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
  const proxy = new AirbagProxy({
    policy,
    upstreamBaseUrl: args.upstreamUrl,
    detector,
    tokenizer: new PiiTokenizer(),
    mode: args.shadow ? 'shadow' : 'enforce',
    allowLoopbackFromAllowlist: args.allowLoopback,
  });

  const app = Fastify({ logger: false });
  app.get('/_airbag/health', async () => ({
    ok: true,
    mode: proxy.getMode(),
    upstream: args.upstreamUrl,
    llmCallsInHotPath: 0,
  }));
  app.get('/_airbag/metrics', async (_req, reply) => {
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
      '# HELP airbag_llm_hot_path_calls_total LLM calls executed in runtime proxy hot path (must remain 0).',
      '# TYPE airbag_llm_hot_path_calls_total counter',
      'airbag_llm_hot_path_calls_total 0',
    ];
    return reply.type('text/plain; version=0.0.4; charset=utf-8').send(lines.join('\n') + '\n');
  });
  app.get('/_airbag/shadow-report', async (req, reply) => {
    const report = proxy.getShadowReport();
    const q = (req.query ?? {}) as { format?: string };
    if (q.format === 'markdown') {
      return reply.type('text/markdown; charset=utf-8').send(report.markdownSummary);
    }
    return report;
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
        headers: req.headers,
        body: bodyText,
      });
      for (const [k, v] of Object.entries(res.headers)) {
        if (HOP_BY_HOP_HEADERS.has(k.toLowerCase())) continue;
        reply.header(k, v);
      }
      return reply.code(res.status).send(res.body);
    } catch (err) {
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
  return { app, proxy, url };
}
