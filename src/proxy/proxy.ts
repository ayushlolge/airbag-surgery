import { createHash } from 'node:crypto';
import type { DriftDetector } from '../drift/detector.js';
import type { DriftEvent } from '../drift/types.js';
import { isRouteAliasAllowed, resolveCanonicalEndpointKey } from '../policy/loader.js';
import { checkUpstreamUrlAllowed } from '../policy/ssrf.js';
import { PiiTokenizer, stripSensitiveHeaders } from '../policy/tokenizer.js';
import type { AirbagPolicy } from '../policy/types.js';
import { applyResponseOps, isSafeRoutePath, parseJsonLosslessCheck, type CompiledShimRule } from '../shim/dsl.js';
import { synthesizeShim, type SynthesisResult } from '../shim/synthesizer.js';
import type { DeadLetterRecord, ProxyEvent, ProxyForwardResult, TrafficStats } from './types.js';

export interface AirbagProxyOptions {
  policy: AirbagPolicy;
  upstreamBaseUrl: string;
  detector: DriftDetector;
  tokenizer: PiiTokenizer;
  mode?: 'enforce' | 'shadow'; // shadow = observe & log proposed shims/blocks without altering live responses
  onEvent?: (event: ProxyEvent) => void;
  onEscalation?: (drift: DriftEvent, reason: string, deadLetter?: DeadLetterRecord) => void | Promise<void>;
  allowLoopbackFromAllowlist?: boolean;
  fetchImpl?: typeof fetch;
}

const MAX_INSPECT_BYTES = 2 * 1024 * 1024;
const MAX_DEAD_LETTERS = 200;
const UPSTREAM_TIMEOUT_MS = 10_000;
const MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const ROLLBACK_DAYS_MS = 14 * 24 * 60 * 60 * 1000;

async function readBodyCappedBuffer(
  res: Response,
  maxBytes: number
): Promise<{ oversized: false; buffer: Buffer } | { oversized: true }> {
  const lenHeader = res.headers.get('content-length');
  if (lenHeader && Number(lenHeader) > maxBytes) {
    await res.body?.cancel().catch(() => undefined);
    return { oversized: true };
  }
  if (!res.body) {
    const ab = await res.arrayBuffer();
    if (ab.byteLength > maxBytes) return { oversized: true };
    return { oversized: false, buffer: Buffer.from(ab) };
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        return { oversized: true };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return { oversized: false, buffer: Buffer.concat(chunks, total) };
}

async function readBodyCapped(
  res: Response,
  maxBytes: number
): Promise<{ oversized: false; text: string } | { oversized: true }> {
  const raw = await readBodyCappedBuffer(res, maxBytes);
  if (raw.oversized) return raw;
  return { oversized: false, text: raw.buffer.toString('utf8') };
}

const JSON_CONTENT_TYPE_RE = /\bapplication\/(?:[a-z0-9.+-]+\+)?json\b/i;

function sha256Short(text: string, len = 12): string {
  return createHash('sha256').update(text).digest('hex').slice(0, len);
}

function getHeaderCaseInsensitive(
  headers: Record<string, string | string[] | undefined>,
  targetName: string
): string | undefined {
  const lower = targetName.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      return Array.isArray(v) ? v[0] : v;
    }
  }
  return undefined;
}

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === 'object' && !Array.isArray(val);
}

export class AirbagProxy {
  private policy: AirbagPolicy;
  private readonly upstreamBaseUrl: string;
  private readonly detector: DriftDetector;
  private readonly tokenizer: PiiTokenizer;
  private readonly onEvent?: (event: ProxyEvent) => void;
  private readonly onEscalation?: (drift: DriftEvent, reason: string, deadLetter?: DeadLetterRecord) => void | Promise<void>;
  private readonly allowLoopbackFromAllowlist: boolean;
  private readonly fetchImpl: typeof fetch;
  private mode: 'enforce' | 'shadow';

  private readonly activeRules = new Map<string, CompiledShimRule>();
  private readonly stagedShadowRules = new Map<string, CompiledShimRule>();
  private readonly ruleVersions = new Map<string, number>();
  private readonly retiredRules = new Map<string, { rule: CompiledShimRule; retiredAt: string; rollbackUntil: string }>();
  private readonly recentV2Samples = new Map<string, Array<Record<string, unknown>>>();
  private readonly verifiedV2Samples = new Map<string, Array<Record<string, unknown>>>();
  private readonly deadLetters: DeadLetterRecord[] = [];
  private readonly recentDriftEvents: DriftEvent[] = [];
  private readonly overheadSamples: number[] = [];
  private readonly driftSignatureCounts = new Map<string, number>();
  private shadowWouldShimCount = 0;
  private shadowWouldBlockCount = 0;
  private readonly shadowBlockedSignatures = new Map<string, number>();
  private readonly shadowEndpointCounts = new Map<string, number>();

  private eventSeq = 0;
  private totalRequests = 0;
  private v1Requests = 0;
  private v2HeaderRequests = 0;
  private shimmedRequests = 0;
  private blockedRequests = 0;
  private lastOverheadMs = 0;
  private recentV1Timestamp: string | null = null;

  constructor(options: AirbagProxyOptions) {
    this.policy = options.policy;
    this.upstreamBaseUrl = options.upstreamBaseUrl.replace(/\/$/, '');
    this.detector = options.detector;
    this.tokenizer = options.tokenizer;
    this.onEvent = options.onEvent;
    this.onEscalation = options.onEscalation;
    this.allowLoopbackFromAllowlist = options.allowLoopbackFromAllowlist ?? false;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.mode = options.mode ?? 'enforce';
  }

  private emit(
    level: ProxyEvent['level'],
    stage: ProxyEvent['stage'],
    message: string,
    metadata?: Record<string, unknown>
  ): void {
    this.eventSeq++;
    this.onEvent?.({
      id: `pe_${this.eventSeq}`,
      timestamp: new Date().toISOString(),
      level,
      stage,
      message,
      metadata,
    });
  }

  private recordOverhead(ms: number): void {
    const rounded = Number(ms.toFixed(3));
    this.lastOverheadMs = rounded;
    this.overheadSamples.push(rounded);
    if (this.overheadSamples.length > 200) this.overheadSamples.shift();
  }

  private computeP99(): number {
    if (this.overheadSamples.length === 0) return 0;
    const sorted = [...this.overheadSamples].sort((a, b) => a - b);
    const idx = Math.min(sorted.length - 1, Math.floor(sorted.length * 0.99));
    return sorted[idx]!;
  }

  private pushDeadLetter(record: DeadLetterRecord): void {
    this.deadLetters.push(record);
    if (this.deadLetters.length > MAX_DEAD_LETTERS) {
      this.deadLetters.shift();
    }
  }

  private pushSample(store: Map<string, Array<Record<string, unknown>>>, key: string, sample: Record<string, unknown>): void {
    let arr = store.get(key);
    if (!arr) {
      arr = [];
      store.set(key, arr);
    }
    arr.push(sample);
    if (arr.length > 20) arr.shift();
  }

  async forward(req: {
    method: string;
    path: string;
    headers: Record<string, string | string[] | undefined>;
    body?: string;
  }): Promise<ProxyForwardResult> {
    const t0 = performance.now();
    const method = req.method.toUpperCase();
    const isMutation = MUTATION_METHODS.has(method);
    this.totalRequests++;

    // 1. Reject CRLF / control chars / malformed route paths BEFORE new URL() strips them (BUG-SS-20).
    if (!isSafeRoutePath(req.path)) {
      const overheadMs = performance.now() - t0;
      this.recordOverhead(overheadMs);
      this.blockedRequests++;
      this.emit('BLOCK', 'policy', `Invalid/injected path rejected before SSRF check`);
      return {
        status: 403,
        headers: { 'content-type': 'application/json', 'x-airbag-no-retry': 'true' },
        body: JSON.stringify({
          error: {
            code: 'SSRF_BLOCKED',
            message: 'Target path rejected (invalid or control characters)',
          },
        }),
        shimmed: false,
        blocked: true,
        ruleId: null,
        overheadMs,
        callerVersion: 'v1',
        driftEvents: [],
      };
    }

    // 1b. SSRF Validation on initial target URL
    const initialTarget = `${this.upstreamBaseUrl}${req.path}`;
    const ssrf = checkUpstreamUrlAllowed(this.policy, initialTarget, {
      allowLoopbackFromAllowlist: this.allowLoopbackFromAllowlist,
    });
    if (!ssrf.allowed) {
      const overheadMs = performance.now() - t0;
      this.recordOverhead(overheadMs);
      this.blockedRequests++;
      this.emit('BLOCK', 'policy', `SSRF blocked for ${initialTarget} (${ssrf.reason})`);
      return {
        status: 403,
        headers: { 'content-type': 'application/json', 'x-airbag-no-retry': 'true' },
        body: JSON.stringify({
          error: {
            code: 'SSRF_BLOCKED',
            message: `Target URL rejected by upstream_allowlist (${ssrf.reason})`,
          },
        }),
        shimmed: false,
        blocked: true,
        ruleId: null,
        overheadMs,
        callerVersion: 'v1',
        driftEvents: [],
      };
    }

    // 2. Canonical policy key (strip query string) & caller capability detection
    const cleanPath = req.path.split('?')[0] ?? req.path;
    const canonicalKey = resolveCanonicalEndpointKey(this.policy, method, cleanPath) ?? `${method} ${cleanPath}`;
    const epPolicy = this.policy.endpoints[canonicalKey];
    const capHeaderName = epPolicy?.drain_gate.capability_header ?? 'X-Airbag-Schema-Version';
    const capVal = getHeaderCaseInsensitive(req.headers, capHeaderName);
    const callerVersion: 'v1' | 'v2' = capVal?.toLowerCase() === 'v2' ? 'v2' : 'v1';

    const activeRule = this.activeRules.get(canonicalKey) ?? null;
    let outgoingPath = req.path;

    if (callerVersion === 'v2') {
      this.v2HeaderRequests++;
      // If a v2 caller still hits the old path AND an active rule confirmed the route moved, route to v2 path.
      if (cleanPath === canonicalKey.split(' ')[1] && activeRule?.route_rewrite?.to_path) {
        const qs = req.path.includes('?') ? req.path.slice(req.path.indexOf('?')) : '';
        outgoingPath = `${activeRule.route_rewrite.to_path}${qs}`;
      }
    } else {
      this.v1Requests++;
      this.recentV1Timestamp = new Date().toISOString();
      if (activeRule?.route_rewrite?.to_path && isRouteAliasAllowed(this.policy, canonicalKey, activeRule.route_rewrite.to_path)) {
        const qs = req.path.includes('?') ? req.path.slice(req.path.indexOf('?')) : '';
        outgoingPath = `${activeRule.route_rewrite.to_path}${qs}`;
      }
    }

    const forwardHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(req.headers)) {
      if (v === undefined) continue;
      if (k.toLowerCase() === 'host' || k.toLowerCase() === 'content-length') continue;
      forwardHeaders[k] = Array.isArray(v) ? v.join(', ') : v;
    }
    const idempotencyKeyPresent = Boolean(getHeaderCaseInsensitive(req.headers, 'idempotency-key'));

    const preFetchMs = performance.now() - t0;

    // 3. Single forward attempt with timeout (never auto-retry mutations on non-404 responses!)
    let upstreamUrl = new URL(`${this.upstreamBaseUrl}${outgoingPath}`).href;
    let upstreamRes = await this.fetchImpl(upstreamUrl, {
      method,
      headers: forwardHeaders,
      body: isMutation || req.body !== undefined ? req.body : undefined,
      redirect: 'manual',
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });

    let routeMovedTo: string | null = null;
    // Allowlisted 404 route-move inspection: safe because 404 guarantees the mutation did NOT execute on the old path.
    if (upstreamRes.status === 404) {
      const movedHeader = upstreamRes.headers.get('x-vendor-new-path');
      if (movedHeader && isSafeRoutePath(movedHeader) && isRouteAliasAllowed(this.policy, canonicalKey, movedHeader)) {
        const qIdx = req.path.indexOf('?');
        const querySuffix = qIdx !== -1 && !movedHeader.includes('?') ? req.path.slice(qIdx) : '';
        const movedUrl = `${this.upstreamBaseUrl}${movedHeader}${querySuffix}`;
        const movedSsrf = checkUpstreamUrlAllowed(this.policy, movedUrl, {
          allowLoopbackFromAllowlist: this.allowLoopbackFromAllowlist,
        });
        if (movedSsrf.allowed) {
          routeMovedTo = movedHeader;
          outgoingPath = movedHeader;
          upstreamUrl = movedUrl;
          await upstreamRes.body?.cancel().catch(() => undefined);
          this.emit('WARN', 'proxy', `Upstream 404 route move detected: ${req.path} -> ${movedHeader} (allowlisted alias)`);
          upstreamRes = await this.fetchImpl(upstreamUrl, {
            method,
            headers: forwardHeaders,
            body: isMutation || req.body !== undefined ? req.body : undefined,
            redirect: 'manual',
            signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
          });
        }
      }
    }

    const tPostHeaders = performance.now();
    const contentType = upstreamRes.headers.get('content-type') ?? '';
    const responseHeaders: Record<string, string> = {};
    upstreamRes.headers.forEach((v, k) => {
      responseHeaders[k.toLowerCase()] = v;
    });

    // 4. Bypass 204 / non-JSON / binary streaming WITHOUT UTF-8 decoding (preserves exact raw bytes!)
    if (upstreamRes.status === 204 || !JSON_CONTENT_TYPE_RE.test(contentType)) {
      let rawBodyBuffer: Buffer | undefined;
      if (upstreamRes.status !== 204) {
        const nonJsonRead = await readBodyCappedBuffer(upstreamRes, MAX_INSPECT_BYTES);
        if (nonJsonRead.oversized) {
          const overheadMs = preFetchMs + (performance.now() - tPostHeaders);
          this.recordOverhead(overheadMs);
          delete responseHeaders['content-length'];
          delete responseHeaders['content-encoding'];
          responseHeaders['x-airbag-bypass'] = 'oversized-non-json';
          return {
            status: 413,
            headers: responseHeaders,
            body: JSON.stringify({ error: { code: 'AIRBAG_PAYLOAD_TOO_LARGE', message: 'Upstream response exceeded 2 MB cap' } }),
            shimmed: false,
            blocked: true,
            ruleId: null,
            overheadMs,
            callerVersion,
            driftEvents: [],
          };
        }
        rawBodyBuffer = nonJsonRead.buffer;
      }
      const overheadMs = preFetchMs + (performance.now() - tPostHeaders);
      this.recordOverhead(overheadMs);
      responseHeaders['x-airbag-bypass'] = 'non-json';
      return {
        status: upstreamRes.status,
        headers: responseHeaders,
        body: rawBodyBuffer ? rawBodyBuffer.toString('utf8') : '',
        rawBodyBuffer,
        shimmed: false,
        blocked: false,
        ruleId: null,
        overheadMs,
        callerVersion,
        driftEvents: [],
      };
    }

    const bodyRead = await readBodyCapped(upstreamRes, MAX_INSPECT_BYTES);
    const tPost = performance.now();
    if (bodyRead.oversized) {
      const overheadMs = preFetchMs + (tPost - tPostHeaders);
      this.recordOverhead(overheadMs);
      delete responseHeaders['content-length'];
      delete responseHeaders['content-encoding'];
      responseHeaders['content-type'] = 'application/json';
      responseHeaders['x-airbag-bypass'] = 'oversized';
      responseHeaders['x-airbag-no-retry'] = 'true';
      this.emit('WARN', 'proxy', `Oversized JSON payload (>${MAX_INSPECT_BYTES} bytes) rejected on ${canonicalKey}`);
      return {
        status: 413,
        headers: responseHeaders,
        body: JSON.stringify({ error: { code: 'AIRBAG_PAYLOAD_TOO_LARGE', message: 'Upstream JSON exceeded 2 MB inspection cap' } }),
        shimmed: false,
        blocked: true,
        ruleId: null,
        overheadMs,
        callerVersion,
        driftEvents: [],
      };
    }
    const rawBody = bodyRead.text;

    // 5. Dual-mode v2 caller bypass (returns raw v2 response cleanly!)
    if (callerVersion === 'v2') {
      const overheadMs = preFetchMs + (performance.now() - tPost);
      this.recordOverhead(overheadMs);
      responseHeaders['x-airbag-caller-mode'] = 'v2-bypass';
      this.emit('INFO', 'proxy', `${method} ${outgoingPath} -> ${upstreamRes.status} (v2 capability header bypass)`);
      return {
        status: upstreamRes.status,
        headers: responseHeaders,
        body: rawBody,
        shimmed: false,
        blocked: false,
        ruleId: null,
        overheadMs,
        callerVersion: 'v2',
        driftEvents: [],
      };
    }

    // 6. Raw-first lossless parse + duplicate-key guard
    let lossless: { ok: true; hasDuplicateKeys: boolean; parsed: unknown };
    try {
      lossless = parseJsonLosslessCheck(rawBody);
    } catch {
      const overheadMs = preFetchMs + (performance.now() - tPost);
      this.recordOverhead(overheadMs);
      return {
        status: upstreamRes.status,
        headers: responseHeaders,
        body: rawBody,
        shimmed: false,
        blocked: false,
        ruleId: null,
        overheadMs,
        callerVersion: 'v1',
        driftEvents: [],
      };
    }

    if (lossless.hasDuplicateKeys) {
      const overheadMs = preFetchMs + (performance.now() - tPost);
      this.recordOverhead(overheadMs);
      if (this.mode === 'shadow') {
        this.shadowWouldBlockCount++;
        const sigKey = `${canonicalKey}:duplicate_key`;
        if (this.shadowBlockedSignatures.has(sigKey) || this.shadowBlockedSignatures.size < 200) {
          this.shadowBlockedSignatures.set(sigKey, (this.shadowBlockedSignatures.get(sigKey) ?? 0) + 1);
        }
        responseHeaders['x-airbag-mode'] = 'shadow';
        responseHeaders['x-airbag-shadow-would-block'] = 'duplicate_key';
        this.emit('WARN', 'proxy', `[SHADOW] Would BLOCK duplicate JSON key on ${canonicalKey}`);
        return {
          status: upstreamRes.status,
          headers: responseHeaders,
          body: rawBody,
          shimmed: false,
          blocked: false,
          ruleId: null,
          overheadMs,
          callerVersion: 'v1',
          driftEvents: [],
        };
      }
      this.blockedRequests++;
      this.emit('BLOCK', 'proxy', `BLOCKED duplicate JSON key payload on ${canonicalKey} (parser-differential guard)`);
      return {
        status: 422,
        headers: {
          'content-type': 'application/json',
          'x-airbag-no-retry': 'true',
          'x-airbag-blocked-kind': 'duplicate_key',
        },
        body: JSON.stringify({
          error: {
            code: 'AIRBAG_DUPLICATE_KEY_BLOCKED',
            message: 'Upstream JSON contains duplicate object keys; blocked to prevent parser-differential bypass.',
          },
        }),
        shimmed: false,
        blocked: true,
        ruleId: null,
        overheadMs,
        callerVersion: 'v1',
        driftEvents: [],
      };
    }

    const originalHash = sha256Short(rawBody, 16);
    let driftEvents: DriftEvent[] = [];
    let synthesisResult: SynthesisResult | undefined;

    // 7. RAW-FIRST tokenization & drift inspection (BEFORE running any active shim!)
    // Re-read activeRules after async upstream fetch so concurrent drifted requests do not stampede rule synthesis.
    const currentActiveRule = this.activeRules.get(canonicalKey) ?? null;
    if (upstreamRes.status >= 200 && upstreamRes.status < 300 && isPlainObject(lossless.parsed)) {
      const tokenized = this.tokenizer.tokenizePayload(lossless.parsed).value;
      driftEvents = this.detector.observe(canonicalKey, tokenized, {
        statusCode: upstreamRes.status,
        routeMovedTo: routeMovedTo ?? currentActiveRule?.route_rewrite?.to_path ?? null,
      });
      for (const ev of driftEvents) {
        this.recentDriftEvents.push(ev);
        if (this.recentDriftEvents.length > 50) this.recentDriftEvents.shift();
      }

      // Check for ANY CRITICAL semantic ghost bug immediately
      const criticalSemantic = driftEvents.find(
        (e) =>
          e.severity === 'CRITICAL' &&
          (e.kind === 'semantic_magnitude' ||
            e.kind === 'semantic_epoch' ||
            e.kind === 'semantic_error_envelope')
      );

      if (criticalSemantic) {
        if (this.mode === 'shadow') {
          this.shadowWouldBlockCount++;
          const sigKey = `${canonicalKey}:${criticalSemantic.kind}`;
          if (this.shadowBlockedSignatures.has(sigKey) || this.shadowBlockedSignatures.size < 200) {
            this.shadowBlockedSignatures.set(sigKey, (this.shadowBlockedSignatures.get(sigKey) ?? 0) + 1);
          }
          if (this.shadowEndpointCounts.has(canonicalKey) || this.shadowEndpointCounts.size < 200) {
            this.shadowEndpointCounts.set(canonicalKey, (this.shadowEndpointCounts.get(canonicalKey) ?? 0) + 1);
          }
          this.pushSample(this.recentV2Samples, canonicalKey, tokenized);
          this.emit('WARN', 'detector', `[SHADOW] Would BLOCK ${criticalSemantic.kind} on ${canonicalKey} — live response passed through untouched`);
          const overheadMs = preFetchMs + (performance.now() - tPost);
          this.recordOverhead(overheadMs);
          responseHeaders['x-airbag-mode'] = 'shadow';
          responseHeaders['x-airbag-shadow-would-block'] = criticalSemantic.kind;
          return {
            status: upstreamRes.status,
            headers: responseHeaders,
            body: rawBody,
            shimmed: false,
            blocked: false,
            ruleId: null,
            overheadMs,
            callerVersion: 'v1',
            driftEvents,
          };
        }
        this.blockedRequests++;
        this.pushSample(this.recentV2Samples, canonicalKey, tokenized);
        const deadLetter: DeadLetterRecord | undefined =
          epPolicy?.kind === 'mutation'
            ? {
                id: `dlq_${Date.now().toString(36)}_${this.blockedRequests}`,
                endpointKey: canonicalKey,
                timestamp: new Date().toISOString(),
                reason: `${criticalSemantic.kind} blocked (${criticalSemantic.semanticDetails?.field ?? 'payload'})`,
                originalHash,
                sanitizedPayload: tokenized,
                idempotencyKeyPresent,
                noRetryHeaderSent: true,
              }
            : undefined;
        if (deadLetter) this.pushDeadLetter(deadLetter);

        const { sanitized: safeReqHeaders } = stripSensitiveHeaders(req.headers);
        this.emit('BLOCK', 'detector', `BLOCKED ${criticalSemantic.kind} on ${canonicalKey} (HTTP ${upstreamRes.status}) — refused to guess`, {
          semanticDetails: criticalSemantic.semanticDetails,
          headersSeen: Object.keys(safeReqHeaders).length,
        });

        await this.onEscalation?.(
          criticalSemantic,
          `Semantic invariant violation (${criticalSemantic.kind}) — auto-heal refused`,
          deadLetter
        );

        const overheadMs = preFetchMs + (performance.now() - tPost);
        this.recordOverhead(overheadMs);
        return {
          status: 422,
          headers: {
            'content-type': 'application/json',
            'x-airbag-no-retry': 'true',
            'x-airbag-original-hash': `sha256:${originalHash}`,
            'x-airbag-blocked-kind': criticalSemantic.kind,
          },
          body: JSON.stringify({
            error: {
              code: 'AIRBAG_SEMANTIC_DRIFT_BLOCKED',
              message: `Blocked HTTP ${upstreamRes.status} ${criticalSemantic.kind}: refusing silent mutation.`,
              upstream_status: upstreamRes.status,
              details: criticalSemantic.semanticDetails,
            },
          }),
          shimmed: false,
          blocked: true,
          ruleId: null,
          overheadMs,
          callerVersion: 'v1',
          driftEvents,
        };
      }

      // Handle structural drift when no matching active rule is compiled yet
      const structural = driftEvents.find((e) => e.kind === 'structural_drift' || e.kind === 'route_moved');
      if (structural && !currentActiveRule) {
        this.pushSample(this.recentV2Samples, canonicalKey, tokenized);
        if (this.mode === 'shadow' && this.stagedShadowRules.has(canonicalKey)) {
          const staged = this.stagedShadowRules.get(canonicalKey)!;
          const dryRun = applyResponseOps(rawBody, staged.response_ops);
          if (!dryRun.ok) {
            this.shadowWouldBlockCount++;
            const sigKey = `${canonicalKey}:shadow_op_failed`;
            if (this.shadowBlockedSignatures.has(sigKey) || this.shadowBlockedSignatures.size < 200) {
              this.shadowBlockedSignatures.set(sigKey, (this.shadowBlockedSignatures.get(sigKey) ?? 0) + 1);
            }
            responseHeaders['x-airbag-shadow-would-block'] = 'shim_op_failed';
          } else {
            this.shadowWouldShimCount++;
            responseHeaders['x-airbag-shadow-rule'] = staged.rule_id;
          }
          if (this.shadowEndpointCounts.has(canonicalKey) || this.shadowEndpointCounts.size < 200) {
            this.shadowEndpointCounts.set(canonicalKey, (this.shadowEndpointCounts.get(canonicalKey) ?? 0) + 1);
          }
          responseHeaders['x-airbag-mode'] = 'shadow';
          const overheadMs = preFetchMs + (performance.now() - tPost);
          this.recordOverhead(overheadMs);
          return {
            status: upstreamRes.status,
            headers: responseHeaders,
            body: rawBody,
            shimmed: false,
            blocked: false,
            ruleId: staged.rule_id,
            overheadMs,
            callerVersion: 'v1',
            driftEvents,
          };
        }
        const quorumRequired = epPolicy?.min_drift_occurrences ?? 1;
        const quorumKey = `${canonicalKey}|${structural.signature}`;
        if (!this.driftSignatureCounts.has(quorumKey) && this.driftSignatureCounts.size >= 500) {
          const oldest = this.driftSignatureCounts.keys().next().value;
          if (oldest !== undefined) this.driftSignatureCounts.delete(oldest);
        }
        const seenCount = (this.driftSignatureCounts.get(quorumKey) ?? 0) + 1;
        this.driftSignatureCounts.set(quorumKey, seenCount);

        // Canary quorum damping: avoid thrashing shims on 1-off stray responses during rolling deploys.
        if (seenCount < quorumRequired) {
          this.emit(
            'WARN',
            'detector',
            `Drift observed on ${canonicalKey} (quorum ${seenCount}/${quorumRequired}) — holding shim activation`
          );
          const overheadMs = preFetchMs + (performance.now() - tPost);
          this.recordOverhead(overheadMs);
          responseHeaders['x-airbag-quorum'] = `${seenCount}/${quorumRequired}`;
          return {
            status: upstreamRes.status,
            headers: responseHeaders,
            body: rawBody,
            shimmed: false,
            blocked: false,
            ruleId: null,
            overheadMs,
            callerVersion: 'v1',
            driftEvents,
          };
        }

        const baseline = this.detector.getBaselineCohort(canonicalKey);
        if (baseline) {
          this.emit('WARN', 'detector', `Upstream drift detected on ${canonicalKey} (envelope=${structural.envelopeDetected ?? 'none'}, route=${structural.routeMovedTo ?? 'same'})`);
          const nextVer = (this.ruleVersions.get(canonicalKey) ?? 0) + 1;
          synthesisResult = synthesizeShim({
            policy: this.policy,
            drift: structural,
            baselineCohort: baseline,
            v2Samples: [tokenized],
            nextVersion: nextVer,
          });

          if (synthesisResult.status === 'compiled') {
            this.ruleVersions.set(canonicalKey, nextVer);
            this.pushSample(this.verifiedV2Samples, canonicalKey, tokenized);
            if (this.mode === 'shadow') {
              // Stage shadow rules separately so toggling shadow -> enforce NEVER auto-activates unreviewed rules.
              this.stagedShadowRules.set(canonicalKey, synthesisResult.rule);
              this.shadowWouldShimCount++;
              if (this.shadowEndpointCounts.has(canonicalKey) || this.shadowEndpointCounts.size < 200) {
                this.shadowEndpointCounts.set(canonicalKey, (this.shadowEndpointCounts.get(canonicalKey) ?? 0) + 1);
              }
              responseHeaders['x-airbag-mode'] = 'shadow';
              responseHeaders['x-airbag-shadow-rule'] = synthesisResult.rule.rule_id;
              this.emit(
                'INFO',
                'shim',
                `[SHADOW] Staged rule ${synthesisResult.rule.rule_id} (promote explicitly before enforce)`,
                { rule: synthesisResult.rule }
              );
              const overheadMs = preFetchMs + (performance.now() - tPost);
              this.recordOverhead(overheadMs);
              return {
                status: upstreamRes.status,
                headers: responseHeaders,
                body: rawBody,
                shimmed: false,
                blocked: false,
                ruleId: synthesisResult.rule.rule_id,
                overheadMs,
                callerVersion: 'v1',
                driftEvents,
                synthesisResult,
              };
            }
            this.activeRules.set(canonicalKey, synthesisResult.rule);
            this.emit('SHIM', 'shim', `Compiled non-Turing Ops DSL rule ${synthesisResult.rule.rule_id} (0 LLM calls, verified v2 replay)`, {
              rule: synthesisResult.rule,
            });
          } else {
            if (this.mode === 'shadow') {
              this.shadowWouldBlockCount++;
              const sigKey = `${canonicalKey}:refused:${synthesisResult.reason}`;
              if (this.shadowBlockedSignatures.has(sigKey) || this.shadowBlockedSignatures.size < 200) {
                this.shadowBlockedSignatures.set(sigKey, (this.shadowBlockedSignatures.get(sigKey) ?? 0) + 1);
              }
              if (this.shadowEndpointCounts.has(canonicalKey) || this.shadowEndpointCounts.size < 200) {
                this.shadowEndpointCounts.set(canonicalKey, (this.shadowEndpointCounts.get(canonicalKey) ?? 0) + 1);
              }
              responseHeaders['x-airbag-mode'] = 'shadow';
              responseHeaders['x-airbag-shadow-would-block'] = synthesisResult.reason;
              this.emit(
                'WARN',
                'policy',
                `[SHADOW] Would REFUSE auto-shim (${synthesisResult.reason}) on ${canonicalKey} — live response passed through untouched`
              );
              const overheadMs = preFetchMs + (performance.now() - tPost);
              this.recordOverhead(overheadMs);
              return {
                status: upstreamRes.status,
                headers: responseHeaders,
                body: rawBody,
                shimmed: false,
                blocked: false,
                ruleId: null,
                overheadMs,
                callerVersion: 'v1',
                driftEvents,
                synthesisResult,
              };
            }

            this.blockedRequests++;
            const deadLetter: DeadLetterRecord | undefined =
              epPolicy?.kind === 'mutation'
                ? {
                    id: `dlq_${Date.now().toString(36)}_${this.blockedRequests}`,
                    endpointKey: canonicalKey,
                    timestamp: new Date().toISOString(),
                    reason: `${synthesisResult.reason}: ${synthesisResult.details}`,
                    originalHash,
                    sanitizedPayload: tokenized,
                    idempotencyKeyPresent,
                    noRetryHeaderSent: true,
                  }
                : undefined;
            if (deadLetter) this.pushDeadLetter(deadLetter);

            this.emit('BLOCK', 'policy', `Refused auto-shim (${synthesisResult.reason}): ${synthesisResult.details}`);
            await this.onEscalation?.(structural, synthesisResult.details, deadLetter);

            const overheadMs = preFetchMs + (performance.now() - tPost);
            this.recordOverhead(overheadMs);
            return {
              status: 422,
              headers: {
                'content-type': 'application/json',
                'x-airbag-no-retry': 'true',
                'x-airbag-original-hash': `sha256:${originalHash}`,
                'x-airbag-refusal-reason': synthesisResult.reason,
              },
              body: JSON.stringify({
                error: {
                  code: 'AIRBAG_SHIM_REFUSED',
                  message: synthesisResult.details,
                  reason: synthesisResult.reason,
                },
              }),
              shimmed: false,
              blocked: true,
              ruleId: null,
              overheadMs,
              callerVersion: 'v1',
              driftEvents,
              synthesisResult,
            };
          }
        }
      } else if (structural && currentActiveRule) {
        // Keep collecting verified v2 samples matching the active rule
        this.pushSample(this.recentV2Samples, canonicalKey, tokenized);
      }
    }

    // 8. Synchronous execution of active non-Turing Ops DSL rule (0 LLM calls!)
    const ruleToApply = this.activeRules.get(canonicalKey) ?? null;
    if (ruleToApply && upstreamRes.status >= 200 && upstreamRes.status < 300) {
      if (this.mode === 'shadow') {
        this.shadowWouldShimCount++;
        if (this.shadowEndpointCounts.has(canonicalKey) || this.shadowEndpointCounts.size < 200) {
          this.shadowEndpointCounts.set(canonicalKey, (this.shadowEndpointCounts.get(canonicalKey) ?? 0) + 1);
        }
        responseHeaders['x-airbag-mode'] = 'shadow';
        responseHeaders['x-airbag-shadow-rule'] = ruleToApply.rule_id;
        const overheadMs = preFetchMs + (performance.now() - tPost);
        this.recordOverhead(overheadMs);
        this.emit('INFO', 'shim', `[SHADOW] Would apply ${ruleToApply.rule_id} — live response passed through untouched`);
        return {
          status: upstreamRes.status,
          headers: responseHeaders,
          body: rawBody,
          shimmed: false,
          blocked: false,
          ruleId: ruleToApply.rule_id,
          overheadMs,
          callerVersion: 'v1',
          driftEvents,
          synthesisResult,
        };
      }
      const transformed = applyResponseOps(rawBody, ruleToApply.response_ops);
      if (transformed.ok) {
        this.shimmedRequests++;
        if (isPlainObject(lossless.parsed)) {
          const tok = this.tokenizer.tokenizePayload(lossless.parsed).value;
          this.pushSample(this.verifiedV2Samples, canonicalKey, tok);
        }
        const transformId = `tr_${sha256Short(`${ruleToApply.rule_id}:${originalHash}`, 12)}`;
        responseHeaders['x-airbag-transform-id'] = transformId;
        responseHeaders['x-airbag-rule-version'] = String(ruleToApply.version);
        responseHeaders['x-airbag-rule-id'] = ruleToApply.rule_id;
        responseHeaders['x-airbag-original-hash'] = `sha256:${originalHash}`;
        responseHeaders['content-type'] = 'application/json';
        delete responseHeaders['content-length'];
        delete responseHeaders['content-encoding'];
        delete responseHeaders['transfer-encoding'];
        delete responseHeaders['connection'];
        delete responseHeaders['keep-alive'];

        const overheadMs = preFetchMs + (performance.now() - tPost);
        this.recordOverhead(overheadMs);
        this.emit('SHIM', 'proxy', `${method} ${req.path} -> 200 AUTO-RECOVERED via ${ruleToApply.rule_id} (0 LLM tokens, ${overheadMs.toFixed(2)}ms)`);
        return {
          status: upstreamRes.status,
          headers: responseHeaders,
          body: transformed.body,
          shimmed: true,
          blocked: false,
          ruleId: ruleToApply.rule_id,
          overheadMs,
          callerVersion: 'v1',
          driftEvents,
          synthesisResult,
        };
      }
      // Fail closed & escalate when an active shim can no longer transform a drifted payload (e.g. stacked v2 -> v3 drift!)
      this.blockedRequests++;
      const deadLetter: DeadLetterRecord | undefined =
        epPolicy?.kind === 'mutation'
          ? {
              id: `dlq_${Date.now().toString(36)}_${this.blockedRequests}`,
              endpointKey: canonicalKey,
              timestamp: new Date().toISOString(),
              reason: `Active shim ${ruleToApply.rule_id} failed: ${transformed.detail}`,
              originalHash,
              sanitizedPayload: isPlainObject(lossless.parsed) ? this.tokenizer.tokenizePayload(lossless.parsed).value : {},
              idempotencyKeyPresent,
              noRetryHeaderSent: true,
            }
          : undefined;
      if (deadLetter) this.pushDeadLetter(deadLetter);

      this.emit('BLOCK', 'shim', `Active shim ${ruleToApply.rule_id} op_failed: ${transformed.detail} — escalated`);
      const fallbackDrift = driftEvents.find((e) => e.kind === 'structural_drift') ?? {
        eventId: `evt_opfail_${Date.now().toString(36)}`,
        signature: `opfail_${sha256Short(`${canonicalKey}:${transformed.detail}`, 10)}`,
        endpointKey: canonicalKey,
        kind: 'structural_drift' as const,
        severity: 'CRITICAL' as const,
        timestamp: new Date().toISOString(),
        baselineCohortId: 'v1',
        observedCohortId: 'op_failed',
        envelopeDetected: null,
        routeMovedTo: null,
        removedPaths: [],
        addedPaths: [],
        typeChanges: [],
        sanitizedSample: deadLetter?.sanitizedPayload ?? {},
      };
      await this.onEscalation?.(fallbackDrift, `Active shim ${ruleToApply.rule_id} failed to transform response: ${transformed.detail}`, deadLetter);

      const overheadMs = preFetchMs + (performance.now() - tPost);
      this.recordOverhead(overheadMs);
      return {
        status: 422,
        headers: {
          'content-type': 'application/json',
          'x-airbag-no-retry': 'true',
          'x-airbag-original-hash': `sha256:${originalHash}`,
          'x-airbag-blocked-kind': 'shim_op_failed',
        },
        body: JSON.stringify({
          error: {
            code: 'AIRBAG_SHIM_OP_FAILED',
            message: `Active shim ${ruleToApply.rule_id} could not transform upstream response: ${transformed.detail}`,
          },
        }),
        shimmed: false,
        blocked: true,
        ruleId: ruleToApply.rule_id,
        overheadMs,
        callerVersion: 'v1',
        driftEvents,
        synthesisResult,
      };
    }

    const overheadMs = preFetchMs + (performance.now() - tPost);
    this.recordOverhead(overheadMs);
    this.emit('INFO', 'proxy', `${method} ${outgoingPath} -> ${upstreamRes.status} (baseline v1, 0 LLM tokens, ${overheadMs.toFixed(2)}ms)`);

    return {
      status: upstreamRes.status,
      headers: responseHeaders,
      body: rawBody,
      shimmed: false,
      blocked: false,
      ruleId: null,
      overheadMs,
      callerVersion: 'v1',
      driftEvents,
      synthesisResult,
    };
  }

  getShadowReport(): {
    generatedAt: string;
    mode: 'enforce' | 'shadow';
    totalObserved: number;
    wouldShimCount: number;
    wouldBlockCount: number;
    topDriftedEndpoints: Array<{ endpoint: string; count: number }>;
    proposedRules: Array<{ rule_id: string; endpoint: string; opsCount: number; staged: boolean }>;
    stagedRules: CompiledShimRule[];
    blockedSignatures: Array<{ signature: string; count: number }>;
    markdownSummary: string;
  } {
    const topDriftedEndpoints = [...this.shadowEndpointCounts.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 10)
      .map(([endpoint, count]) => ({ endpoint, count }));
    const blockedSignatures = [...this.shadowBlockedSignatures.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 20)
      .map(([signature, count]) => ({ signature, count }));
    const stagedRules = [...this.stagedShadowRules.values()];
    const proposedRules = [
      ...this.getAllRules().map((r) => ({
        rule_id: r.rule_id,
        endpoint: r.endpoint,
        opsCount: r.response_ops.length,
        staged: false,
      })),
      ...stagedRules.map((r) => ({
        rule_id: r.rule_id,
        endpoint: r.endpoint,
        opsCount: r.response_ops.length,
        staged: true,
      })),
    ];
    const lines = [
      `## Airbag Shadow Pilot Report`,
      `- Mode: \`${this.mode}\``,
      `- Total requests observed: **${this.totalRequests}**`,
      `- Would auto-shim: **${this.shadowWouldShimCount}**`,
      `- Would block (semantic/safety): **${this.shadowWouldBlockCount}**`,
      `- Proposed shim rules: **${proposedRules.length}** (${stagedRules.length} staged awaiting promotion)`,
      ...(blockedSignatures.length > 0
        ? [`### Blocked Signatures`, ...blockedSignatures.map((b) => `- \`${b.signature}\`: ${b.count}`)]
        : []),
    ];
    return {
      generatedAt: new Date().toISOString(),
      mode: this.mode,
      totalObserved: this.totalRequests,
      wouldShimCount: this.shadowWouldShimCount,
      wouldBlockCount: this.shadowWouldBlockCount,
      topDriftedEndpoints,
      proposedRules,
      stagedRules,
      blockedSignatures,
      markdownSummary: lines.join('\n'),
    };
  }

  getStagedShadowRules(): CompiledShimRule[] {
    return [...this.stagedShadowRules.values()];
  }

  promoteShadowRule(endpointKey: string): CompiledShimRule | null {
    const staged = this.stagedShadowRules.get(endpointKey);
    if (!staged) return null;
    if (!this.policy.endpoints[endpointKey]) {
      this.emit('BLOCK', 'policy', `Refused to promote ${staged.rule_id}: endpoint ${endpointKey} removed from policy`);
      return null;
    }
    if (staged.route_rewrite && !isRouteAliasAllowed(this.policy, endpointKey, staged.route_rewrite.to_path)) {
      this.emit('BLOCK', 'policy', `Refused to promote ${staged.rule_id}: route alias no longer allowlisted`);
      return null;
    }
    this.stagedShadowRules.delete(endpointKey);
    this.activeRules.set(endpointKey, staged);
    this.emit('SHIM', 'policy', `Promoted staged shadow rule ${staged.rule_id} to active enforce rules`);
    return staged;
  }

  getOverheadSamples(): number[] {
    return [...this.overheadSamples];
  }

  getMode(): 'enforce' | 'shadow' {
    return this.mode;
  }

  setMode(mode: 'enforce' | 'shadow'): void {
    this.mode = mode;
    this.emit('INFO', 'policy', `Proxy mode set to ${mode.toUpperCase()}`);
  }

  setPolicy(nextPolicy: AirbagPolicy): void {
    this.policy = nextPolicy;
    // Purge any active/staged rules whose endpoint or route rewrite is no longer allowed by the new policy.
    for (const [epKey, rule] of this.activeRules.entries()) {
      const ep = nextPolicy.endpoints[epKey];
      const badRoute = rule.route_rewrite && !isRouteAliasAllowed(nextPolicy, epKey, rule.route_rewrite.to_path);
      if (!ep || badRoute) this.activeRules.delete(epKey);
    }
    for (const [epKey, rule] of this.stagedShadowRules.entries()) {
      const ep = nextPolicy.endpoints[epKey];
      const badRoute = rule.route_rewrite && !isRouteAliasAllowed(nextPolicy, epKey, rule.route_rewrite.to_path);
      if (!ep || badRoute) this.stagedShadowRules.delete(epKey);
    }
    this.emit('INFO', 'policy', `Active policy reloaded (version=${nextPolicy.version}, default=${nextPolicy.default_action})`);
  }

  hydrateState(input: {
    activeRules: CompiledShimRule[];
    retiredRules: Array<{ rule: CompiledShimRule; retiredAt: string; rollbackUntil: string }>;
    verifiedV2Samples?: Record<string, Array<Record<string, unknown>>>;
  }): void {
    this.activeRules.clear();
    this.retiredRules.clear();
    for (const rule of input.activeRules) {
      this.activeRules.set(rule.endpoint, rule);
      this.ruleVersions.set(rule.endpoint, Math.max(this.ruleVersions.get(rule.endpoint) ?? 0, rule.version));
    }
    for (const entry of input.retiredRules) {
      this.retiredRules.set(entry.rule.rule_id, entry);
      this.ruleVersions.set(entry.rule.endpoint, Math.max(this.ruleVersions.get(entry.rule.endpoint) ?? 0, entry.rule.version));
    }
    if (input.verifiedV2Samples) {
      this.verifiedV2Samples.clear();
      for (const [k, arr] of Object.entries(input.verifiedV2Samples)) {
        if (!Array.isArray(arr)) continue;
        this.verifiedV2Samples.set(k, arr.slice(-20));
      }
    }
  }

  getActiveRule(endpointKey: string): CompiledShimRule | null {
    return this.activeRules.get(endpointKey) ?? null;
  }

  getAllRules(): CompiledShimRule[] {
    return [...this.activeRules.values()];
  }

  getRetiredRules(): Array<{ rule: CompiledShimRule; retiredAt: string; rollbackUntil: string }> {
    return [...this.retiredRules.values()];
  }

  markRulePendingRetirement(endpointKey: string): void {
    const rule = this.activeRules.get(endpointKey);
    if (rule) {
      this.activeRules.set(endpointKey, { ...rule, pending_retirement: true });
    }
  }

  retireRule(endpointKey: string): CompiledShimRule | null {
    const rule = this.activeRules.get(endpointKey);
    if (!rule) return null;
    this.activeRules.delete(endpointKey);
    const retiredAt = new Date().toISOString();
    const rollbackUntil = new Date(Date.now() + ROLLBACK_DAYS_MS).toISOString();
    const retired = { ...rule, active: false, pending_retirement: false };
    this.retiredRules.set(rule.rule_id, { rule: retired, retiredAt, rollbackUntil });
    this.stagedShadowRules.delete(endpointKey);
    for (const k of this.driftSignatureCounts.keys()) {
      if (k.startsWith(`${endpointKey}|`)) this.driftSignatureCounts.delete(k);
    }
    this.emit('DRAIN', 'drain', `Shim ${rule.rule_id} retired; 14d rollback snapshot retained until ${rollbackUntil.slice(0, 10)}`);
    return retired;
  }

  restoreRule(ruleId: string): boolean {
    const entry = this.retiredRules.get(ruleId);
    if (!entry) return false;
    this.retiredRules.delete(ruleId);
    this.activeRules.set(entry.rule.endpoint, { ...entry.rule, active: true });
    this.emit('SHIM', 'drain', `Shim ${ruleId} restored from rollback snapshot`);
    return true;
  }

  clearRouteRewriteForReset(): void {
    this.activeRules.clear();
    this.stagedShadowRules.clear();
    this.driftSignatureCounts.clear();
  }

  getTrafficStats(): TrafficStats {
    return {
      totalRequests: this.totalRequests,
      v1Requests: this.v1Requests,
      v2HeaderRequests: this.v2HeaderRequests,
      shimmedRequests: this.shimmedRequests,
      blockedRequests: this.blockedRequests,
      llmCallsInHotPath: 0,
      lastOverheadMs: this.lastOverheadMs,
      p99OverheadMs: this.computeP99(),
      recentV1Timestamp: this.recentV1Timestamp,
    };
  }

  getRecentV2Samples(endpointKey: string): Array<Record<string, unknown>> {
    return [...(this.recentV2Samples.get(endpointKey) ?? [])];
  }

  getVerifiedV2Samples(endpointKey: string): Array<Record<string, unknown>> {
    return [...(this.verifiedV2Samples.get(endpointKey) ?? [])];
  }

  getDeadLetters(): DeadLetterRecord[] {
    return [...this.deadLetters];
  }

  getRecentDriftEvents(): DriftEvent[] {
    return [...this.recentDriftEvents];
  }

  resetTrafficCounters(): void {
    this.totalRequests = 0;
    this.v1Requests = 0;
    this.v2HeaderRequests = 0;
    this.shimmedRequests = 0;
    this.blockedRequests = 0;
    this.lastOverheadMs = 0;
    this.recentV1Timestamp = null;
    this.overheadSamples.length = 0;
  }

  resetAll(): void {
    this.activeRules.clear();
    this.stagedShadowRules.clear();
    this.retiredRules.clear();
    this.ruleVersions.clear();
    this.recentV2Samples.clear();
    this.verifiedV2Samples.clear();
    this.driftSignatureCounts.clear();
    this.shadowWouldShimCount = 0;
    this.shadowWouldBlockCount = 0;
    this.shadowBlockedSignatures.clear();
    this.shadowEndpointCounts.clear();
    this.deadLetters.length = 0;
    this.recentDriftEvents.length = 0;
    this.resetTrafficCounters();
  }
}
