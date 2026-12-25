import { createHash } from 'node:crypto';
import type { DriftDetector } from '../drift/detector.js';
import type { DriftEvent } from '../drift/types.js';
import { isRouteAliasAllowed, resolveCanonicalEndpointKey } from '../policy/loader.js';
import { checkUpstreamUrlAllowed } from '../policy/ssrf.js';
import { PiiTokenizer, stripSensitiveHeaders } from '../policy/tokenizer.js';
import type { AirbagPolicy } from '../policy/types.js';
import { applyResponseOps, parseJsonLosslessCheck, type CompiledShimRule } from '../shim/dsl.js';
import { synthesizeShim, type SynthesisResult } from '../shim/synthesizer.js';
import type { DeadLetterRecord, ProxyEvent, ProxyForwardResult, TrafficStats } from './types.js';

export interface AirbagProxyOptions {
  policy: AirbagPolicy;
  upstreamBaseUrl: string;
  detector: DriftDetector;
  tokenizer: PiiTokenizer;
  onEvent?: (event: ProxyEvent) => void;
  onEscalation?: (drift: DriftEvent, reason: string, deadLetter?: DeadLetterRecord) => void | Promise<void>;
  allowLoopbackFromAllowlist?: boolean;
  fetchImpl?: typeof fetch;
}

const MAX_INSPECT_BYTES = 2 * 1024 * 1024;
const MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const ROLLBACK_DAYS_MS = 14 * 24 * 60 * 60 * 1000;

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
  private readonly policy: AirbagPolicy;
  private readonly upstreamBaseUrl: string;
  private readonly detector: DriftDetector;
  private readonly tokenizer: PiiTokenizer;
  private readonly onEvent?: (event: ProxyEvent) => void;
  private readonly onEscalation?: (drift: DriftEvent, reason: string, deadLetter?: DeadLetterRecord) => void | Promise<void>;
  private readonly allowLoopbackFromAllowlist: boolean;
  private readonly fetchImpl: typeof fetch;

  private readonly activeRules = new Map<string, CompiledShimRule>();
  private readonly ruleVersions = new Map<string, number>();
  private readonly retiredRules = new Map<string, { rule: CompiledShimRule; retiredAt: string; rollbackUntil: string }>();
  private readonly recentV2Samples = new Map<string, Array<Record<string, unknown>>>();
  private readonly verifiedV2Samples = new Map<string, Array<Record<string, unknown>>>();
  private readonly deadLetters: DeadLetterRecord[] = [];
  private readonly overheadSamples: number[] = [];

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

    // 1. SSRF Validation on initial target URL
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

    // 2. Canonical policy key & caller capability detection (two-phase dual-mode routing)
    const canonicalKey = resolveCanonicalEndpointKey(this.policy, method, req.path) ?? `${method} ${req.path}`;
    const epPolicy = this.policy.endpoints[canonicalKey];
    const capHeaderName = epPolicy?.drain_gate.capability_header ?? 'X-Airbag-Schema-Version';
    const capVal = getHeaderCaseInsensitive(req.headers, capHeaderName);
    const callerVersion: 'v1' | 'v2' = capVal?.toLowerCase() === 'v2' ? 'v2' : 'v1';

    const activeRule = this.activeRules.get(canonicalKey) ?? null;
    let outgoingPath = req.path;

    if (callerVersion === 'v2') {
      this.v2HeaderRequests++;
      // If a v2 caller still hits the old path AND an active rule confirmed the route moved, route to v2 path.
      if (req.path === canonicalKey.split(' ')[1] && activeRule?.route_rewrite?.to_path) {
        outgoingPath = activeRule.route_rewrite.to_path;
      }
    } else {
      this.v1Requests++;
      this.recentV1Timestamp = new Date().toISOString();
      if (activeRule?.route_rewrite?.to_path && isRouteAliasAllowed(this.policy, canonicalKey, activeRule.route_rewrite.to_path)) {
        outgoingPath = activeRule.route_rewrite.to_path;
      }
    }

    const { sanitized: outHeaders } = stripSensitiveHeaders(req.headers);
    const forwardHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(req.headers)) {
      if (v === undefined) continue;
      if (k.toLowerCase() === 'host' || k.toLowerCase() === 'content-length') continue;
      forwardHeaders[k] = Array.isArray(v) ? v[0] ?? '' : v;
    }
    const idempotencyKeyPresent = Boolean(getHeaderCaseInsensitive(req.headers, 'idempotency-key'));

    const preFetchMs = performance.now() - t0;

    // 3. Single forward attempt (never auto-retry mutations on non-404 responses!)
    let upstreamUrl = `${this.upstreamBaseUrl}${outgoingPath}`;
    let upstreamRes = await this.fetchImpl(upstreamUrl, {
      method,
      headers: forwardHeaders,
      body: isMutation || req.body !== undefined ? req.body : undefined,
      redirect: 'manual',
    });

    let routeMovedTo: string | null = null;
    // Allowlisted 404 route-move inspection: safe because 404 guarantees the mutation did NOT execute on the old path.
    if (upstreamRes.status === 404) {
      const movedHeader = upstreamRes.headers.get('x-vendor-new-path');
      if (movedHeader && isRouteAliasAllowed(this.policy, canonicalKey, movedHeader)) {
        const movedUrl = `${this.upstreamBaseUrl}${movedHeader}`;
        const movedSsrf = checkUpstreamUrlAllowed(this.policy, movedUrl, {
          allowLoopbackFromAllowlist: this.allowLoopbackFromAllowlist,
        });
        if (movedSsrf.allowed) {
          routeMovedTo = movedHeader;
          outgoingPath = movedHeader;
          upstreamUrl = movedUrl;
          this.emit('WARN', 'proxy', `Upstream 404 route move detected: ${req.path} -> ${movedHeader} (allowlisted alias)`);
          upstreamRes = await this.fetchImpl(upstreamUrl, {
            method,
            headers: forwardHeaders,
            body: isMutation || req.body !== undefined ? req.body : undefined,
            redirect: 'manual',
          });
        }
      }
    }

    const rawBody = await upstreamRes.text();
    const tPost = performance.now();
    const contentType = upstreamRes.headers.get('content-type') ?? '';
    const responseHeaders: Record<string, string> = {};
    upstreamRes.headers.forEach((v, k) => {
      responseHeaders[k.toLowerCase()] = v;
    });

    // 4. Bypass non-JSON / streaming / 204 / oversized bodies untouched
    if (
      upstreamRes.status === 204 ||
      !contentType.toLowerCase().includes('application/json') ||
      Buffer.byteLength(rawBody, 'utf8') > MAX_INSPECT_BYTES
    ) {
      const overheadMs = preFetchMs + (performance.now() - tPost);
      this.recordOverhead(overheadMs);
      responseHeaders['x-airbag-bypass'] = 'non-json';
      return {
        status: upstreamRes.status,
        headers: responseHeaders,
        body: rawBody,
        shimmed: false,
        blocked: false,
        ruleId: null,
        overheadMs,
        callerVersion,
        driftEvents: [],
      };
    }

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
      responseHeaders['x-airbag-bypass'] = 'duplicate-key';
      this.emit('WARN', 'proxy', `Duplicate JSON key detected on ${canonicalKey}; passed through unchanged`);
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

    const originalHash = sha256Short(rawBody, 16);
    let driftEvents: DriftEvent[] = [];
    let synthesisResult: SynthesisResult | undefined;

    // 7. RAW-FIRST tokenization & drift inspection (BEFORE running any active shim!)
    if (upstreamRes.status >= 200 && upstreamRes.status < 300 && isPlainObject(lossless.parsed)) {
      const tokenized = this.tokenizer.tokenizePayload(lossless.parsed).value;
      driftEvents = this.detector.observe(canonicalKey, tokenized, {
        statusCode: upstreamRes.status,
        routeMovedTo: routeMovedTo ?? activeRule?.route_rewrite?.to_path ?? null,
      });

      // Check for ANY CRITICAL semantic ghost bug immediately
      const criticalSemantic = driftEvents.find(
        (e) =>
          e.severity === 'CRITICAL' &&
          (e.kind === 'semantic_magnitude' ||
            e.kind === 'semantic_epoch' ||
            e.kind === 'semantic_error_envelope')
      );

      if (criticalSemantic) {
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
        if (deadLetter) this.deadLetters.push(deadLetter);

        this.emit('BLOCK', 'detector', `BLOCKED ${criticalSemantic.kind} on ${canonicalKey} (HTTP ${upstreamRes.status}) — refused to guess`, {
          semanticDetails: criticalSemantic.semanticDetails,
          headersSeen: Object.keys(outHeaders).length,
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
      if (structural && !activeRule) {
        this.pushSample(this.recentV2Samples, canonicalKey, tokenized);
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
            this.activeRules.set(canonicalKey, synthesisResult.rule);
            this.ruleVersions.set(canonicalKey, nextVer);
            this.pushSample(this.verifiedV2Samples, canonicalKey, tokenized);
            this.emit('SHIM', 'shim', `Compiled non-Turing Ops DSL rule ${synthesisResult.rule.rule_id} (0 LLM calls, verified v2 replay)`, {
              rule: synthesisResult.rule,
            });
          } else {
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
            if (deadLetter) this.deadLetters.push(deadLetter);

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
      } else if (structural && activeRule) {
        // Keep collecting verified v2 samples matching the active rule
        this.pushSample(this.recentV2Samples, canonicalKey, tokenized);
      }
    }

    // 8. Synchronous execution of active non-Turing Ops DSL rule (0 LLM calls!)
    const ruleToApply = this.activeRules.get(canonicalKey) ?? null;
    if (ruleToApply && upstreamRes.status >= 200 && upstreamRes.status < 300) {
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
      // Graceful fall-through on unexpected shape mismatch (op_failed)
      this.emit('WARN', 'shim', `Active shim ${ruleToApply.rule_id} skipped: ${transformed.detail}`);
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
    this.retiredRules.clear();
    this.ruleVersions.clear();
    this.recentV2Samples.clear();
    this.verifiedV2Samples.clear();
    this.deadLetters.length = 0;
    this.resetTrafficCounters();
  }
}
