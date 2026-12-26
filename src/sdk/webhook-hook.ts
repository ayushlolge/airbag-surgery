import { createHmac, timingSafeEqual } from 'node:crypto';
import type { DriftDetector } from '../drift/detector.js';
import { PiiTokenizer } from '../policy/tokenizer.js';
import type { AirbagPolicy } from '../policy/types.js';
import { applyResponseOps, parseJsonLosslessCheck, type CompiledShimRule } from '../shim/dsl.js';
import { synthesizeShim, type SynthesisResult } from '../shim/synthesizer.js';

export interface PostHmacWebhookGuardOptions {
  policy: AirbagPolicy;
  endpointKey: string;
  detector: DriftDetector;
  tokenizer?: PiiTokenizer;
  mode?: 'enforce' | 'shadow';
  maxSkewMs?: number;
  maxSeenSignatures?: number;
}

export type WebhookGuardResult =
  | { ok: true; status: 'unchanged' | 'shimmed' | 'shadow'; body: string; ruleId: string | null; synthesis?: SynthesisResult }
  | { ok: false; status: 'invalid_signature' | 'blocked'; reason: string; body: string };

/**
 * Verify an upstream webhook HMAC-SHA256 signature using constant-time comparison
 * BEFORE any Airbag parsing or transformation runs (vendor signing secret never leaves your app!).
 */
export function verifyHmacSha256Signature(
  rawBody: string,
  secret: string,
  providedHeader: string | undefined
): boolean {
  if (!providedHeader || !secret) return false;
  if (!providedHeader.startsWith('sha256=')) return false;
  const providedHex = providedHeader.slice('sha256='.length);
  if (!/^[0-9a-f]{64}$/i.test(providedHex)) return false;
  const expectedHex = createHmac('sha256', secret).update(rawBody, 'utf8').digest('hex');
  return timingSafeEqual(Buffer.from(providedHex, 'hex'), Buffer.from(expectedHex, 'hex'));
}

export class PostHmacWebhookGuard {
  private readonly policy: AirbagPolicy;
  private readonly endpointKey: string;
  private readonly detector: DriftDetector;
  private readonly tokenizer: PiiTokenizer;
  private readonly mode: 'enforce' | 'shadow';
  private readonly maxSkewMs: number;
  private readonly maxSeenSignatures: number;
  private readonly seenSignatures = new Map<string, number>();
  private activeRule: CompiledShimRule | null = null;
  private ruleVersion = 0;

  constructor(options: PostHmacWebhookGuardOptions) {
    this.policy = options.policy;
    this.endpointKey = options.endpointKey;
    this.detector = options.detector;
    this.tokenizer = options.tokenizer ?? new PiiTokenizer('webhook-guard');
    this.mode = options.mode ?? 'enforce';
    this.maxSkewMs = Math.max(1000, options.maxSkewMs ?? 5 * 60 * 1000);
    this.maxSeenSignatures = Math.max(16, options.maxSeenSignatures ?? 10_000);
  }

  handle(input: {
    rawBody: string;
    signingSecret: string;
    signatureHeader: string | undefined;
    timestampMs?: number;
    nowMs?: number;
  }): WebhookGuardResult {
    // Step 1: Verify raw upstream HMAC BEFORE parsing or transforming JSON.
    if (!verifyHmacSha256Signature(input.rawBody, input.signingSecret, input.signatureHeader)) {
      return {
        ok: false,
        status: 'invalid_signature',
        reason: 'Webhook HMAC-SHA256 signature verification failed',
        body: input.rawBody,
      };
    }

    const nowMs = input.nowMs ?? Date.now();
    if (input.timestampMs !== undefined) {
      if (!Number.isFinite(input.timestampMs) || Math.abs(nowMs - input.timestampMs) > this.maxSkewMs) {
        return {
          ok: false,
          status: 'blocked',
          reason: 'Webhook timestamp outside allowed replay skew window',
          body: input.rawBody,
        };
      }
    }

    const sigKey = input.signatureHeader!.toLowerCase();
    const prevSeen = this.seenSignatures.get(sigKey);
    if (prevSeen !== undefined && nowMs - prevSeen <= this.maxSkewMs) {
      return {
        ok: false,
        status: 'blocked',
        reason: 'Duplicate webhook delivery rejected (replay guard)',
        body: input.rawBody,
      };
    }
    if (this.seenSignatures.size >= this.maxSeenSignatures) {
      const oldest = this.seenSignatures.keys().next().value;
      if (oldest !== undefined) this.seenSignatures.delete(oldest);
    }
    this.seenSignatures.set(sigKey, nowMs);

    let parsed: unknown;
    try {
      const lossless = parseJsonLosslessCheck(input.rawBody);
      if (lossless.hasDuplicateKeys) {
        return { ok: false, status: 'blocked', reason: 'Duplicate JSON keys rejected in webhook payload', body: input.rawBody };
      }
      parsed = lossless.parsed;
    } catch {
      return { ok: false, status: 'blocked', reason: 'Malformed webhook JSON payload', body: input.rawBody };
    }

    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: true, status: 'unchanged', body: input.rawBody, ruleId: null };
    }

    const tokenized = this.tokenizer.tokenizePayload(parsed as Record<string, unknown>).value;
    const events = this.detector.observe(this.endpointKey, tokenized, { statusCode: 200 });

    const criticalSemantic = events.find(
      (e) =>
        e.severity === 'CRITICAL' &&
        (e.kind === 'semantic_magnitude' || e.kind === 'semantic_epoch' || e.kind === 'semantic_error_envelope')
    );
    if (criticalSemantic) {
      if (this.mode === 'shadow') {
        return { ok: true, status: 'shadow', body: input.rawBody, ruleId: null };
      }
      return {
        ok: false,
        status: 'blocked',
        reason: `Blocked webhook semantic drift: ${criticalSemantic.kind}`,
        body: input.rawBody,
      };
    }

    const structural = events.find((e) => e.kind === 'structural_drift');
    let synthesis: SynthesisResult | undefined;
    if (structural && !this.activeRule) {
      const baseline = this.detector.getBaselineCohort(this.endpointKey);
      if (baseline) {
        synthesis = synthesizeShim({
          policy: this.policy,
          drift: structural,
          baselineCohort: baseline,
          v2Samples: [tokenized],
          nextVersion: this.ruleVersion + 1,
        });
        if (synthesis.status === 'compiled') {
          this.activeRule = synthesis.rule;
          this.ruleVersion = synthesis.rule.version;
        } else if (this.mode === 'enforce') {
          return {
            ok: false,
            status: 'blocked',
            reason: `Webhook shim refused (${synthesis.reason}): ${synthesis.details}`,
            body: input.rawBody,
          };
        }
      }
    }

    if (this.activeRule) {
      if (this.mode === 'shadow') {
        return { ok: true, status: 'shadow', body: input.rawBody, ruleId: this.activeRule.rule_id, synthesis };
      }
      const transformed = applyResponseOps(input.rawBody, this.activeRule.response_ops);
      if (!transformed.ok) {
        return {
          ok: false,
          status: 'blocked',
          reason: `Active webhook shim failed: ${transformed.detail}`,
          body: input.rawBody,
        };
      }
      return { ok: true, status: 'shimmed', body: transformed.body, ruleId: this.activeRule.rule_id, synthesis };
    }

    return { ok: true, status: 'unchanged', body: input.rawBody, ruleId: null };
  }

  getActiveRule(): CompiledShimRule | null {
    return this.activeRule;
  }
}
