import { createHash } from 'node:crypto';
import type { DriftEvent, LeafSchema, SchemaCohort } from '../drift/types.js';
import {
  checkEnvelopeUnwrapAllowed,
  checkFieldAutoShimAllowed,
  isRouteAliasAllowed,
} from '../policy/loader.js';
import type { AirbagPolicy } from '../policy/types.js';
import { applyResponseOps, validateShimRule, type AirbagOp, type CompiledShimRule } from './dsl.js';

export interface FieldMatchCandidate {
  from: string;
  to: string;
  score: number;
  typeMatch: boolean;
  formatMatch: boolean;
  lexicalScore: number;
}

export type SynthesisResult =
  | {
      status: 'compiled';
      rule: CompiledShimRule;
      matches: FieldMatchCandidate[];
      replayPassed: boolean;
    }
  | {
      status: 'refused';
      reason:
        | 'policy_denied'
        | 'critical_field'
        | 'ambiguous_margin'
        | 'semantic_drift'
        | 'replay_failed'
        | 'route_not_allowlisted'
        | 'no_safe_mapping';
      details: string;
      candidates?: FieldMatchCandidate[];
      margin?: number;
    };

const SYNONYM_GROUPS: string[][] = [
  ['phone', 'mobile', 'tel', 'cell', 'telephone'],
  ['user', 'customer', 'buyer', 'client', 'account'],
  ['id', 'identifier', 'uuid', 'ref'],
  ['addr', 'address', 'location'],
  ['email', 'mail'],
  ['note', 'memo', 'comment'],
];

function canonicalToken(token: string): string {
  const lower = token.toLowerCase();
  for (const group of SYNONYM_GROUPS) {
    if (group.includes(lower)) return group[0]!;
  }
  return lower;
}

function tokenizeFieldName(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .split(/[_\-.]+/)
    .filter(Boolean);
}

function jaroWinkler(s1: string, s2: string): number {
  if (s1 === s2) return 1;
  const len1 = s1.length;
  const len2 = s2.length;
  if (len1 === 0 || len2 === 0) return 0;

  const matchDist = Math.max(0, Math.floor(Math.max(len1, len2) / 2) - 1);
  const s1Matches = new Array<boolean>(len1).fill(false);
  const s2Matches = new Array<boolean>(len2).fill(false);

  let matches = 0;
  for (let i = 0; i < len1; i++) {
    const start = Math.max(0, i - matchDist);
    const end = Math.min(i + matchDist + 1, len2);
    for (let j = start; j < end; j++) {
      if (s2Matches[j] || s1[i] !== s2[j]) continue;
      s1Matches[i] = true;
      s2Matches[j] = true;
      matches++;
      break;
    }
  }
  if (matches === 0) return 0;

  let t = 0;
  let k = 0;
  for (let i = 0; i < len1; i++) {
    if (!s1Matches[i]) continue;
    while (!s2Matches[k]) k++;
    if (s1[i] !== s2[k]) t++;
    k++;
  }
  const transpositions = t / 2;
  const jaro = (matches / len1 + matches / len2 + (matches - transpositions) / matches) / 3;

  let prefix = 0;
  for (let i = 0; i < Math.min(4, len1, len2); i++) {
    if (s1[i] === s2[i]) prefix++;
    else break;
  }
  return jaro + prefix * 0.1 * (1 - jaro);
}

function tokenSynonymOverlap(a: string, b: string): number {
  const ta = new Set(tokenizeFieldName(a).map(canonicalToken));
  const tb = new Set(tokenizeFieldName(b).map(canonicalToken));
  if (ta.size === 0 || tb.size === 0) return 0;
  let hit = 0;
  for (const t of ta) {
    if (tb.has(t)) hit++;
  }
  return hit / Math.max(ta.size, tb.size);
}

export function scoreFieldPair(removed: LeafSchema, added: LeafSchema): FieldMatchCandidate {
  const typeMatch = removed.type === added.type;
  if (!typeMatch) {
    return { from: added.path, to: removed.path, score: 0, typeMatch: false, formatMatch: false, lexicalScore: 0 };
  }

  const jw = jaroWinkler(removed.path.toLowerCase(), added.path.toLowerCase());
  const syn = tokenSynonymOverlap(removed.path, added.path);
  const lexicalScore = Math.max(syn, jw * 0.65 + syn * 0.35);
  const formatMatch = removed.format !== 'plain' && removed.format === added.format;
  const score = Math.min(1, Number((lexicalScore * 0.75 + (formatMatch ? 0.25 : 0)).toFixed(4)));

  return {
    from: added.path,
    to: removed.path,
    score,
    typeMatch,
    formatMatch,
    lexicalScore: Number(lexicalScore.toFixed(4)),
  };
}

function makeRuleId(endpointKey: string, ops: AirbagOp[]): string {
  const slug = endpointKey.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '');
  const hash = createHash('sha256').update(JSON.stringify(ops)).digest('hex').slice(0, 8);
  return `shim_${slug}_${hash}`;
}

export function synthesizeShim(input: {
  policy: AirbagPolicy;
  drift: DriftEvent;
  baselineCohort: SchemaCohort;
  v2Samples: Array<Record<string, unknown>>;
  nextVersion?: number;
  minMargin?: number;
  minScore?: number;
}): SynthesisResult {
  const {
    policy,
    drift,
    baselineCohort,
    v2Samples,
    nextVersion = 1,
    minMargin = 0.15,
    minScore = 0.45,
  } = input;

  // 1. Refuse all semantic value drift events — NEVER guess /100 or enum mappings!
  if (
    drift.kind === 'semantic_magnitude' ||
    drift.kind === 'semantic_epoch' ||
    drift.kind === 'semantic_error_envelope' ||
    drift.kind === 'semantic_enum'
  ) {
    return {
      status: 'refused',
      reason: 'semantic_drift',
      details: `Semantic drift (${drift.kind}) requires explicit human review; auto-shim refused.`,
    };
  }

  // 2. Refuse type changes on existing fields (unsafe implicit casts)
  if (drift.typeChanges.length > 0) {
    const first = drift.typeChanges[0]!;
    return {
      status: 'refused',
      reason: 'policy_denied',
      details: `Field "${first.path}" changed type (${first.from} -> ${first.to}); auto-shim refused.`,
    };
  }

  const epPolicy = policy.endpoints[drift.endpointKey];
  if (!epPolicy) {
    return {
      status: 'refused',
      reason: 'policy_denied',
      details: `No policy entry found for ${drift.endpointKey}`,
    };
  }

  const ops: AirbagOp[] = [];
  const rationale: string[] = [];

  // 3. Validate route rewrite if moved
  let routeRewrite: { to_path: string; allowlisted_host_only: true } | undefined;
  if (drift.routeMovedTo) {
    if (!isRouteAliasAllowed(policy, drift.endpointKey, drift.routeMovedTo)) {
      return {
        status: 'refused',
        reason: 'route_not_allowlisted',
        details: `Route move target "${drift.routeMovedTo}" is not in known_route_aliases`,
      };
    }
    routeRewrite = { to_path: drift.routeMovedTo, allowlisted_host_only: true };
    rationale.push(`Route rewrite allowlisted: ${drift.endpointKey} -> ${drift.routeMovedTo}`);
  }

  // 4. Validate envelope unwrap if detected (emit one op per peeled layer for nested envelopes)
  if (drift.envelopeDetected) {
    const chain = drift.envelopeChain && drift.envelopeChain.length > 0 ? drift.envelopeChain : [drift.envelopeDetected];
    for (const envKey of chain) {
      const envCheck = checkEnvelopeUnwrapAllowed(policy, drift.endpointKey, envKey);
      if (!envCheck.allowed) {
        return {
          status: 'refused',
          reason: 'policy_denied',
          details: `Envelope unwrap "${envKey}" not allowlisted in airbag.policy.yaml`,
        };
      }
      ops.push({ op: 'unwrap', from: envKey });
    }
    rationale.push(`Envelope unwrap allowlisted: ${chain.map((k) => `envelope_unwrap:${k}`).join(' -> ')}`);
  }

  // 5. Check allowlist BEFORE ambiguity margin check (exact spec gate order!)
  const matches: FieldMatchCandidate[] = [];
  const usedAdded = new Set<string>();

  for (const removed of drift.removedPaths) {
    const fieldDecision = checkFieldAutoShimAllowed(policy, drift.endpointKey, removed.path);
    if (!fieldDecision.allowed) {
      return {
        status: 'refused',
        reason: fieldDecision.reason === 'critical_field' ? 'critical_field' : 'policy_denied',
        details:
          fieldDecision.reason === 'critical_field'
            ? `Critical field "${removed.path}" is locked in critical_never_auto_heal`
            : `Field "${removed.path}" is not in safe_to_auto_shim (default_action: escalate_issue)`,
      };
    }

    const candidates = drift.addedPaths
      .filter((a) => !usedAdded.has(a.path))
      .map((added) => scoreFieldPair(removed, added))
      .filter((c) => c.typeMatch && c.score >= minScore)
      .sort((a, b) => b.score - a.score);

    if (candidates.length === 0) {
      return {
        status: 'refused',
        reason: 'no_safe_mapping',
        details: `No safe candidate found for allowlisted field "${removed.path}"`,
      };
    }

    if (candidates.length >= 2) {
      const margin = Number((candidates[0]!.score - candidates[1]!.score).toFixed(4));
      if (margin < minMargin) {
        return {
          status: 'refused',
          reason: 'ambiguous_margin',
          details: `Ambiguous candidates for "${removed.path}": "${candidates[0]!.from}" (${candidates[0]!.score}) vs "${candidates[1]!.from}" (${candidates[1]!.score}), margin ${margin} < ${minMargin}`,
          candidates,
          margin,
        };
      }
    }

    const best = candidates[0]!;
    usedAdded.add(best.from);
    matches.push(best);
    // Emit move_path for nested dot-paths (e.g. customer.phone -> buyer.mobile), rename for flat keys.
    if (best.from.includes('.') || best.to.includes('.')) {
      ops.push({ op: 'move_path', from: best.from, to: best.to });
    } else {
      ops.push({ op: 'rename', from: best.from, to: best.to });
    }
    rationale.push(`Typed match (${best.score}): ${best.from} -> ${best.to} (formatMatch=${best.formatMatch})`);
  }

  if (ops.length === 0 && !routeRewrite) {
    return {
      status: 'refused',
      reason: 'no_safe_mapping',
      details: 'No safe ops or route rewrites synthesized',
    };
  }

  // 6. Replay compiled ops against ALL captured v2 samples (never v1 samples!)
  if (v2Samples.length === 0) {
    return {
      status: 'refused',
      reason: 'replay_failed',
      details: 'No captured v2 samples available to verify shim rule',
    };
  }

  const hasKeyOrPath = (obj: Record<string, unknown>, keyPath: string): boolean => {
    if (Object.hasOwn(obj, keyPath)) return true;
    if (!keyPath.includes('.') && !keyPath.includes('[]')) return false;
    const walk = (node: unknown, segments: string[], idx: number): boolean => {
      if (idx >= segments.length) return true;
      const seg = segments[idx]!;
      if (node === null || typeof node !== 'object' || Array.isArray(node)) return false;
      if (seg.endsWith('[]')) {
        const arrKey = seg.slice(0, -2);
        if (!Object.hasOwn(node, arrKey)) return false;
        const arrVal = (node as Record<string, unknown>)[arrKey];
        if (!Array.isArray(arrVal)) return false;
        if (idx === segments.length - 1) return true;
        return arrVal.some((item) => walk(item, segments, idx + 1));
      }
      if (!Object.hasOwn(node, seg)) return false;
      return walk((node as Record<string, unknown>)[seg], segments, idx + 1);
    };
    return walk(obj, keyPath.split('.'), 0);
  };

  const requiredBaselineKeys = Object.keys(baselineCohort.leaves);
  for (const sample of v2Samples) {
    const replay = applyResponseOps(JSON.stringify(sample), ops);
    if (!replay.ok) {
      return {
        status: 'refused',
        reason: 'replay_failed',
        details: `v2 replay failed: ${replay.reason} (${replay.detail})`,
      };
    }
    const transformed = JSON.parse(replay.body) as Record<string, unknown>;
    for (const key of requiredBaselineKeys) {
      if (!hasKeyOrPath(transformed, key)) {
        return {
          status: 'refused',
          reason: 'replay_failed',
          details: `v2 replay missing baseline required key "${key}"`,
        };
      }
    }
  }

  const rule = validateShimRule({
    rule_id: makeRuleId(drift.endpointKey, ops),
    version: nextVersion,
    endpoint: drift.endpointKey,
    route_rewrite: routeRewrite,
    capability_header: epPolicy.drain_gate.capability_header,
    response_ops: ops,
    bigint_safe: true,
    expires_after_zero_v1_days: epPolicy.drain_gate.zero_v1_days_before_pr2,
    created_at: new Date().toISOString(),
    verified_samples: v2Samples.length,
    rationale,
    active: true,
  });

  return {
    status: 'compiled',
    rule,
    matches,
    replayPassed: true,
  };
}
