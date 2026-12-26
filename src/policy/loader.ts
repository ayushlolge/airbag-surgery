import { readFileSync } from 'node:fs';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { isSafeRoutePath } from '../shim/dsl.js';
import {
  PolicyValidationError,
  type AirbagPolicy,
  type FieldDecision,
} from './types.js';

export { PolicyValidationError } from './types.js';

const SemanticInvariantsSchema = z
  .object({
    amount: z
      .object({
        max_median_ratio: z.number().positive().default(5.0),
        require_decimal_consistency: z.boolean().default(true),
      })
      .optional(),
    created_at: z
      .object({
        epoch_year_range: z.tuple([z.number().int(), z.number().int()]),
      })
      .optional(),
  })
  .default({});

const DrainGateSchema = z
  .object({
    capability_header: z.string().min(1).default('X-Airbag-Schema-Version'),
    zero_v1_days_before_pr2: z.number().int().min(1).default(14),
  })
  .default({
    capability_header: 'X-Airbag-Schema-Version',
    zero_v1_days_before_pr2: 14,
  });

const EndpointPolicySchema = z.object({
  kind: z.enum(['read', 'mutation']),
  idempotency_header: z.string().min(1).optional(),
  min_drift_occurrences: z.number().int().min(1).max(100).optional(),
  stratify_by: z.array(z.string().min(1)).default([]),
  known_route_aliases: z.array(z.string().refine(isSafeRoutePath, {
    message: 'known_route_aliases entries must start with a single "/" and contain no "//", "..", backslashes, or control characters',
  })).default([]),
  safe_to_auto_shim: z.array(z.string().min(1)).default([]),
  critical_never_auto_heal: z.array(z.string().min(1)).default([]),
  semantic_invariants: SemanticInvariantsSchema,
  drain_gate: DrainGateSchema,
});

const OriginSchema = z
  .string()
  .min(1)
  .refine(
    (val) => {
      if (val.includes('*')) return false;
      try {
        const parsed = new URL(val);
        return (parsed.protocol === 'http:' || parsed.protocol === 'https:') && parsed.origin === val;
      } catch {
        return false;
      }
    },
    { message: 'upstream_allowlist entries must be exact http(s) origins with no wildcards or trailing paths' }
  );

const AirbagPolicySchema = z.object({
  version: z.literal(1),
  default_action: z.literal('escalate_issue'),
  upstream_allowlist: z.array(OriginSchema).min(1),
  endpoints: z.record(z.string().min(1), EndpointPolicySchema),
});

export function parsePolicyYaml(yamlText: string): AirbagPolicy {
  let raw: unknown;
  try {
    raw = parseYaml(yamlText);
  } catch (err) {
    throw new PolicyValidationError(
      `Failed to parse airbag.policy.yaml: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  const parsed = AirbagPolicySchema.safeParse(raw);
  if (!parsed.success) {
    throw new PolicyValidationError('Invalid airbag.policy.yaml schema', parsed.error.flatten());
  }
  return parsed.data;
}

export function loadPolicy(filePath: string): AirbagPolicy {
  const content = readFileSync(filePath, 'utf8');
  return parsePolicyYaml(content);
}

export function checkFieldAutoShimAllowed(
  policy: AirbagPolicy,
  endpointKey: string,
  fieldPath: string
): FieldDecision {
  const ep = policy.endpoints[endpointKey];
  if (!ep) {
    return { allowed: false, reason: 'no_endpoint_policy' };
  }
  // Fail-closed: critical_never_auto_heal ALWAYS takes precedence over safe_to_auto_shim.
  if (ep.critical_never_auto_heal.includes(fieldPath)) {
    return { allowed: false, reason: 'critical_field' };
  }
  if (ep.safe_to_auto_shim.includes(fieldPath)) {
    return { allowed: true, reason: 'allowlisted' };
  }
  return { allowed: false, reason: 'not_allowlisted' };
}

export function checkEnvelopeUnwrapAllowed(
  policy: AirbagPolicy,
  endpointKey: string,
  envelopeKey: string
): FieldDecision {
  const ep = policy.endpoints[endpointKey];
  if (!ep) {
    return { allowed: false, reason: 'no_endpoint_policy' };
  }
  if (ep.safe_to_auto_shim.includes(`envelope_unwrap:${envelopeKey}`)) {
    return { allowed: true, reason: 'allowlisted' };
  }
  return { allowed: false, reason: 'not_allowlisted' };
}

export function isRouteAliasAllowed(
  policy: AirbagPolicy,
  endpointKey: string,
  candidatePath: string
): boolean {
  const ep = policy.endpoints[endpointKey];
  if (!ep) return false;
  return ep.known_route_aliases.includes(candidatePath);
}

export function resolveCanonicalEndpointKey(
  policy: AirbagPolicy,
  method: string,
  path: string
): string | null {
  const upperMethod = method.toUpperCase();
  const directKey = `${upperMethod} ${path}`;
  if (policy.endpoints[directKey]) {
    return directKey;
  }
  for (const [key, ep] of Object.entries(policy.endpoints)) {
    const spaceIdx = key.indexOf(' ');
    if (spaceIdx === -1) continue;
    const keyMethod = key.slice(0, spaceIdx).toUpperCase();
    if (keyMethod !== upperMethod) continue;
    if (ep.known_route_aliases.includes(path)) {
      return key;
    }
  }
  return null;
}
