export type EndpointKind = 'read' | 'mutation';
export type DefaultAction = 'escalate_issue';

export interface SemanticInvariants {
  amount?: {
    max_median_ratio: number;
    require_decimal_consistency: boolean;
  };
  created_at?: {
    epoch_year_range: [number, number];
  };
}

export interface DrainGatePolicy {
  capability_header: string;
  zero_v1_days_before_pr2: number;
}

export interface EndpointPolicy {
  kind: EndpointKind;
  idempotency_header?: string;
  min_drift_occurrences?: number; // Canary quorum damping (default 1)
  stratify_by: string[];
  known_route_aliases: string[];
  safe_to_auto_shim: string[];
  critical_never_auto_heal: string[];
  semantic_invariants: SemanticInvariants;
  drain_gate: DrainGatePolicy;
}

export interface AirbagPolicy {
  version: 1;
  default_action: DefaultAction;
  upstream_allowlist: string[];
  endpoints: Record<string, EndpointPolicy>;
}

export type FieldDecision =
  | { allowed: true; reason: 'allowlisted' }
  | { allowed: false; reason: 'critical_field' | 'not_allowlisted' | 'no_endpoint_policy' };

export class PolicyValidationError extends Error {
  readonly code = 'INVALID_POLICY' as const;
  readonly details?: unknown;

  constructor(message: string, details?: unknown) {
    super(message);
    this.name = 'PolicyValidationError';
    this.details = details;
  }
}
