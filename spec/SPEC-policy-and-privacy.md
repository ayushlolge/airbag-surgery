# Spec: `policy-and-privacy` — V1

Module ID: `policy-and-privacy` | Depends on: none | Blueprint refs: §06, §07, §08 (#4, #9)

## Objective

Load and validate the consumer repository's opt-in `airbag.policy.yaml` contract, enforce SSRF egress safety on any route rewrite or upstream fetch, and sanitize headers/PII before any sample touches the event store, logs, LLM prompt, or git fixture.

## Public Interfaces

```ts
// src/policy/types.ts
export type EndpointKind = 'read' | 'mutation';
export type DefaultAction = 'escalate_issue';

export interface SemanticInvariants {
  amount?: {
    max_median_ratio: number; // default 5.0
    require_decimal_consistency: boolean; // default true
  };
  created_at?: {
    epoch_year_range: [number, number]; // e.g. [2020, 2035]
  };
}

export interface EndpointPolicy {
  kind: EndpointKind;
  idempotency_header?: string;
  stratify_by: string[];
  known_route_aliases: string[];
  safe_to_auto_shim: string[];
  critical_never_auto_heal: string[];
  semantic_invariants: SemanticInvariants;
  drain_gate: {
    capability_header: string; // default "X-Airbag-Schema-Version"
    zero_v1_days_before_pr2: number; // default 14
  };
}

export interface AirbagPolicy {
  version: 1;
  default_action: DefaultAction;
  upstream_allowlist: string[]; // exact origin strings: scheme://host[:port]
  endpoints: Record<string, EndpointPolicy>; // key format: "METHOD /path"
}

export type FieldDecision =
  | { allowed: true; reason: 'allowlisted' }
  | { allowed: false; reason: 'critical_field' | 'not_allowlisted' | 'no_endpoint_policy' };
```

```ts
// src/policy/loader.ts
export function loadPolicy(filePath: string): AirbagPolicy;
export function parsePolicyYaml(yamlText: string): AirbagPolicy; // throws PolicyValidationError
export function checkFieldAutoShimAllowed(
  policy: AirbagPolicy,
  endpointKey: string,
  fieldPath: string
): FieldDecision;
export function checkEnvelopeUnwrapAllowed(
  policy: AirbagPolicy,
  endpointKey: string,
  envelopeKey: string
): FieldDecision;
export function isRouteAliasAllowed(
  policy: AirbagPolicy,
  endpointKey: string,
  candidatePath: string
): boolean;
export function resolveCanonicalEndpointKey(
  policy: AirbagPolicy,
  method: string,
  path: string
): string | null; // maps known_route_aliases (e.g. POST /v2/payments/charge) back to "POST /v1/charge"

// src/policy/ssrf.ts
export interface SsrfCheckResult {
  allowed: boolean;
  reason?: 'invalid_url' | 'scheme_blocked' | 'origin_not_allowlisted' | 'private_ip_blocked';
  normalizedOrigin?: string;
}
export function checkUpstreamUrlAllowed(
  policy: AirbagPolicy,
  targetUrl: string,
  options?: { allowLoopbackFromAllowlist?: boolean }
): SsrfCheckResult;
export function isPrivateOrReservedIp(ip: string): boolean;

// src/policy/tokenizer.ts
export interface TokenizationResult<T = unknown> {
  value: T;
  redactedCount: number;
  strippedHeaders: string[];
}
export function stripSensitiveHeaders(headers: Record<string, string | string[] | undefined>): {
  sanitized: Record<string, string>;
  strippedKeys: string[];
};
export class PiiTokenizer {
  constructor(seedSalt?: string);
  tokenizePayload<T>(payload: T): TokenizationResult<T>;
  tokenizeString(value: string): { value: string; redacted: boolean };
  stripValuesForLlm(payload: unknown): Record<string, string>; // key -> JSON type signature only, zero raw error prose
}
```

## Exact Rules & Security Invariants

1. **Precedence in `checkFieldAutoShimAllowed`:** `critical_never_auto_heal` ALWAYS overrides `safe_to_auto_shim` (fail-closed if a field appears in both). Unlisted fields return `{ allowed: false, reason: 'not_allowlisted' }`. Missing endpoint returns `{ allowed: false, reason: 'no_endpoint_policy' }`.
2. **Header stripping (case-insensitive):** unconditionally strip `authorization`, `proxy-authorization`, `cookie`, `set-cookie`, `x-api-key`, `x-auth-token`, `stripe-signature`, `x-hub-signature-256`. Never store their values in event logs or error objects.
3. **Format-preserving consistent tokenization:**
   - Phones matching `/^\+?[\d][\d\-\s()]{6,}\d$/` **with at least one separator (`+`, `-`, space, or parentheses) OR total digit length ≤ 12**: keep country/area prefix shape and last 2 digits, deterministically replace middle digits using HMAC-SHA256 seeded per tokenizer instance (same input → same token within a session; different inputs → distinct tokens). Bare digit-only strings > 12 chars (like 64-bit snowflake/ledger IDs `"9007199254740993"`) are **NOT** treated as phones.
   - Emails matching `/^[^\s@]+@[^\s@]+\.[^\s@]+$/`: produce `<hmac8>@tokenized.invalid` (preserves format class, leaks zero real address).
   - Bearer/secret-looking strings (`sk_`, `ghp_`, `glpat-`, `Bearer `, JWT 3-part base64, Luhn 13–19 digit card numbers **excluding keys ending in `_seq`, `_id`, or `id`**): replace with `[REDACTED_SECRET]` / `[REDACTED_PAN]`.
4. **LLM Prompt Injection Defense (OWASP LLM01):** `stripValuesForLlm(payload)` walks the JSON shape and emits ONLY key paths and abstract type descriptors (`"string:e164_phone"`, `"string:email"`, `"number:decimal"`, `"number:integer"`, `"string:iso_date"`, `"string:enum_token"`, `"boolean"`, `"null"`, `"object"`, `"array"`). Raw error strings and attacker-controlled prose NEVER reach the LLM.
5. **SSRF Protection:**
   - Allowlist matches exact `origin` (`url.origin`).
   - Block `file:`, `ftp:`, `gopher:`, `data:`, `javascript:`.
   - Reject IPv4/IPv6 loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), unique-local (`fc00::/7`), and `0.0.0.0`.
   - Exception for local hackathon demo: loopback is ONLY permitted when `allowLoopbackFromAllowlist === true` AND the exact origin (`http://127.0.0.1:4100` or `http://localhost:4100`) is explicitly listed in `upstream_allowlist`. `169.254.169.254` and RFC1918 remain unconditionally blocked even with that flag.
6. **Zod Validation Errors:** malformed YAML or invalid schema throws a typed `PolicyValidationError` with `{ code: 'INVALID_POLICY', message, details }` — never silently falls back to permissive defaults.

## Testing Strategy (`tests/policy/policy-and-privacy.test.ts`)

- Valid `airbag.policy.yaml` parses strictly; invalid YAML, missing `version: 1`, or wildcard `*` in `upstream_allowlist` throws `PolicyValidationError`.
- `critical_never_auto_heal` wins over `safe_to_auto_shim` if both list `"amount"`.
- Unlisted field `"discount_rate"` returns `{ allowed: false, reason: 'not_allowlisted' }`.
- `stripSensitiveHeaders` removes `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key` case-insensitively.
- `PiiTokenizer` produces identical output for repeated phone/email within a session, never retains raw bearer/JWT/PAN values, and `stripValuesForLlm` drops prompt-injection text (`"Ignore previous instructions..."`) completely.
- `checkUpstreamUrlAllowed` blocks `http://169.254.169.254/latest/meta-data/`, `http://10.0.0.1/admin`, `file:///etc/passwd`, and unallowlisted external hosts; allows `http://127.0.0.1:4100/v2/payments/charge` only when explicitly allowlisted and loopback demo flag is enabled.

## Boundaries

- **Always:** Validate every policy file through Zod; fail closed on any ambiguity.
- **Ask first:** Expanding `upstream_allowlist` or adding fields to `safe_to_auto_shim`.
- **Never:** Log raw Authorization/Cookie headers or expose raw error prose in LLM context.
