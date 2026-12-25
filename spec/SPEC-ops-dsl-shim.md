# Spec: `ops-dsl-shim` — V1

Module ID: `ops-dsl-shim` | Depends on: `policy-and-privacy`, `drift-detector` | Blueprint refs: §05.1, §05.2, §05.7, §08 (#2, #7, #10)

## Objective

Implement the deterministic, non-Turing **Airbag Ops DSL** (6 typed O(n) single-pass operations), lossless 64-bit integer JSON parsing + duplicate-key detection, constrained typed similarity matcher with **≥ 0.15 ambiguity margin**, and v2-sample replay verifier. Zero LLM calls execute inside the interpreter or hot path.

## Public Interfaces

```ts
// src/shim/dsl.ts
export type AirbagOp =
  | { op: 'unwrap'; from: string }
  | { op: 'rename'; from: string; to: string }
  | { op: 'move_path'; from: string; to: string }
  | { op: 'pick'; keys: string[] }
  | { op: 'route_map'; to_path: string }
  | { op: 'default_null_opt'; path: string; value: null | string | number | boolean };

export interface CompiledShimRule {
  rule_id: string;                 // e.g. "shim_post_v1_charge_<hash8>"
  version: number;                 // monotonic per endpoint
  endpoint: string;                // e.g. "POST /v1/charge"
  route_rewrite?: {
    to_path: string;               // e.g. "/v2/payments/charge"
    allowlisted_host_only: true;   // enforced by proxy-core SSRF check
  };
  capability_header: string;       // "X-Airbag-Schema-Version"
  response_ops: AirbagOp[];        // strictly non-Turing, O(n) single pass
  bigint_safe: true;
  expires_after_zero_v1_days: number;
  created_at: string;
  verified_samples: number;
  rationale: string[];
  active: boolean;
}

export function validateShimRule(rule: unknown): CompiledShimRule; // Zod schema validation
export function applyResponseOps(
  rawJsonText: string,
  ops: AirbagOp[]
): { ok: true; body: string; appliedOps: string[] } | { ok: false; reason: 'duplicate_key' | 'invalid_json' | 'op_failed'; detail: string };
export function parseJsonLosslessCheck(rawJsonText: string): {
  ok: true;
  hasDuplicateKeys: boolean;
  parsed: unknown;
};
```

```ts
// src/shim/synthesizer.ts
export interface FieldMatchCandidate {
  from: string;        // v2 added key
  to: string;          // v1 removed key
  score: number;       // 0..1 combined similarity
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
      reason: 'policy_denied' | 'critical_field' | 'ambiguous_margin' | 'semantic_drift' | 'replay_failed' | 'route_not_allowlisted' | 'no_safe_mapping';
      details: string;
      candidates?: FieldMatchCandidate[];
      margin?: number;
    };

export function synthesizeShim(input: {
  policy: AirbagPolicy;
  drift: DriftEvent;
  baselineCohort: SchemaCohort;
  v2Samples: Array<Record<string, unknown>>;
  nextVersion?: number;
  minMargin?: number; // default 0.15
  minScore?: number;  // default 0.45
}): SynthesisResult;

export function scoreFieldPair(removed: LeafSchema, added: LeafSchema): FieldMatchCandidate;
```

## Exact Algorithms & Guarantees

1. **Duplicate-key & Lossless 64-bit Integer Guard:**
   - Custom lightweight linear-time JSON key-uniqueness scanner detects duplicate keys within the same object scope (e.g. `{"amount": 10, "amount": 999}`). On duplicate key → pass payload through unchanged and mark `hasDuplicateKeys: true` (prevents parser-differential attacks).
   - Lossless 64-bit integers: include a narrow declaration file `src/types/json-source.d.ts` typing Node 26's ES2025 3-arg `JSON.parse(text, (key, value, context) => ...)` reviver (zero `@ts-ignore` / `as any`!) — and wrap unsafe integers inside `applyResponseOps` using a private sentinel token `{ __airbagRawInt: string }` replaced back with raw unquoted digits during serialization so `9007199254740993` survives bit-for-bit intact! When emitting `Record<string, unknown>` objects downstream to `DriftDetector`/`PiiTokenizer`/logging, unsafe integers are emitted as strings (never crashing `JSON.stringify` with `BigInt`!).
2. **Constrained Typed Similarity + Margin Check:**
   - Candidate pairs `(removed, added)` are only considered when `removed.type === added.type`.
   - `lexicalScore` combines Jaro-Winkler similarity + token-set overlap with a curated contact/identifier synonym table (`phone`↔`mobile`/`tel`/`cell`, `user`↔`customer`/`buyer`, `id`↔`identifier`/`uuid`, `addr`↔`address`).
   - `formatMatch` bonus (`+0.25`) if both have identical non-`plain` format (e.g., both `e164_phone` or both `email`).
   - Combined score clamped to `[0, 1]`. Must exceed `minScore` (`0.45`).
   - **Ambiguity Margin Check:** If a removed key has ≥ 2 eligible candidates, compute `margin = top1.score - top2.score`. If `margin < 0.15` (e.g., `billing_email` vs `shipping_email` for `email`!), **REFUSE** with `{ status: 'refused', reason: 'ambiguous_margin', margin }`.
3. **Policy Gate Enforcement (exact gate order):**
   - Every semantic drift event (`semantic_magnitude`, `semantic_epoch`, `semantic_error_envelope`, `semantic_enum`) → immediately refused with `reason: 'semantic_drift'`.
   - Every `unwrap` op must pass `checkEnvelopeUnwrapAllowed(policy, endpointKey, envKey)`.
   - Every removed field to be mapped must pass `checkFieldAutoShimAllowed(policy, endpointKey, removed.path)` **first** (so critical fields like `amount` return `'critical_field'` and unlisted fields return `'not_allowlisted'`).
   - **Only after** the target field is allowlisted, run constrained typed similarity + `≥ 0.15` margin check (so `user_phone` → `{ billing_phone, shipping_phone }` deterministically returns `'ambiguous_margin'`).
   - Any `route_rewrite` must be explicitly in `policy.endpoints[endpointKey].known_route_aliases`.
4. **v2-Sample Replay Verification:**
   - Replay compiled `response_ops` against **every** captured v2 sample (NOT historical v1 samples — fixes Red-Team #2!).
   - Verify every baseline required key is present with matching JSON type and no unintended nulling of non-nullable fields.
   - Only if 100% of captured v2 samples pass does `synthesizeShim` return `{ status: 'compiled' }`.
5. **Non-Turing Complexity:** `response_ops` max length capped at 20 ops; no loops, no recursion, no eval, no regex execution over untrusted strings. Runs in strictly O(n) single pass per op.

## Testing Strategy (`tests/shim/ops-dsl.test.ts`)

- All 6 Ops DSL primitives work individually and chained; Zod rejects unknown op names or > 20 ops.
- 64-bit integer `9007199254740993` survives `unwrap` + `rename` bit-for-bit identically (`9007199254740993`, NOT `9007199254740992`).
- Duplicate JSON key payload returns `{ ok: false, reason: 'duplicate_key' }`.
- `user_phone` → `customer_mobile` (both `e164_phone`) compiles cleanly with `unwrap:data` + `rename` + `route_map` and passes replay.
- `billing_email` vs `shipping_email` ambiguous pair is deterministically refused with `reason: 'ambiguous_margin'`.
- Attempting to auto-shim `amount` (in `critical_never_auto_heal`) is refused with `reason: 'critical_field'`.
- Attempting to auto-shim `semantic_magnitude` is refused with `reason: 'semantic_drift'`.
- Performance check: 1,000 invocations of `applyResponseOps` complete in well under 500 ms (< 0.5 ms/req average).

## Boundaries

- **Always:** Validate every DSL rule with Zod before activating.
- **Never:** Execute user/LLM strings as code or apply arithmetic unit conversions (`/100`, `*100`).
