# Spec: `proxy-core` — V1

Module ID: `proxy-core` | Depends on: `policy-and-privacy`, `drift-detector`, `ops-dsl-shim` | Blueprint refs: §04, §05.4, §05.7, §05.8, §07, §08 (#1, #3)

## Objective

Execute an in-process HTTP reverse proxy / middleware that forwards requests to the allowlisted upstream vendor, synchronously runs active **non-LLM Airbag Ops DSL shims** with traceability headers, bypasses shims cleanly for `X-Airbag-Schema-Version: v2` callers (dual-mode routing), refuses unsafe mutation retries (`X-Airbag-No-Retry: true`), and taps JSON responses off-hot-path into the drift detector and shim synthesizer.

## Public Interfaces

```ts
// src/proxy/types.ts
export interface ProxyEvent {
  id: string;
  timestamp: string;
  level: 'INFO' | 'SHIM' | 'WARN' | 'BLOCK' | 'SURGERY' | 'DRAIN';
  stage: 'proxy' | 'tokenizer' | 'detector' | 'policy' | 'shim' | 'escalation' | 'surgery' | 'drain';
  message: string;
  metadata?: Record<string, unknown>;
}

export interface TrafficStats {
  totalRequests: number;
  v1Requests: number;
  v2HeaderRequests: number;
  shimmedRequests: number;
  blockedRequests: number;
  llmCallsInHotPath: 0; // structural invariant — ALWAYS 0!
  lastOverheadMs: number;
  p99OverheadMs: number;
  recentV1Timestamp: string | null;
}

export interface DeadLetterRecord {
  id: string;
  endpointKey: string;
  timestamp: string;
  reason: string;
  originalHash: string;
  sanitizedPayload: Record<string, unknown>;
  idempotencyKeyPresent: boolean;
  noRetryHeaderSent: true;
}

export interface ProxyForwardResult {
  status: number;
  headers: Record<string, string>;
  body: string;
  shimmed: boolean;
  blocked: boolean;
  ruleId: string | null;
  overheadMs: number;
  callerVersion: 'v1' | 'v2';
  driftEvents: DriftEvent[];
  synthesisResult?: SynthesisResult;
}
```

```ts
// src/proxy/proxy.ts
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

export class AirbagProxy {
  constructor(options: AirbagProxyOptions);
  forward(req: {
    method: string;
    path: string;
    headers: Record<string, string | string[] | undefined>;
    body?: string;
  }): Promise<ProxyForwardResult>;
  getActiveRule(endpointKey: string): CompiledShimRule | null;
  getAllRules(): CompiledShimRule[];
  getRetiredRules(): Array<{ rule: CompiledShimRule; retiredAt: string; rollbackUntil: string }>;
  retireRule(endpointKey: string): CompiledShimRule | null; // moves to 14d rollback store (PR #2)
  restoreRule(ruleId: string): boolean;                     // rollback safety net
  getTrafficStats(): TrafficStats;
  getRecentV2Samples(endpointKey: string): Array<Record<string, unknown>>;
  getVerifiedV2Samples(endpointKey: string): Array<Record<string, unknown>>; // ONLY verified structural v2 samples (excludes blocked semantic ghost-bug payloads!)
  getDeadLetters(): DeadLetterRecord[];
  markRulePendingRetirement(endpointKey: string): void;
  clearRouteRewriteForReset?(): void;
  resetTrafficCounters(): void;
  resetAll(): void;
}
```

## Request/Response Pipeline Rules (Exact Order)

1. **SSRF Validation:** Validate `${upstreamBaseUrl}${path}` with `checkUpstreamUrlAllowed` (no redirects: `redirect: 'manual'`). Deny immediately with `403 { error: { code: 'SSRF_BLOCKED', message } }`.
2. **Canonical Policy Key & Caller Capability Detection (Dual-Mode Two-Phase Routing):**
   - Resolve `endpointKey = resolveCanonicalEndpointKey(policy, method, path) ?? "${method.toUpperCase()} ${path}"`.
   - Read header `X-Airbag-Schema-Version` (case-insensitive).
   - If value equals `'v2'`: mark `callerVersion = 'v2'`, increment `v2HeaderRequests`, **bypass response & route shims** completely. If the client sent `/v1/charge` AND an active rule has `route_rewrite` (i.e. upstream actually moved), forward to `route_rewrite.to_path`; if the client sent `/v2/payments/charge` directly, forward straight through unchanged. Return raw v2 response + header `X-Airbag-Caller-Mode: v2-bypass`.
   - Otherwise: mark `callerVersion = 'v1'`, increment `v1Requests`, record `recentV1Timestamp`.
3. **Active Route Rewrite (v1 callers only):**
   - If an active shim rule exists for `endpointKey` with `route_rewrite.to_path`, validate `isRouteAliasAllowed` + SSRF allowlist, then rewrite outgoing path.
4. **Non-Retryable Mutation Forward:**
   - Send upstream request **at most once** — ZERO automatic retries on `POST`/`PUT`/`PATCH`/`DELETE`.
   - Handle `404` with `X-Vendor-New-Path` header:
     - Only if `isRouteAliasAllowed(policy, endpointKey, movedTo)` AND `checkUpstreamUrlAllowed` pass → record `routeMovedTo = movedTo`, fetch the moved route **once** to inspect the v2 schema ONLY when the upstream explicitly returned `404` (meaning the route does not exist and no mutation executed on the old 404 route!).
     - Double-check invariant: if upstream returned `200`/`5xx`/timeout on a mutation, **never** re-send to another path!
5. **Non-JSON / Streaming / Duplicate-Key Bypass:**
   - If `Content-Type` does not include `application/json`, or status is `204`, or body exceeds 2 MB → return unchanged immediately with `X-Airbag-Bypass: non-json`.
6. **Raw-First Drift Inspection, Then Sync Shim Execution (0 LLM calls):**
   - **Order matters:** ALWAYS tokenize headers + raw upstream JSON payload and run `detector.observe(...)` **FIRST** (before applying `unwrap`/`rename`!) so `v2_error_200` (`{ error, code }`) and `v2_semantic` (`amount: 4999`) are NEVER masked by an active `unwrap: 'data'` rule failing with `op_failed`.
   - If ANY `CRITICAL` semantic event fires (`semantic_magnitude`, `semantic_epoch`, `semantic_error_envelope`) OR `synthesisResult.status === 'refused'`:
     - Do **NOT** invent a shim and do **NOT** add to `verifiedV2Samples`.
     - For `kind: mutation`: record `DeadLetterRecord`, inject header `X-Airbag-No-Retry: true`, set `blocked = true`, `await onEscalation(...)` (prevents stale issue list race!), return HTTP `422` with structured `{ error: { code: 'AIRBAG_SEMANTIC_DRIFT_BLOCKED', message, upstream_status: 200, details } }`.
   - Otherwise, if a `structural_drift` / `route_moved` event fired and no matching rule exists yet: run `synthesizeShim(...)` deterministically (0 LLM calls!). On `status: 'compiled'`, atomically activate the rule and push the sanitized payload into `verifiedV2Samples`.
   - For `v1` callers when an active rule exists and payload passes duplicate-key check: apply `applyResponseOps(rawBody, rule.response_ops)`. If `op_failed` occurs on an unexpected flat error payload, fall through gracefully to escalation/raw block rather than crashing.
   - On every shimmed response, inject traceability headers:
     - `X-Airbag-Transform-Id: tr_<hash12>`
     - `X-Airbag-Rule-Version: <rule.version>`
     - `X-Airbag-Rule-Id: <rule.rule_id>`
     - `X-Airbag-Original-Hash: sha256:<originalHash>`
8. **Overhead Measurement:** Measure proxy-side processing time (excluding upstream `fetch` RTT) using `performance.now()`. Maintain rolling window of last 200 samples for `p99OverheadMs`.

## Testing Strategy (`tests/proxy/proxy-core.test.ts`)

- Healthy `v1` request passes through unshimmed; `llmCallsInHotPath === 0`.
- `v2_structural` triggers `route_moved` + `unwrap:data` + `rename customer_mobile->user_phone`, activates shim rule, injects `X-Airbag-Transform-Id` and `X-Airbag-Original-Hash`, and next 100 requests succeed with `0` LLM calls and `p99OverheadMs <= 10`.
- Simultaneous dual-mode test: `v1` caller (no header) gets flat `{ user_phone }` with shim headers; `v2` caller (`X-Airbag-Schema-Version: v2`) gets raw `{ meta, data: { customer_mobile } }` with `X-Airbag-Caller-Mode: v2-bypass`.
- `v2_semantic` (`49.99` → `4999` on HTTP 200) triggers `BLOCK`, creates dead-letter record, returns `X-Airbag-No-Retry: true`, status `422`, and never mutates `amount` or re-sends POST.
- SSRF test: unallowlisted upstream host returns `403 SSRF_BLOCKED`.
- Non-JSON (`text/plain`) bypasses detector and shim untouched.
- `retireRule` moves active shim to rollback store for 14 days; `restoreRule` brings it back cleanly.

## Boundaries

- **Always:** Record `originalHash` (SHA-256) on every shimmed response; set `X-Airbag-No-Retry: true` on blocked mutations.
- **Never:** Call an LLM inside `forward()`, follow HTTP redirects (`redirect: 'manual'`), or retry a mutation after a non-404 response.
