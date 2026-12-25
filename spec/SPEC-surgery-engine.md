# Spec: `surgery-engine` — V1

Module ID: `surgery-engine` | Depends on: `policy-and-privacy`, `ops-dsl-shim`, `escalation-bot` | Blueprint refs: §04, §05.5, §05.6, §06.2, §07, §08 (#1, #8), §09, §10 (T6–T8)

## Objective

Implement the offline, compiler-verified **Surgery** pipeline with **Two-Phase Shim Retirement**:
1. **PR #1 (Migration):** Update consumer types from verified v2 contract → run real `tsc --noEmit` to locate every broken cross-file call site → apply structured JSON replacement patches (deterministic engine + optional OpenAI adapter) inside an isolated `git worktree` → pass the deterministic **Anti-Gaming Gate** → verify against sanitized v2 fixtures → keep the Airbag shim dual-mode by adding `X-Airbag-Schema-Version: v2` → open PR #1 (real GitHub PR via Octokit or local preview).
2. **Drain Gate → PR #2 (Shim Deletion):** Track live `v1` vs `v2` traffic via capability header telemetry; once `0% v1` traffic persists across the drain window (or fast-forwarded in the demo), open PR #2 that cleanly deletes the temporary shim configuration while keeping a 14-day rollback snapshot.

## Public Interfaces

```ts
// src/surgery/anti-gaming.ts
export interface AntiGamingViolation {
  rule:
    | 'ts_suppression'        // @ts-ignore, @ts-expect-error
    | 'any_escape'            // "as any", "as unknown as"
    | 'eslint_disable'        // eslint-disable
    | 'python_suppression'    // # type: ignore, # noqa
    | 'empty_catch'           // catch {} or catch (e) {}
    | 'test_skip'             // .skip(, .only(, xit(, xdescribe(
    | 'unapproved_test_edit'  // any diff inside tests/ or __tests__/
    | 'assertion_drop';       // fewer expect( calls than baseline
  file: string;
  line: number;
  snippet: string;
}

export interface AntiGamingReport {
  passed: boolean;
  violations: AntiGamingViolation[];
  checkedFiles: string[];
  baselineAssertions: number;
  candidateAssertions: number;
}

export function checkDiffAntiGaming(input: {
  unifiedDiff: string;
  baselineAssertionCount?: number;
  candidateAssertionCount?: number;
  allowTestEdits?: boolean; // default FALSE
}): AntiGamingReport;
```

```ts
// src/surgery/patcher.ts
export interface StructuredFileEdit {
  file: string;          // relative to demo-checkout/
  symbol: string;
  startAnchor: string;   // exact unique substring to replace
  replacement: string;   // new code (no unified diff hunk counting!)
  rationale: string;
}

export interface PatchProposal {
  edits: StructuredFileEdit[];
  source: 'deterministic' | 'openai';
  untypedBoundariesFlagged: string[]; // explicit list of dynamic sinks tsc cannot see
}
```

```ts
// src/surgery/engine.ts
export interface PullRequestRecord {
  prId: string;
  phase: 'pr1_migrate' | 'pr2_delete_shim';
  number: number;
  title: string;
  branch: string;
  baseBranch: string;
  url: string;
  mode: 'github' | 'local';
  status: 'open' | 'merged' | 'rejected';
  bodyMarkdown: string;
  diff: string;
  filesChanged: string[];
  checks: {
    typecheckPassed: boolean;
    typecheckOutput: string;
    antiGamingPassed: boolean;
    antiGamingReport: AntiGamingReport;
    v2ContractPassed: boolean;
    v2ContractOutput: string;
    retriesUsed: number;
  };
  createdAt: string;
  rollbackUntil?: string;
}

export interface SurgeryEngineOptions {
  repoRoot: string;
  checkoutDir?: string;          // default "demo-checkout"
  worktreesRoot?: string;        // default ".airbag-worktrees"
  shimRuleStorePath?: string;    // default "shims" (tracked in git, NOT .airbag-state/, so PR #2 produces a genuine git deletion diff!)
  openai?: { apiKey: string; model: string };
  github?: { token: string; owner: string; repo: string; baseBranch?: string };
  onEvent?: (event: ProxyEvent) => void;
}

export class SurgeryEngine {
  constructor(options: SurgeryEngineOptions);
  runPr1Migration(input: {
    rule: CompiledShimRule;
    v2Sample: Record<string, unknown>;
    simulateFailureFirst?: boolean; // optional test hook for self-healing retry proof
  }): Promise<PullRequestRecord>;
  simulateDrainCheck(input: {
    rule: CompiledShimRule;
    v1RequestsSincePr1: number;
    v2RequestsSincePr1: number;
    drainDaysElapsed: number;
    requiredDrainDays?: number; // default 14
  }): { eligibleForPr2: boolean; v1Percent: number; v2Percent: number; reason: string };
  runPr2DeleteShim(input: {
    rule: CompiledShimRule;
    pr1: PullRequestRecord;
    drainDaysElapsed?: number;
  }): Promise<PullRequestRecord>;
  listPullRequests(): PullRequestRecord[];
  reset(): void;
}
```

## Exact Surgery Pipeline Steps (PR #1)

1. **Snapshot Baseline & Create Isolated Worktree:**
   - Ensure repo has a git commit; create a clean detached/branch worktree under `.airbag-worktrees/surgery-<id>` (never mutates user's working tree directly!).
   - Destructive cleanup invariant (`security-and-hardening`): before removing a worktree, verify resolved path (after `fs.realpathSync`) is strictly inside `.airbag-worktrees/` and ≥ 1 level below it.
2. **Stage 1 · Compiler Impact Locator (PRIMARY):**
   - Update `demo-checkout/src/types.ts` `ChargeResponse` interface to reflect the verified v2 contract (envelope `data` + `customer_mobile` or unwrapped DTO + `ChargeApiV2Envelope`).
   - Run real `tsc -p <worktree>/demo-checkout/tsconfig.json --noEmit`.
   - Parse compiler diagnostics into exact `{ file, line, col, code, message }` call sites across `payment-client.ts`, `checkout-service.ts`, and `sms-notifier.ts`!
3. **Stage 2 · Untyped Boundary Scan (FALLBACK):**
   - Scan `demo-checkout/src/` for `any`, `Record<string, unknown>`, dynamic bracket indexing (`obj[key]`), and template strings touching the renamed key (`user_phone`). Record any hits in `untypedBoundariesFlagged` inside the PR description.
4. **Stage 3 · Structured JSON Patch Synthesis:**
   - If `openai` key is set: send ONLY `stripValuesForLlm` shape + `tsc` diagnostics + minimal affected function slices (zero secrets, zero raw error prose!) asking for strict Zod-validated `{ edits: StructuredFileEdit[] }`. Validate every edit target stays strictly inside `demo-checkout/src/` (path traversal check!).
   - If no `openai` key (or API unavailable): run deterministic AST/anchor patch generator producing exact minimal `StructuredFileEdit[]` for:
     - `demo-checkout/src/types.ts` (v2 envelope + `customer_mobile`)
     - `demo-checkout/src/payment-client.ts` (path `/v2/payments/charge`, header `'X-Airbag-Schema-Version': 'v2'`, unwrap `payload.data`)
     - `demo-checkout/src/checkout-service.ts` (`charge.user_phone` → `charge.customer_mobile`)
     - `demo-checkout/src/sms-notifier.ts` (`charge.user_phone` → `charge.customer_mobile`)
5. **Stage 4 · Anti-Gaming Gate:**
   - Run `git diff` inside the worktree and pass to `checkDiffAntiGaming`.
   - Reject ANY patch introducing `as any`, `as unknown as`, `@ts-ignore`, `@ts-expect-error`, `eslint-disable`, empty `catch {}`, `.skip`/`.only`/`xit`, reduced assertion counts, or ANY edit under `tests/`.
   - Retry up to 2 times feeding violation/stderr details back into synthesis; fail closed if still violating.
6. **Stage 5 · Compiler + Contract Verification:**
   - Re-run real `tsc -p <worktree>/demo-checkout/tsconfig.json --noEmit` (must exit `0`).
   - Run migrated `demo-checkout` functions via `tsx`/dynamic import against sanitized captured v2 fixture payload (proves `chargeCustomer` sends `X-Airbag-Schema-Version: v2`, hits `/v2/payments/charge`, unwraps `data`, and `processCheckout` returns `phone: "+1-555-0198"`).
7. **Stage 6 · PR #1 Creation (Dual-Mode Kept Active):**
   - Produce full unified git diff, check badges, untyped sink checklist, and explicit note: *"Human review required: update stale v1 mock fixtures in `tests/checkout.test.ts` separately; Airbag shim stays dual-mode until PR #2 drain completes."*
   - Note: if no git repo is initialized yet, `SurgeryEngine` uses a clean temp copy fallback and reports `mode: 'local'` — when git IS initialized (during our build step!), it uses real `git worktree add` + `git diff`.
   - Optional Octokit branch/commit/PR creation when `GITHUB_TOKEN` + `GITHUB_OWNER` + `GITHUB_REPO` are configured (never auto-merges!).

## Exact Drain Reaper & PR #2 Steps

- `simulateDrainCheck` returns `eligibleForPr2: true` ONLY when `v1RequestsSincePr1 === 0` AND `drainDaysElapsed >= requiredDrainDays` (default `14`).
- `runPr2DeleteShim` generates a clean real `git diff` removing the tracked shim manifest (`shims/<rule_id>.yaml`), records `rollbackUntil = now + 14 days`, leaves the active caller code untouched, and emits PR #2 titled `chore(airbag): retire temporary shim <rule_id> after 14d zero-v1 drain`. PR #2 is opened as `status: 'open'` (never auto-merged!). On `proxy-core`, the rule transitions to `pending_retirement` until the user explicitly triggers "Simulate PR #2 Merge" (which calls `proxy.retireRule(...)`).

## Testing Strategy (`tests/surgery/anti-gaming.test.ts` & `tests/surgery/surgery-engine.test.ts`)

- Anti-Gaming Gate deterministically rejects diffs containing: `@ts-ignore`, `@ts-expect-error`, `as any`, `as unknown as`, `eslint-disable`, `# type: ignore`, empty `catch {}`, `it.skip(...)`, any edit in `tests/checkout.test.ts`, and reduced assertion counts.
- Anti-Gaming Gate passes a clean migration diff adding `X-Airbag-Schema-Version: v2` and changing `user_phone` → `customer_mobile`.
- `SurgeryEngine.runPr1Migration` runs real `tsc --noEmit` on the migrated `demo-checkout/`, locates all cross-file errors, passes Anti-Gaming Gate, verifies against sanitized v2 fixture, and produces a valid PR #1 diff containing `'X-Airbag-Schema-Version': 'v2'`.
- `simulateDrainCheck` returns `eligibleForPr2: false` when `v1RequestsSincePr1 > 0` or `drainDaysElapsed < 14`; returns `true` when `v1 === 0 && drainDaysElapsed >= 14`.
- `runPr2DeleteShim` produces PR #2 diff removing the shim file with a valid `rollbackUntil` timestamp 14 days ahead.

## Boundaries

- **Always:** Validate `StructuredFileEdit.file` stays strictly inside `demo-checkout/src/`; validate worktree cleanup path stays inside `.airbag-worktrees/`.
- **Never:** Auto-merge PR #1 or PR #2, modify `tests/` automatically, or modify `.github/workflows/`.
