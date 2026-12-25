# Airbag + Surgery — V2 Evolution & Productionization Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` or `superpowers:executing-plans` to implement this plan phase-by-phase. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Transform Airbag + Surgery from a complete, verified local V1.5 build (`27bc2a3`, 103/103 tests passing, 0 audit vulns) into a drop-in, sandbox-isolated, real-repo-proven developer tool ready for 2-week shadow pilots and live GitHub deployment.

**Architecture:** Four strictly incremental, independently shippable phases (A → B → C → D) preserving the core non-negotiable invariants from `CONSTRAINTS.md`: `0` LLM calls in the runtime hot path, default-deny `airbag.policy.yaml`, fail-closed `422` + `X-Airbag-No-Retry: true` on unsafe mutations, Anti-Gaming Gate, and mandatory human merge on PR #1 / PR #2.

**Tech Stack:** Node.js v22+/v26+, TypeScript 5.7+ (`strict: true`), Fastify 5, Zod 4, `@fastify/static` 11, Octokit, React 19, Vite 6, Vitest 3 (`@vitest/coverage-v8`).

**Current Baseline Ref:** `27bc2a3` (`main`) — 19/19 root test files (97 tests) + 6 `demo-checkout` tests = **103/103 passing**, `p50=0.336ms / p99=4.443ms`, `0` known vulnerabilities (verified online at `b6db625`).

## Global Constraints (Unchanged — Inherited from `CONSTRAINTS.md`)

- Zero LLM calls in runtime hot path (`airbag_llm_hot_path_calls_total === 0`).
- Zero `@ts-ignore`, `@ts-expect-error`, `as any`, `as unknown as`, `eval()`, `new Function()`, `.skip`, or empty `catch {}`.
- Never auto-merge PR #1 or PR #2; never request `workflows:write`.
- Never run LLM-patched code with `GITHUB_TOKEN`, `OPENAI_API_KEY`, or `AIRBAG_ADMIN_TOKEN` in `process.env`.
- Every phase ends with `npm run typecheck && npm run test:serial && npm run test:checkout && npm run build && npm run bench`.

## Review Focus (Top 5 Risks V2 Must Guard)

1. **Secret leakage into patched code runner:** Child test subprocess in Phase C must receive a strict allowlisted `env` (`PATH`, `HOME`, `TMPDIR`, `NODE_ENV` only) — zero tokens/secrets inherited from parent `process.env`.
2. **Flapping upstream canary oscillation:** Real 50/50 rolling deploys must NOT thrash shims on single stray responses — `minDriftOccurrences` quorum must require N consecutive matching signatures before compiling.
3. **Cold baseline loss on restart:** Persisting rules without persisted `DriftDetector` cohorts & stratum stats breaks semantic detection after restart until 50 fresh samples arrive.
4. **SSRF via outbound alert webhook:** `ALERT_WEBHOOK_URL` / `SLACK_WEBHOOK_URL` must pass strict HTTPS scheme + private-IP SSRF checks (no internal network callbacks!).
5. **CLI `airbag proxy` open relay:** Standalone CLI proxy must require an explicit `--upstream` pinned inside `airbag.policy.yaml`'s `upstream_allowlist` and bind to `127.0.0.1` by default.

---

## Phase A — Repo Hygiene, Full Baseline Persistence & Canary Quorum

**Why first:** Smallest, lowest-risk slice; immediately removes cold-restart blind spots and protects real traffic from 1-off canary noise.

### Task A1: Untrack Accidental Workspace Artifact
- **Files:** Modify `.gitignore`; untrack `Airbag-Surgery-Complete-Conversation-Log.docx` (`git rm --cached`).
- [ ] **Step 1:** Add `*.docx` to `.gitignore` and run `git rm --cached Airbag-Surgery-Complete-Conversation-Log.docx`.
- [ ] **Step 2:** Verify `git status --short` shows only `.gitignore` + deletion, and the file remains intact on disk.
- [ ] **Step 3:** Commit `chore: ignore workspace .docx files`.

### Task A2: Persist `DriftDetector` Cohorts & Stratum Stats Across Restarts
- **Files:** Modify `src/drift/detector.ts`, `src/persistence/store.ts`, `src/server/index.ts`; Test `tests/e2e/v2-phase-a.test.ts`.
- **Interfaces:**
  - Produces on `DriftDetector`:
    - `exportState(): { baselines: SchemaCohort[]; numericStats: Array<{ key: string; values: number[]; nonIntegerCount: number }>; epochBaselines: Array<{ endpoint: string; entries: Array<[string, EpochUnit]> }>; enumBaselines: Array<{ endpoint: string; entries: Array<[string, string[]]> }> }`
    - `hydrateState(state): void`
  - Consumed by `StatePersistenceStore` (bump optional `detectorState?` field keeping `version: 1` backward-compatible!).
- [ ] **Step 1 (TDD):** Write failing test verifying a restarted server detects a `100×` USD jump (`49.99 → 4999`) **immediately on request #1 after restart** using persisted stratum stats (without re-seeding!).
- [ ] **Step 2:** Run focused test (FAIL: `exportState` missing).
- [ ] **Step 3:** Implement `exportState()` / `hydrateState()` and wire into `persistNow()` + startup hydration.
- [ ] **Step 4:** Re-run focused test (PASS) and commit `feat(persistence): persist DriftDetector baseline cohorts and stratum stats`.

### Task A3: Add `minDriftOccurrences` Quorum Damping
- **Files:** Modify `src/proxy/proxy.ts`, `src/policy/types.ts`, `src/policy/loader.ts`; Test `tests/e2e/v2-phase-a.test.ts`.
- **Interfaces:**
  - Adds optional `min_drift_occurrences?: number` (default `1` to preserve existing behavior; `>= 1` integer) in `airbag.policy.yaml` endpoint schema.
  - `AirbagProxy` tracks `driftSignatureCounts: Map<string, number>`; compiles shim only when count `>= min_drift_occurrences`.
- [ ] **Step 1 (TDD):** Write failing test with `min_drift_occurrences: 3` — requests 1 & 2 log `WARN` (`quorum 1/3`, `2/3`) without activating shim; request 3 compiles & activates shim!
- [ ] **Step 2:** Run test (FAIL) → implement cleanly → run test (PASS).
- [ ] **Step 3:** Commit `feat(proxy): add min_drift_occurrences quorum damping against canary flapping`.

---

## Phase B — Standalone `airbag proxy` CLI, Shadow Pilot Report & Alert Webhooks

**Why second:** Unlocks real **2-week shadow pilots** on *any* external API without running the demo fixture or editing consumer code.

### Task B1: Standalone `airbag proxy` CLI Subcommand
- **Files:** Modify `src/cli.ts`; Create `src/cli/proxy-cmd.ts`; Test `tests/e2e/v2-phase-b.test.ts`.
- **Contract:** `npm run cli -- proxy --policy <file> --upstream <origin> [--port 8080] [--host 127.0.0.1] [--shadow]`
  - Refuses `--upstream` not present in `policy.upstream_allowlist`.
  - Prints live startup summary + `/_airbag/health`, `/_airbag/metrics`, and `/_airbag/shadow-report`.
- [ ] **Step 1 (TDD):** Test CLI argument parser + rejection of unallowlisted `--upstream` + live proxy round-trip against ephemeral mock server.
- [ ] **Step 2:** Implement `src/cli/proxy-cmd.ts` and register in `src/cli.ts`.
- [ ] **Step 3:** Verify tests pass & commit `feat(cli): add standalone airbag proxy command`.

### Task B2: Shadow Pilot Report Endpoint (`GET /api/shadow/report`)
- **Files:** Modify `src/proxy/proxy.ts`, `src/server/index.ts`; Test `tests/e2e/v2-phase-b.test.ts`.
- **Contract:** Returns `{ generatedAt, mode, totalObserved, wouldShimCount, wouldBlockCount, topDriftedEndpoints, proposedRules, blockedSignatures, markdownSummary }` — supports `?format=markdown`.
- [ ] **Step 1 (TDD):** Send structural + semantic traffic in `shadow` mode; assert JSON & Markdown reports accurately count `wouldShimCount`, `wouldBlockCount`, and list proposed rules.
- [ ] **Step 2:** Implement ring-bounded shadow summary tracking (cap 200 entries) + route handler.
- [ ] **Step 3:** Verify tests pass & commit `feat(observability): add shadow pilot JSON and Markdown report endpoint`.

### Task B3: Outbound Slack / Generic Alert Webhook Notifier
- **Files:** Create `src/escalation/webhook-notifier.ts`; Modify `src/escalation/bot.ts`, `.env.example`; Test `tests/e2e/v2-phase-b.test.ts`.
- **Security rule:** Validate `ALERT_WEBHOOK_URL` strictly via `https:` (or explicit allowlisted loopback in tests) + SSRF private-IP check; `AbortSignal.timeout(5000)`; escape payload text.
- [ ] **Step 1 (TDD):** Test webhook notification fires once on new Issue (NOT on deduplicated repeats!), blocks `http://169.254.169.254/...` SSRF webhook URL, and gracefully swallows network timeouts without crashing escalation.
- [ ] **Step 2:** Implement `webhook-notifier.ts` and wire optional `webhookUrl` into `EscalationBot`.
- [ ] **Step 3:** Verify tests pass & commit `feat(escalation): add SSRF-safe Slack and alert webhook notifier`.

---

## Phase C — Secret-Isolated Surgery Sandbox, Generic Repo Adapter & Live GitHub E2E

**Why third:** Eliminates the last true production-security gap (in-process `import()` of patched code inside the server holding tokens) and proves real GitHub PR automation.

### Task C1: Secret-Stripped Child Subprocess Sandbox Runner
- **Files:** Create `src/surgery/sandbox-runner.ts`; Modify `src/surgery/engine.ts`; Test `tests/e2e/v2-phase-c.test.ts`.
- **Security Contract:**
  - `buildSanitizedChildEnv(sourceEnv)`: allowlist ONLY `PATH`, `PATHEXT`, `SYSTEMROOT`, `HOME`, `USERPROFILE`, `TMPDIR`, `TEMP`, `TMP`, `NODE_ENV` — guarantees `GITHUB_TOKEN`, `OPENAI_API_KEY`, `AIRBAG_ADMIN_TOKEN` are **never** visible inside executed checkout code!
  - Execute contract verification via `execFileSync(process.execPath, [runnerScript, ...], { env, timeout: 15000 })` — zero in-process `import()`!
- [ ] **Step 1 (TDD):** Test asserts `GITHUB_TOKEN` / `OPENAI_API_KEY` are `undefined` inside the child runner AND verifies `SurgeryEngine` PR #1 still passes contract replay cleanly.
- [ ] **Step 2:** Implement `sandbox-runner.ts` and replace in-process `import()` in `engine.ts`.
- [ ] **Step 3:** Verify tests pass & commit `fix(surgery): isolate v2 contract replay in secret-stripped child subprocess`.

### Task C2: Generic Consumer Repo `testCommand` Support
- **Files:** Modify `src/surgery/engine.ts`; Test `tests/e2e/v2-phase-c.test.ts`.
- Adds optional `contractVerifyArgs?: string[]` (array-only `execFileSync` args — zero shell interpolation!) so non-`demo-checkout` TypeScript repos can supply their own verification script.
- [ ] **Step 1 (TDD):** Verify `execFileSync` argument-array runner rejects shell metacharacters and executes a custom verification script cleanly in a temp dir.
- [ ] **Step 2:** Implement & verify; commit `feat(surgery): support arbitrary consumer repo verification scripts`.

### Task C3: Live GitHub Demo Repo E2E Harness (`scripts/verify-github-e2e.ts`)
- **Files:** Create `scripts/verify-github-e2e.ts`; Update `README.md`.
- **Contract:** Requires `GITHUB_TOKEN`, `GITHUB_OWNER`, `GITHUB_REPO` (refuses to run against main/production repos without `--confirm-demo-repo` flag!). Opens a real Issue (dedup check), PR #1, drain PR #2, prints clickable URLs, and leaves zero auto-merges.
- [ ] **Step 1:** Implement script with safety confirmation flag & clean error messages.
- [ ] **Step 2:** Run `npm run typecheck` and dry-run `--help` check (full live run executes once user provides a throwaway GitHub demo repo + fine-grained PAT).
- [ ] **Step 3:** Commit `feat(scripts): add live GitHub E2E verification script`.

---

## Phase D — Deep Nested Drift, Container Packaging & MCP Wedge PoC

**Why last:** Expands market surface (deep ERP payloads, 1-command Docker sidecar, and AI-agent MCP tool drift wedge) once core reliability and isolation are rock solid.

### Task D1: Recursive Nested Leaf Flattening (Depth ≤ 2) in `DriftDetector`
- **Files:** Modify `src/drift/detector.ts`; Test `tests/e2e/v2-phase-d.test.ts`.
- Flattens plain object children up to depth 2 (`buyer.contact.mobile`) inside `extractLeaves` (keeping flat keys identical and never descending into arrays).
- [ ] **Step 1 (TDD):** Prove `{ buyer: { mobile: '+1-555-0198' } }` vs baseline `{ customer: { phone: '+1-555-0198' } }` emits `structural_drift` with `customer.phone → buyer.mobile` and compiles a working `move_path` shim end-to-end through `AirbagProxy`!
- [ ] **Step 2:** Implement carefully without regressing existing flat-schema cohorts; verify ALL 103+ existing tests remain green!
- [ ] **Step 3:** Commit `feat(drift): support depth-2 nested object diffing and end-to-end move_path healing`.

### Task D2: Multi-Stage Non-Root `Dockerfile` & `docker-compose.yml`
- **Files:** Create `Dockerfile`, `.dockerignore`, `docker-compose.yml`.
- Multi-stage `node:22-slim` build, runs as non-root `node` user, exposes `3100`, mounts `/app/.airbag-state` volume, read-only rootfs compatible (`--read-only` + `tmpfs: /tmp`).
- [ ] **Step 1:** Write clean `Dockerfile`, `.dockerignore`, and `docker-compose.yml` with healthcheck hitting `http://127.0.0.1:3100/api/health`.
- [ ] **Step 2:** Validate syntax / static security checklist (no secrets baked in, non-root `USER node`, pinned base tag). *(Note: Docker build runs in CI/host where Docker is installed.)*
- [ ] **Step 3:** Commit `chore(deploy): add non-root multi-stage Dockerfile and docker-compose.yml`.

### Task D3: MCP Tool-Drift Guard PoC (`src/sdk/mcp-drift-guard.ts`)
- **Files:** Create `src/sdk/mcp-drift-guard.ts`; Test `tests/e2e/v2-phase-d.test.ts`.
- Addresses Blueprint §02 #4 ("Silent Tool-Schema Drift in AI Agents"): wraps an MCP tool handler call, catches when upstream silently ignores renamed args (e.g. `query → search_query`) and returns sudden empty `{}` / `[]` results, returning a structured `ToolDriftAlert` instead of letting an LLM hallucinate a "confident lie".
- [ ] **Step 1 (TDD):** Test baseline healthy search results (`{ items: [...] }`) → sudden empty `{}` after schema arg rename triggers `MCP_SILENT_EMPTY_DRIFT` alert while legitimately empty baseline does not false-alarm!
- [ ] **Step 2:** Implement minimal `McpDriftGuard` (~80 LOC) with zero external deps.
- [ ] **Step 3:** Commit `feat(sdk): add McpDriftGuard PoC for silent AI tool-schema drift`.

---

## Verification Checkpoints

- **Checkpoint A (after Phase A):** Restart server preserves learned `100×` detection immediately; quorum `3` blocks premature shim on 1-off canary; `.docx` untracked cleanly.
- **Checkpoint B (after Phase B):** `npm run cli -- proxy` proxies an arbitrary allowlisted upstream in `--shadow` mode and outputs a Markdown pilot report; SSRF-safe webhook alert fires once per distinct Issue.
- **Checkpoint C (after Phase C):** `GITHUB_TOKEN`/`OPENAI_API_KEY` confirmed absent inside Surgery contract verification subprocess; `npm run typecheck && npm run test:serial && npm run test:checkout && npm run build && npm run bench` all exit `0`.
- **Checkpoint D (final V2):** Deep nested `move_path` works end-to-end through `AirbagProxy`; `McpDriftGuard` catches silent empty `{}` drift; `Dockerfile` ready; full updated QA report committed.

## Out of Scope (Deferred to V3 — Production Enterprise SaaS)

- Go/Rust sidecar binary rewrite (Node 26 already hits `p99 = 1.76–4.44 ms` locally — revisit only past 10k+ RPS).
- Ephemeral gVisor/Firecracker microVM orchestration (cloud-infra scope).
- Multi-tenant Postgres/Redis control plane with SSO/RBAC & OTel distributed tracing.
- GraphQL & gRPC/Protobuf runtime shims.
