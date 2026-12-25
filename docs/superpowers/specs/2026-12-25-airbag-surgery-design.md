# Airbag + Surgery — Full Project Design Doc (V1)

Date: 2026-12-25
Status: Draft — pending builder check & human approval before implementation
Source Blueprint: `Airbag + Surgery — Technical & Research Blueprint.pdf` + `Airbag + Surgery — Demo Video.mp4`
Module Index: [`spec/capability-map.md`](../../../spec/capability-map.md)
Quality Contract: [`CONSTRAINTS.md`](../../../CONSTRAINTS.md)

## Intent & The Why

External partner APIs, webhooks, and internal microservices frequently ship unannounced breaking changes (renamed keys, wrapper envelopes, moved routes) and HTTP-200 semantic "ghost bugs" (dollars → cents, Unix seconds → milliseconds, error objects wrapped in `200 OK`) — often with no OpenAPI spec at all. Existing tools split the problem across silos: spec differs only warn after change, gateways force manual permanent glue code, and AI coding agents open risky migration PRs that cannot safely cut over during live drift.

**Airbag + Surgery** closes the entire loop safely on a single laptop (zero Docker required for V1 MVP):
1. **Airbag (Runtime Data Plane):** absorbs allowlisted structural drift instantaneously using a deterministic, non-Turing 6-op DSL shim (`0` LLM calls per request).
2. **Semantic Value Guard:** catches HTTP-200 ghost bugs (currency-stratified 100× jumps, epoch jumps, truthy error envelopes) and refuses to guess — returning `X-Airbag-No-Retry: true` on mutations and opening a deduplicated Issue.
3. **Surgery (Two-Phase Compiler-Verified Migration):** locates cross-file breakage via real `tsc --noEmit`, applies structured JSON edits inside an isolated `git worktree`, enforces a deterministic Anti-Gaming Gate, opens **PR #1** keeping the shim dual-mode via `X-Airbag-Schema-Version: v2`, and opens **PR #2** to delete the temporary shim only after `0% v1` traffic drains.

## Goals, Non-Goals, and Anti-Goals

### Goals (V1 — Buildable & Provable Locally Today)
- End-to-end 3-act vertical slice runnable locally via `npm start` on Node 26 with zero Docker and zero mandatory API keys.
- Real runtime components (not simulated animations): real HTTP proxy forwarding to a real mock Partner Pay API, real cohort/semantic detection, real `tsc --noEmit` diagnostics against `demo-checkout/`, real `git worktree` isolation, real Anti-Gaming diff scanner, real SSE event stream.
- Optional real external adapters: `OPENAI_API_KEY` for offline Surgery patch proposals (bounded to tokenized shapes + diagnostics) and `GITHUB_TOKEN`/`GITHUB_OWNER`/`GITHUB_REPO` for real GitHub Issues, PR #1, and PR #2 (least-privilege scopes only; clean local fallback when unset).
- Live dark-mode control-plane UI faithfully matching the 75-second demo choreography (Checkout App, Live SSE Control Plane, Vendor Chaos Switch, Proof Checklist, and Two-Phase Surgery view).

### Non-Goals (Deferred to V2)
- Multi-language consumer SDKs (Python/Go/Java/Ruby) — prove TypeScript first.
- Automatic numeric unit conversion (`/100`, `*100`) or state-enum mapping — always requires human sign-off.
- Hosted multi-tenant SaaS proxy (PCI-DSS L1, mTLS, xDS rule push, KMS per-tenant tokenization).
- Ephemeral gVisor/Firecracker microVMs (production requirement; V1 MVP runs in local `git worktree` strictly on synthetic repo).
- GraphQL, gRPC/Protobuf, OpenTelemetry/eBPF zero-config capture, cross-repo mobile client drain.
- Automatic webhook HMAC re-signing (production uses in-process post-HMAC hook).

### Anti-Goals (Failure Even If It "Works")
- Any LLM call executing in the runtime request hot path.
- Auto-healing financial/auth/state fields (`amount`, `price`, `currency`, `status`, `tenant_id`, `role`) or unlisted fields.
- Auto-retrying a mutating `POST` after a non-404 response (risks double-charges).
- Silently rewriting `demo-checkout/tests/` or injecting `as any` / `@ts-ignore` / empty `catch {}` / `.skip` to turn checks green.
- Auto-merging PR #1 or PR #2 to `main`, or requesting `workflows:write` GitHub permissions.
- Logging raw `Authorization`/`Cookie` headers, PANs, or passing untrusted error prose into an LLM prompt.

## Constraints

All numeric thresholds, floor rules, and time budgets are defined in [`CONSTRAINTS.md`](../../../CONSTRAINTS.md). Key platform constraints discovered in this workspace:
- `node v26.13.0`, `npm 11.20.0`, `git 2.53.0.windows.2` (Windows PowerShell environment).
- No Docker and no `oasdiff` on PATH (neither required by this architecture).
- No `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, or `GITHUB_TOKEN` configured in env — must operate cleanly offline with optional adapters activated purely by env vars.
- Existing workspace files (`Airbag + Surgery — Demo Video.mp4`, both `.pdf` blueprints) remain untouched and ignored by git.
- Config skeleton created prior to the pause request (`package.json`, `tsconfig.json`, `vite.config.ts`, `vitest.config.ts`, `airbag.policy.yaml`, `.gitignore`, `.env.example`) is already aligned with this design and needs no replacement (only `npm install` + `git init` when build is approved).

## Approaches Considered

| Approach | Description | Trade-offs | Decision |
|---|---|---|---|
| **A. Monolithic Single-File Demo Script** | One Fastify server holding simulated drift responses and pre-canned PR diffs | Fast to write, but fails authenticity — judges/tests cannot see real `tsc`, real `git worktree`, real Ops DSL execution, or real Anti-Gaming rejection | **Rejected** — contradicts engineering credibility and blueprint proof criteria |
| **B. Full Production Multi-Language Stack** | Go/Rust sidecar + Docker Firecracker + Python/TS Tree-sitter + Prisma DB + Prometheus | Matches final SaaS end-state, but requires Docker/Go/Rust toolchain not installed locally and drastically expands 48h build risk | **Rejected** — explicitly ruled out by Blueprint §09 |
| **C. Modular TypeScript Vertical Slice (9 Acyclic Modules)** | Real local Fastify/undici proxy + non-Turing Ops DSL + cohort/semantic detector + standalone `demo-checkout/` + real `tsc`/`git worktree`/Anti-Gaming Surgery + React 19/Vite SSE console, with optional OpenAI & Octokit adapters | Zero Docker needed, runs cleanly on local Node 26 + Git 2.53, every module independently unit-tested, real end-to-end proof in ~10s, cleanly extensible to Go/Rust/Firecracker in V2 | **Selected** |

## Parts of the How Locked In (Decisions Made)

1. **9-Module Acyclic Architecture:** Strictly follows [`spec/capability-map.md`](../../../spec/capability-map.md) across 6 build waves.
2. **HTTP 422 (not 502/503) for Blocked Mutations:** Standard HTTP retry libraries and queues treat `502`/`503`/`429` as retryable. Returning `422` + header `X-Airbag-No-Retry: true` prevents double-charge retry storms.
3. **Seeded Baseline (N = 50 USD + N = 50 JPY) at Demo Startup:** Satisfies the blueprint's `N ≥ 50` per-stratum semantic sample floor legitimately from the very first interactive click — no rigged demo shortcut needed.
4. **Separate `demo-checkout/tests/` Protection:** Surgery verifies PR #1 using real `tsc --noEmit` + Anti-Gaming Gate (blocking edits inside `tests/`) + a sanitized v2 contract replay harness, and explicitly flags stale v1 mock fixtures for human review in PR #1's body.
5. **Dual-Mode 404 Route-Move Inspection:** When `POST /v1/charge` receives `404` with `X-Vendor-New-Path` matching an allowlisted alias (`known_route_aliases`), the proxy knows the mutation did NOT execute on the 404 route, so inspecting/forwarding once to the allowlisted alias is safe. Non-404 responses on mutations NEVER retry or re-send.
6. **Lossless 64-bit JSON Preservation:** Leverages Node 26's native `JSON.parse` reviver `context.source` typed cleanly via `src/types/json-source.d.ts` (zero `@ts-ignore` / `as any`) + raw-int sentinel serialization so 64-bit IDs (`9007199254740993`) survive shim transforms intact; unsafe integers are stringified when emitted to `DriftDetector`/`PiiTokenizer`/logs. Paired with a linear-time duplicate-key scanner.
7. **Styling Approach (Builder Call):** Clean custom CSS design tokens in `web/src/styles.css` matching the exact dark-mode palette from `Airbag + Surgery — Demo Video.mp4` (no Tailwind v3/v4 plugin churn, zero extra build dependencies, crisp 1080p readability).
8. **Optional OpenAI Adapter (Builder Call):** Raw `fetch` to OpenAI Chat Completions JSON-mode endpoint when `OPENAI_API_KEY` is set — avoids adding an SDK dependency, strictly sends `stripValuesForLlm` + `tsc` diagnostics + bounded slices, validates output with Zod.
9. **Tracked Shim Manifests vs Ephemeral State (Builder Call):** Repo-tracked shim manifests live under `shims/<rule_id>.yaml` (NOT gitignored `.airbag-state/`!) so PR #1 commits and PR #2 genuinely deletes a real YAML shim file via `git diff`. `.airbag-state/` holds ephemeral local state only.
10. **Builder-Check Reconciliations (All 11 Resolved):** Incorporated canonical endpoint resolution (`resolveCanonicalEndpointKey`), `'integer'`→`'number'` cohort folding, raw-before-shim drift inspection ordering, `v2_ambiguous` using sibling `e164_phone` keys (`billing_phone`/`shipping_phone`), `ledger_seq` tokenizer exemption, async `onEscalation`, post-unwrap `DriftEvent` paths, `getVerifiedV2Samples()` isolation, explicit human-triggered PR #2 merge simulation, and `vendor-fixture` serving `v2_error_200`/`v2_ambiguous` on both paths.

## What's Left to the Builder

- Exact Jaro-Winkler helper implementation details (standard ~35-line pure TS implementation, zero extra deps).
- Exact copy/layout spacing, responsive breakpoints, and subtle animations in `web/src/`.
- Exact synthetic charge ID sequencing (`ch_1001`, `ch_1002`, ...).
- Exact formatting of Markdown tables inside generated GitHub Issues and PR #1 / PR #2 descriptions (provided HTML/mention escaping invariant is upheld).

## Open Questions for Human Review

1. **Git initialization:** Should we initialize a local git repo (`git init` + initial commit of the workspace code, ignoring `.pdf`/`.mp4`) during build so `SurgeryEngine` uses real `git worktree` commands? *(Recommended: Yes — gives real git diffs and worktree isolation.)*
2. **Optional external keys:** Do you plan to supply `OPENAI_API_KEY` or `GITHUB_TOKEN`/`GITHUB_OWNER`/`GITHUB_REPO` during testing, or run strictly in offline deterministic/local-preview mode first? *(Both paths are fully designed and supported.)*
3. **Config baseline:** Are the already-scaffolded config files (`package.json`, `tsconfig.json`, `vite.config.ts`, `vitest.config.ts`, `airbag.policy.yaml`, `.gitignore`, `.env.example`) approved as-is?
