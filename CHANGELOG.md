# Changelog

## Unreleased — Deep Nesting, Array-of-Objects & Drift Contract Exports
- Extended `DriftDetector` to configurable `maxLeafDepth` (default `6`) and array-of-objects element sampling (`items[].pricing.unit_amount`) for real Stripe/Shopify/ERP payloads.
- Added standardized polyglot Drift Contract export (`src/drift/contract-export.ts`, `GET /api/drift/contracts`, `GET /_airbag/drift-contracts`) for Python/Go/Java teams and AI coding agents.
- Added package subpath exports (`./mcp-guard`, `./webhook-guard`), bumped version to `2.1.0`, and aligned CLI path docs below (`./dist/cli/cli.js`).
- Reframed README around Shadow-First Semantic Drift & Ghost-Bug Detection, MCP/Webhook Guards, and 1-Click Virtual Patching.

## [2.1.0] — 2026-12-25
- Upgraded `McpDriftGuard` (`src/sdk/mcp-drift-guard.ts`) with `observeResult()`, `wrapToolHandler()`, `exportSnapshot()`/`hydrateSnapshot()`, LRU touch, and `expectedArgKeys` drift hints.
- Added zero-dependency MCP JSON-RPC `stdio` firewall (`src/sdk/mcp-stdio-proxy.ts`) registered as `airbag mcp-guard -- <cmd>` (pure JSON-RPC `stdout`, structured alerts on `stderr`, `--shadow`, `--min-healthy`, `--threshold`).
- Added runnable demo (`npm run demo:mcp`, `examples/mock-mcp-server.ts`, `scripts/demo-mcp-drift.ts`), Claude/Cursor setup guide (`docs/MCP-DRIFT-GUARD.md`), and E2E suite (`tests/e2e/mcp-drift-wedge.test.ts`).

## [2.0.0] — 2026-12-25
- Added MIT `LICENSE`, bumped package version to `2.0.0`, and added `docs/PILOT-SETUP.md`.
- Hardened Stages 1–3 with independent 5-axis code-review fixes and live `1280×800` browser QA (`7ea0b79`).
- Added append-only SHA-256 hash-chained `AuditLog` (`src/persistence/audit-log.ts`) with live `verifyChain()` exposed at `GET /api/audit`.
- Added bounded `SlidingWindowRateLimiter` (`src/security/rate-limiter.ts`) protecting admin and policy mutation routes with `Retry-After`.
- Added raw-body HMAC-SHA256 GitHub App webhook receiver (`src/github/webhook-receiver.ts`, `POST /webhooks/github`) retiring PR #2 shims only after verified human merge.
- Added live validated Policy Editor API (`GET/PUT /api/policy`) and dark-mode **Ops & Audit** UI tab (`web/src/components/OpsPanel.tsx`) with staged shadow rule promotion, policy YAML editor, and audit chain badge.
- Added native TypeScript Compiler API AST migration planner (`src/surgery/ast-migrator.ts`, zero new deps) supporting property signatures, typed property accesses, destructured bindings, object literal contextual assignments, and route literal updates while flagging `any`/`unknown` boundaries for human review.
- Integrated `migrationStrategy: 'auto' | 'ast' | 'demo'` into `SurgeryEngine`, bundled `typescript/bin/tsc` fallback in `runTscCheck`, and dynamic assertion counting in PR #2 (`tests/e2e/stage2-generic-surgery.test.ts`).
- Added structured JSON logger (`src/observability/logger.ts`) with `x-request-id` correlation IDs, entry-point attribution, and secret redaction.
- Added Prometheus latency histogram (`airbag_proxy_overhead_ms_bucket`) and alert runbooks (`docs/runbooks/airbag-alerts.md`).
- Separated shadow-mode compiled rules into `stagedShadowRules` with explicit promotion (`promoteShadowRule`, `POST /api/shadow/promote`, `POST /_airbag/shadow/promote`).
- Extended `DriftDetector` baseline recording and semantic guards (magnitude, epoch, enum) to depth-2 nested plain objects.
- Upgraded standalone `airbag proxy` CLI with `--state`, `--seed`, `--admin-token` (constant-time Bearer auth on `/_airbag/metrics` & `/_airbag/shadow-report`), and `onEscalation` webhook/GitHub alerts.
- Surfaced outbound alert webhook delivery failures in `EscalationBot` and pruned bounded timestamp history.
- Added `tsconfig.build.json`, `npm run build:cli`, and `bin.airbag` entrypoint (`./dist/cli/cli.js`).

## V2 (`7d655b9`)
- Baseline cohort + stratum stats persistence across restarts (`DriftDetector.exportState` / `hydrateState`).
- Canary quorum damping (`min_drift_occurrences`).
- Standalone `airbag proxy` CLI, `GET /api/shadow/report`, and SSRF/DNS-validated outbound alert webhook notifier.
- Secret-stripped child subprocess sandbox runner (`src/surgery/sandbox-runner.ts`), `contractVerifyArgs`, and `scripts/verify-github-e2e.ts`.
- Depth-2 nested object leaf flattening + end-to-end `move_path`, non-root `Dockerfile` / `docker-compose.yml`, and `McpDriftGuard` PoC.
- Fixed all 3 Critical and 6 Required code-review findings with regression suite (`tests/e2e/v2-review-fixes.test.ts`).

## V1.5 (`27bc2a3`)
- Tier 1–3 hardening: OpenAI retry feedback loop, shadow dry-run mode, atomic snapshot persistence, post-HMAC webhook SDK, CLI `check-policy` / `audit-diff`, Bearer `AIRBAG_ADMIN_TOKEN`, Prometheus `/metrics`, `zod@4.6.7`, `@fastify/static@11.0.0` (0 audit vulns).

## V1 (`33b4236`)
- Core 9 modules, interactive dark-mode React 19 + Fastify SSE control plane, and 10 rounds of QA/hardening (`9.4/10` fresh review).
