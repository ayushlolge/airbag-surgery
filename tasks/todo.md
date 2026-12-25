# Tasks — Airbag + Surgery (V1)

> Mirror checklist for `agent-skills:planning-and-task-breakdown`. Full TDD specs and `Interfaces` blocks live in [`docs/superpowers/plans/2026-12-25-airbag-surgery.md`](../docs/superpowers/plans/2026-12-25-airbag-surgery.md).

- [ ] **Task 0:** Bootstrap dependencies (`npm install`) & initialize git repo (`git init` + initial commit)
  - Verify: `npm run typecheck && npm test`
- [ ] **Task 1 (`policy-and-privacy`):** Policy Zod loader, `resolveCanonicalEndpointKey`, SSRF guard, header stripper & format-preserving `PiiTokenizer` (preserving `ledger_seq`)
  - Verify: `npx vitest run tests/policy/policy-and-privacy.test.ts`
- [ ] **Task 2 (`vendor-fixture`):** Mock Partner Pay API (`127.0.0.1:4100`, 7 modes incl. `v2_ambiguous` sibling `e164_phone` keys, atomic `Idempotency-Key` store)
  - Verify: `npx vitest run tests/vendor/vendor-fixture.test.ts`
- [ ] **Task 3 (`checkout-fixture`):** Standalone `demo-checkout/` TS app (3 source files, 4 call sites, 6 tests / ≥ 14 assertions)
  - Verify: `npm run test:checkout && npm run typecheck`
- [ ] **Checkpoint 1:** Wave 1 foundation green
- [ ] **Task 4 (`drift-detector`):** Envelope unwrapper, cohort baseline (`integer`→`number` fold, post-unwrap paths), stratified semantic guards (USD/JPY immune, 100× shift, epoch, HTTP-200 error, enum)
  - Verify: `npx vitest run tests/drift/`
- [ ] **Task 5 (`ops-dsl-shim`):** `src/types/json-source.d.ts`, 6-op non-Turing DSL, duplicate-key scanner, lossless 64-bit JSON, typed similarity (≥ 0.15 margin), v2 replay verifier
  - Verify: `npx vitest run tests/shim/ops-dsl.test.ts`
- [ ] **Checkpoint 2:** Detection & deterministic shim proven
- [ ] **Task 6 (`proxy-core`):** Dual-mode non-LLM `AirbagProxy` (raw-first inspection, `422` + `X-Airbag-No-Retry: true`, `getVerifiedV2Samples()`, traceability headers, rollback store)
  - Verify: `npx vitest run tests/proxy/proxy-core.test.ts`
- [ ] **Task 7 (`escalation-bot`):** Dedup lock, hourly cap, HTML/`@mention` escaping, Octokit + local fallback
  - Verify: `npx vitest run tests/escalation/escalation-bot.test.ts`
- [ ] **Checkpoint 3:** Runtime save, dual-mode routing, semantic block & Issue dedup proven
- [ ] **Task 8 (`surgery-engine`):** Anti-Gaming Gate, path-traversal-guarded structured patcher, real `tsc` + `git worktree` PR #1 (`shims/<rule_id>.yaml`), Drain Reaper + PR #2 deletion diff
  - Verify: `npx vitest run tests/surgery/`
- [ ] **Task 9 (`control-plane-ui`):** Fastify REST + SSE API + React 19/Vite dark-mode console (3-column Live Control Plane + Two-Phase Surgery tab)
  - Verify: `npx vitest run tests/e2e/demo-loop.test.ts && npm run build`
- [ ] **Task 10 (Final Verification):** Full `typecheck`, `test`, `test:checkout`, `build`, `npm audit --omit=dev`, forbidden-token scan, live smoke probe, update `CONSTRAINTS.md` ratchets
- [ ] **Checkpoint 4:** Complete & ready to demo
