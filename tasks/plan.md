# Implementation Plan: Airbag + Surgery (V1)

Source spec: [`spec/capability-map.md`](../spec/capability-map.md) & [`docs/superpowers/specs/2026-12-25-airbag-surgery-design.md`](../docs/superpowers/specs/2026-12-25-airbag-surgery-design.md)
Detailed TDD Plan (canonical): [`docs/superpowers/plans/2026-12-25-airbag-surgery.md`](../docs/superpowers/plans/2026-12-25-airbag-surgery.md)
Task checklist: [`tasks/todo.md`](./todo.md)

## Build Waves (Strictly Acyclic)

1. **Wave 1 (Foundation — parallel):** `policy-and-privacy`, `vendor-fixture`, `checkout-fixture`
2. **Wave 2 (Detection):** `drift-detector`
3. **Wave 3 (Deterministic Shim):** `ops-dsl-shim`
4. **Wave 4 (Runtime & Safety — parallel):** `proxy-core`, `escalation-bot`
5. **Wave 5 (Compiler-Verified Migration):** `surgery-engine`
6. **Wave 6 (Control Plane & UI):** `control-plane-ui`

## Checkpoints

- **Checkpoint 1 (after Wave 1):** `policy-and-privacy`, `vendor-fixture`, `checkout-fixture` tests green; `demo-checkout` compiles & passes 6/6 tests.
- **Checkpoint 2 (after Wave 3):** Cohort + semantic guards catch 100× USD jump with 0 USD/JPY false alarms; Ops DSL preserves 64-bit ints & blocks ambiguous swaps.
- **Checkpoint 3 (after Wave 4):** Proxy absorbs `v2_structural` live (0 LLM calls), routes dual-mode `v2` header, blocks `v2_semantic` with `422` + `X-Airbag-No-Retry: true`, deduplicates Issues.
- **Checkpoint 4 (final):** Real `tsc` + `git worktree` + Anti-Gaming Gate produce PR #1 and drain-gated PR #2; React 19 SSE dashboard builds cleanly; E2E 3-act test & `npm audit` pass.
