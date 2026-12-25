# Capability Map: Airbag + Surgery (V1)

> Master index for `spec-driven-development` (Phase 0). All module specs live under `spec/SPEC-<module-id>.md` and trace to stable kebab-case IDs defined here. Dependencies are strictly acyclic.

| Module ID | Responsibility | Depends On | 48h MVP Status | Spec File |
|---|---|---|---|---|
| `policy-and-privacy` | Zod-validated `airbag.policy.yaml` loader, SSRF scheme/host/IP allowlist, header stripping, format-preserving referentially consistent PII tokenizer | — | FULL | [SPEC-policy-and-privacy.md](./SPEC-policy-and-privacy.md) |
| `vendor-fixture` | Mock Partner Pay API (`127.0.0.1:4100`) with 7 toggleable drift/control modes, atomic `Idempotency-Key` store with payload-hash guard | — | FULL | [SPEC-vendor-fixture.md](./SPEC-vendor-fixture.md) |
| `checkout-fixture` | Standalone TS consumer app (`demo-checkout/`) with own `tsconfig.json`, `vitest.config.ts`, 3 source files, 4 call sites, 6+ tests | — | FULL | [SPEC-checkout-fixture.md](./SPEC-checkout-fixture.md) |
| `drift-detector` | Envelope unwrapper (Jaccard ≥ 0.65), cohort-fingerprinted schema diff, stratified semantic guards (magnitude/scale, epoch precision, HTTP-200 error envelope, status/enum histogram) | `policy-and-privacy` | FULL | [SPEC-drift-detector.md](./SPEC-drift-detector.md) |
| `ops-dsl-shim` | Non-Turing 6-op DSL interpreter (O(n), lossless 64-bit JSON, duplicate-key guard), typed similarity matcher (≥ 0.15 margin), v2-sample replay verifier | `policy-and-privacy`, `drift-detector` | FULL | [SPEC-ops-dsl-shim.md](./SPEC-ops-dsl-shim.md) |
| `proxy-core` | Reverse proxy + async ring-buffer tap; 0-LLM sync DSL execution, `X-Airbag-Schema-Version: v2` bypass, traceability headers, SSRF/non-JSON/streaming guards, no mutation auto-retry | `policy-and-privacy`, `drift-detector`, `ops-dsl-shim` | FULL | [SPEC-proxy-core.md](./SPEC-proxy-core.md) |
| `escalation-bot` | Drift signature fingerprinting, cooldown & dedup lock, dead-letter mutation audit records, optional Octokit GitHub Issue creation + local fallback store | `policy-and-privacy`, `drift-detector` | FULL | [SPEC-escalation-bot.md](./SPEC-escalation-bot.md) |
| `surgery-engine` | `tsc --noEmit` primary impact locator + dynamic fallback, structured JSON patcher (deterministic + optional LLM), `git worktree` isolator, Anti-Gaming Gate, `vitest` verifier, PR #1 builder, Drain Reaper + PR #2 builder | `policy-and-privacy`, `ops-dsl-shim`, `escalation-bot` | FULL (TS) | [SPEC-surgery-engine.md](./SPEC-surgery-engine.md) |
| `control-plane-ui` | Fastify control-plane REST + SSE API (`/api/*`) and React 19 / Vite dark-mode console (3-column live console + Two-Phase Surgery view) | `vendor-fixture`, `proxy-core`, `escalation-bot`, `surgery-engine` | FULL | [SPEC-control-plane-ui.md](./SPEC-control-plane-ui.md) |

## Dependency Graph & Build Order

```
Wave 1:  policy-and-privacy    vendor-fixture    checkout-fixture
                │                    │                  │
Wave 2:  drift-detector              │                  │
                │                    │                  │
Wave 3:  ops-dsl-shim                │                  │
            ┌───┴────────┐           │                  │
Wave 4:  proxy-core  escalation-bot  │                  │
            │            │           │                  │
Wave 5:     │      surgery-engine    │                  │
            └────┬───────┴───────────┴──────────────────┘
Wave 6:          control-plane-ui
```

**Build order (acyclic):**
1. `policy-and-privacy`, `vendor-fixture`, `checkout-fixture` (parallel)
2. `drift-detector`
3. `ops-dsl-shim`
4. `proxy-core`, `escalation-bot` (parallel)
5. `surgery-engine`
6. `control-plane-ui`

## Cross-Cutting Documents

- Quality bar & floor guard: [`CONSTRAINTS.md`](../CONSTRAINTS.md)
- Master design doc (superpowers): [`docs/superpowers/specs/2026-12-25-airbag-surgery-design.md`](../docs/superpowers/specs/2026-12-25-airbag-surgery-design.md)
- Implementation plan (superpowers): [`docs/superpowers/plans/2026-12-25-airbag-surgery.md`](../docs/superpowers/plans/2026-12-25-airbag-surgery.md)
- Task checklist (`agent-skills`): [`tasks/todo.md`](../tasks/todo.md)
