# Constraints — Airbag + Surgery (V1)

Last reviewed: 2026-12-25 (initial pre-build contract)

> Read `CONSTRAINTS.md` before writing code. Do not weaken it to make a change pass.

## Floor (always enforced, no setup required)

- **Zero LLM calls in the runtime hot path.** Proxy request forwarding, DSL execution, and cohort checks execute deterministically with `0` LLM calls per request.
- **No new suppression comments:** `@ts-ignore`, `@ts-expect-error`, `eslint-disable`, `# noqa`, `# type: ignore`, `as any`, `as unknown as`.
- **No unimplemented stubs:** `throw new Error("Not implemented")`, empty `catch {}`.
- **No skipped or deleted tests** (`.skip`, `.only`, `xit`, `xdescribe`) or reduced assertion counts without explicit human approval.
- **No secrets in source or fixtures.** Synthetic anonymized data only (`+1-555-XXXX`, `tok_demo_...`). `.env` is gitignored; `.env.example` holds placeholders only.
- **No dangerous execution primitives:** zero `eval()`, `new Function()`, shell interpolation of untrusted strings, or Turing-complete `jq` / `JSONata` execution in runtime shims.
- **Default-deny policy posture:** any field not explicitly allowlisted in `airbag.policy.yaml` escalates to an Issue; never silently auto-shimmed.
- **No auto-merge to `main` and no `workflows:write` scope** in GitHub App/PAT operations.
- **This file does not get weakened to make a change pass.**

## Enforced with Numbers

| Dimension | Rule | Checked by | Runs at | Rationale |
|---|---|---|---|---|
| Types (root) | Zero TypeScript errors (`strict: true`) | `npm run typecheck` (`tsc --noEmit`) | every task end | Catch contract drift between modules immediately |
| Types (checkout) | Zero TS errors in `demo-checkout/` | `tsc -p demo-checkout/tsconfig.json --noEmit` | every task end, Surgery gate | Proves compiler-guided Surgery leaves consumer repo type-safe |
| Unit & integration tests | 100% passing (0 skipped) | `npm test` (`vitest run`) | every task end | Verifies drift, DSL, semantic guard, proxy, escalation, and Surgery invariants |
| Consumer contract tests | 6/6 passing on baseline (`main`); post-PR #1 verifies via `tsc --noEmit` + Anti-Gaming Gate + sanitized v2 replay harness (`tests/` stays untouched until separate human fixture PR) | `npm run test:checkout` (baseline) + Surgery v2 replay harness (PR #1) | T3, T8, final check | Proves checkout works before break, under Airbag, and after Surgery PR #1 without silently rewriting tests |
| UI + build | Zero Vite/TS bundle errors | `npm run build` | T9, final check | Confirms production bundle compiles cleanly |
| Anti-Gaming Gate (Surgery) | Zero forbidden tokens, zero assertion drops, zero unapproved `tests/` edits | `src/surgery/anti-gaming.ts` + `tests/surgery/anti-gaming.test.ts` | every Surgery PR #1 | Blocks LLM/patcher shortcuts deterministically |
| Dependency vulnerabilities | Zero unmitigated reachable critical/high findings | `npm audit --omit=dev` | pre-ship | External check against known CVEs (non-circular) |
| Shim latency budget (local MVP) | Local proxy DSL transform p99 ≤ 10 ms (excluding upstream RTT) | `tests/proxy/proxy-core.test.ts` benchmark assertion | proxy verification | Ensures non-LLM hot path stays lightweight (prod Go/Rust target: <2 ms) |
| Structural recovery SLA | Allowlisted drift healed within ≤ 2000 ms post-detection; 0 LLM calls on next 100 reqs | `tests/e2e/demo-loop.test.ts` | final verification | Matches V1 Blueprint success criterion |
| Semantic precision | 0 silent mutations on 100× shift; 0 false alarms on mixed USD + JPY traffic (`N ≥ 50`/stratum) | `tests/drift/semantic-guard.test.ts` | T4, final verification | Prevents financial corruption and alert fatigue |

> External (non-circular) checks in this table: `tsc --noEmit` (TypeScript compiler), `npm audit --omit=dev` (npm advisory DB), and `vite build` (bundler).

## Measured, Not Yet Enforced (Ratchets — establish baseline at first green run)

| Metric | Today | Direction |
|---|---|---|
| Test coverage (changed lines) | TBD at T10 | ≥ 80% target, must not fall |
| Main UI JS bundle size (gzip) | 75.54 kB (CSS: 2.78 kB) | must not grow > 15% without review |
| `demo-checkout/` baseline assertion count | 14 assertions (6 tests) | must not decrease in Surgery PR #1 |

## Time Budget

- Fast check (`npm run typecheck`): target ≤ 10 s
- Task-end check (`npm run typecheck && npm test`): target ≤ 60 s (max tolerated: 90 s)
- Full pre-ship check (adds `npm run build`, `npm run test:checkout`, `npm audit --omit=dev`): target ≤ 120 s

## Exceptions (Security Audit Triage — Deferred Major Upgrades)

| ID | Rule | Path | Reason | Owner | Expires |
|---|---|---|---|---|---|
| E1 | `npm audit` high (`@fastify/static <=10.1.1`) | `src/server/index.ts` | Loopback-only (`127.0.0.1`) static SPA host with no directory listing or auth boundary; fix requires breaking `@fastify/static@11` upgrade | Local Demo | 2027-01-31 |
| E2 | `npm audit` high (`zod <4.6.6`) | `src/policy/loader.ts`, `src/shim/dsl.ts` | Collection sizes bounded (max 20 DSL ops, local trusted YAML); fix requires breaking Zod v3→v4 migration | Local Demo | 2027-01-31 |
