# Airbag + Surgery (V1) — 10-Round QA, Hardening & Evaluation Report

Date: 2026-12-25
Final Verified Suite: **16/16 root test files (88/88 tests) + 1/1 `demo-checkout` suite (6/6 tests) = 94/94 PASSED**
Independent Final Code Review Verdict: **APPROVE — 9.4 / 10** (`0` Critical, `0` Required remaining)
Methodology: **`agent-skills`** (`spec-driven-development`, `api-and-interface-design`, `security-and-hardening`, `constraint-driven-development`, `code-review-and-quality`, `planning-and-task-breakdown`) + **`superpowers`** (`brainstorming`, `writing-plans`, `executing-plans`, `requesting-code-review`, `verification-before-completion`)

---

## Executive Progression Summary

| Metric | After Initial Build (`8d9405a`) | After Round 2 (`73937fd`) | After Round 3 (`197a123`) | Final (After Round 10) |
|---|---:|---:|---:|---:|
| Automated Tests Passing | 52 (`46 + 6`) | 58 (`52 + 6`) | 71 (`65 + 6`) | **94 (`88 + 6`)** |
| Independent Code Review Score | **7.2 / 10** (*Request changes*) | **7.6 / 10** (*Request changes*) | — | **9.4 / 10** (**APPROVE**) |
| Critical / Required Defects Open | 0 Critical, 13 Required | 1 Critical, 4 Required | 0 | **0 Critical, 0 Required** |
| Live Browser QA (`1440×900` / `1280×800`) | 2 minor polish nits | 2 minor layout/nav nits | — | **0 defects, 0 overflow, 0 errors** |
| Steady-State Shim Overhead (local) | `p50=0.56ms · p99=2.73ms` | `p50=0.63ms · p99=6.28ms` | `p99 <= 10ms` verified | **`p99 <= 10ms` verified** |
| Hot-Path LLM Calls | **0** | **0** | **0** | **0** |
| Orphaned Git Worktrees / Branches | 0 / 0 | 0 / 0 | 0 / 0 | **0 / 0** |

---

## Round-by-Round Log (Fresh Scenarios Every Round)

### Round 1 — Initial Live API Probes, Browser Walkthrough & 5-Axis Code Review
- **Tests run:** 10 live API scenarios (`S1`–`S10`) against `127.0.0.1:3100`, full Act 0–3 Chromium walkthrough (`1440×900`), forbidden-token scan, `npm audit --omit=dev`, and fresh-context 5-axis review.
- **Bugs caught & fixed (`ca97fb8`):**
  1. `src/shim/dsl.ts`: Unicode-escape bypass (`"\u0061mount"`) in `hasDuplicateJsonKeys`.
  2. `src/shim/dsl.ts` & `src/policy/tokenizer.ts`: Missing `__proto__`/`constructor`/`prototype` guards (`Object.hasOwn`, `Object.defineProperty`).
  3. `src/shim/dsl.ts`: `default_null_opt` root check overwrote existing dotted nested paths.
  4. `src/policy/ssrf.ts`: Hex-normalized IPv4-mapped IPv6 (`::ffff:7f00:1`, `::ffff:a9fe:a9fe`) bypassed SSRF check; added multicast/reserved IPv4 (`>= 224`).
  5. `src/drift/envelope.ts`: Single-key peel bypassed `jaccardThreshold`.
  6. `src/proxy/proxy.ts`: Pre-body `204`/`Content-Type` checks, 2 MB streaming cap, 10s timeout.
  7. `src/proxy/proxy.ts`: Active-shim `op_failed` silently returned raw HTTP 200; changed to fail closed (`422` + `X-Airbag-No-Retry: true` + escalation).
  8. `src/proxy/proxy.ts`: `deadLetters` unbounded → capped at 200.
  9. `src/surgery/engine.ts`: `applyStructuredEdits` missing trailing `+ sep` and symlink `realpathSync` check.
  10. `src/surgery/engine.ts`: Octokit PR #1 commit/push before `pulls.create` + explicit `WARN` fallback + preserving pushed branch.
  11. `src/surgery/engine.ts`: Wired `proposeEditsWithOptionalOpenAi` with type-only descriptors.
  12. `src/server/index.ts`: `/api/surgery/pr2/merge` missing `phase === 'pr2_delete_shim' && status === 'open'` guard (`409`).
  13. `src/server/index.ts`: SSE heartbeat timer/socket cleanup + CSP header + JSON `404` for unknown `/api/*`.
- **UI polish:** Fixed mid-word `"refus\ning"` wrap, merged PR #2 button text, PR #2 auto-selection, dynamic shim summary, `api.ts` 422 handling, and ARIA roles.

### Round 2 — Adversarial Stress, Post-Fix Review, Mutation Checks & Browser UI Polish
- **Tests run:** 8 adversarial live scenarios (`R1`–`R8`: malformed JSON, Fastify `__proto__` `400`, mode cycle, 20× concurrent mixed fleet, multi-class storm dedup, double PR #2 merge `409`, CSP/404, full reset), Round 2 UI polish verification (`1440×900`), post-fix code review, and 3-mutant check (`3/3` killed).
- **Bugs caught & fixed (`73937fd`):**
  1. **[CRITICAL]** `src/shim/dsl.ts`: Spoofable `isRawIntSentinel` object shape allowed unescaped JSON injection (`{"__airbagRawInt":"1,\"admin\":true"}`). Fixed with module-private `WeakSet<object>` + `UNSAFE_INT_RE` + random per-call nonce.
  2. `src/server/index.ts`: `handle.close()` called `sseClients.clear()` before `await app.close()` (bypassing `onClose`). Fixed + extracted `dropSseClient` + `reply.hijack()`.
  3. `src/surgery/engine.ts`: OpenAI fallback path could double-edit `types.ts`. Fixed to always exclude `types.ts`.
  4. `src/proxy/proxy.ts`: `oversized` JSON now cancels stream, removes stale headers, returns HTTP `413` + `x-airbag-no-retry: true`; cancels initial `404` body before following `X-Vendor-New-Path`.
  5. `web/src/components/ChaosPanel.tsx`: *View Surgery PR #1 (Opened)* now navigates to the Surgery tab instead of re-running PR #1.

### Round 3 — Real-World Chaos, Edge Cases & Precision Suite (`tests/e2e/round3-scenarios.test.ts`, 13/13 PASS)
- **Fresh scenarios:** `204`/`text/html`/array/primitive/`problem+json`, `TimeoutError`, live Unicode dup-key over proxy, `Idempotency-Key` replay & `422` reuse through proxy, stacked `v2→v3` drift, upward `100×` & downward `1/100×` shifts, `16d` µs & `19d` ns epoch jumps, unlisted fields/envelopes, query-string forwarding, `404` SSRF metadata alias refusal, `230`-event DLQ cap, OpenAI `500` fallback PR #1, and malformed `\uZZZZ` escape.
- **Bugs caught & fixed (`197a123`):**
  1. `src/drift/detector.ts`: `16d`/`19d` timestamps overflow JS `Date` (`±8.64e15 ms`), turning `getUTCFullYear()` into `NaN` so `exitedEra` returned `false`. Fixed with `!Number.isFinite(impliedYearUnderBase)`.
  2. `src/drift/detector.ts`: `zip_code: 94107 → 10001` (`ratio = 9.41`) triggered a false-positive `CRITICAL` magnitude alarm. Fixed with `NON_MAGNITUDE_KEY_RE` exclusion + tighter `±5%` integer power-of-10 tolerance.
  3. `src/surgery/engine.ts`: Added full PR #2 GitHub commit/push/`pulls.create` parity and short run nonces on PR #1 / PR #2 branch names.

### Round 4 — Parser Differentials, Exotic JSON & Unicode Fuzzing (`tests/e2e/round4-json-fuzz.test.ts`, 5/5 PASS)
- Nested array-of-objects duplicate keys, escaped quotes, `\u0070rice`/`\u0061\u0062`/`\u0009`/`\u005f\u005fproto\u005f\u005f`, safe/unsafe positive & negative 64-bit integer boundaries (`±9007199254740993`), scientific notation (`4.999e3`), UTF-8 BOM rejection, 50-level nested objects, and inherited `Object.prototype` keys (`toString`, `valueOf`, `hasOwnProperty`).

### Round 5 — Multi-Currency & Semantic Precision Matrix (`tests/e2e/round5-semantic-precision.test.ts`, 5/5 PASS)
- 5 simultaneous currencies (`USD`, `EUR`, `GBP`, `JPY`, `KRW`) with zero false alarms, cold-start sample-floor suppression (`N=10 < 50`), Black Friday extreme outlier MAD robustness, wrapped HTTP-200 error envelopes (`{ data: { error: 'card_declined' } }`), array error envelopes, floating-point seconds → ms jumps, and high-cardinality `charge_id` enum immunity.
- **Bug caught & fixed:** `src/drift/detector.ts` only checked top-level `payload` for `semantic_error_envelope`, missing wrapped `{ data: { error } }`! Now checks root + all `COMMON_ENVELOPES` children.

### Round 6 — SSRF, Secrets, Prompt Injection & Anti-Gaming Gauntlet (`tests/e2e/round6-security.test.ts`, 5/5 PASS)
- Expanded IPv6 mapped (`0:0:0:0:0:ffff:7f00:1`, `a9fe:a9fe`), `fe80::1`, `fc00::1`, `fd12:3456::1`, `0.0.0.0`, CGNAT `100.64.0.1`, RFC1918 boundaries vs adjacent public IPs, URL credential confusion, `data:`/`javascript:`/`gopher:`, `ghp_`/`glpat-`/JWT/`sk_test_`/spaced PAN/UK & US phones, `<img onerror>`/`@everyone`/`@here` escaping, Windows `..\` traversal, and sneaky Anti-Gaming bypasses.
- **Bugs caught & fixed:**
  1. `src/policy/ssrf.ts`: Expanded IPv6 mapped `0:0:0:0:0:ffff:...` bypassed `parseIpv4MappedIpv6`. Fixed.
  2. `src/policy/tokenizer.ts` & `src/drift/detector.ts`: Parenthesized US phone `(415) 555-0198` missed by `PHONE_REGEX`. Fixed.

### Round 7 — Synthesizer, Margin Guard & Rollback Lifecycle (`tests/e2e/round7-synthesizer-lifecycle.test.ts`, 5/5 PASS)
- Type mismatch refusal (`string → number`), 3-level nested envelope peel vs depth-4 stop, multi-field safe renames + partial-unsafe refusal, v2 replay failure on missing required key, exact `20`-op allowed / `21`-op rejected boundary, and monotonic rule version (`v1 → retire → v2`).

### Round 8 — Live Soak, Multi-Client SSE Lifecycle & Bounds (`tests/e2e/round8-soak-sse.test.ts`, 3/3 PASS)
- 5 concurrent SSE subscribers with abrupt disconnects, ring-buffer caps (`events <= 80`, `verifiedV2Samples <= 20`), 100× identical escalation dedup (`1` issue, `occurrences=100`), and vendor reset cleanup.
- **Bug caught & fixed:** **CRITICAL Fastify 5 SSE shutdown deadlock!** `handle.close()` hung **30s+ and timed out** because Fastify's `app.close()` waits for open keep-alive connections *before* running `onClose`. Fixed by invoking `cleanupSseClients()` + `app.server.closeAllConnections?.()` *before* `await app.close()` with idempotent `closed` guard — shutdown dropped from `30,000ms timeout` to **`1.01s`**!

### Round 9 — Live `1280×800` Narrow Laptop & Repeat-Run Browser QA
- **Result:** **PASS — 0 defects, 0 horizontal overflow, 0 console errors, 0 failed network requests.**
- Verified `PR #1 · Migrate` (`right=1102.69`) and `PR #2 · Delete Shim` (`right=1245.40`) cleanly unclipped inside `1280×800` (`main right=1264`).
- Verified *View Surgery PR #1 (Opened)* navigates directly with **0** extra network requests.
- Verified full `Reset Demo` → repeat Act 1 → second PR #1 on fresh nonce branch (`airbag/surgery-pr1-shim_post_v1_charge_3800535f-slk6`), auto-selecting `PR #1 · Migrate`.

### Round 10 — Final Independent Review, 8-Mutant Matrix & Full Verification Bar
- **Independent 5-Axis Code Review:** **APPROVE — 9.4 / 10** (Correctness `9.5`, Readability `9.5`, Architecture `9.5`, Security `9.5`, Performance `9.0`). **19/19** previous Critical & Required defects verified CLOSED.
- **8-Mutant Mutation Matrix:** **7/8 mutants killed** (`M1` WeakSet, `M2` Unicode dup-key decode, `M3` single-key Jaccard, `M4` epoch `NaN` overflow, `M6` expanded IPv6 SSRF, `M7` `deadLetters` 200 cap, `M8` PR #2 merge phase guard). `M5` (ZIP/ID exclusion) survived solely because the independent second layer (`±5%` tight power-of-10 tolerance) also blocked `94107 → 10001`.
- **Final Automated Suite:**
  - `npm run typecheck`: **0 errors**
  - `npx vitest run --no-file-parallelism`: **16/16 files, 88/88 tests passed** (`49.95s`)
  - `npm run test:checkout`: **1/1 file, 6/6 tests passed** (`0.94s`)
  - `npm run build`: **built in `1.40s`** (`index.js`: `75.77 kB` gzip, `index.css`: `2.80 kB` gzip)

---

## Remaining Optional Post-V1 Backlog (Non-Blocking)
- Cap/stream non-JSON bypass reads (`proxy.ts`) if untrusted multi-GB non-JSON payloads are expected.
- Check `lstatSync` on `applyStructuredEdits` for dangling symlinks (`engine.ts`).
- Check `git status --porcelain` in PR #2 snapshot when PR #1 is already merged to `HEAD`.
- Add `AbortSignal.timeout(...)` on optional OpenAI `fetch` (`patcher.ts`).
- Check nested 2-level wrapped HTTP-200 error envelopes (`{ data: { payload: { error } } }`).
- Upgrade `@fastify/static` (v11) & `zod` (v4) in isolated future PRs (tracked in `CONSTRAINTS.md` exceptions E1/E2).
