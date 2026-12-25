# QA & Adversarial Hardening Report — Rounds 11–20

**Date:** 2026-12-25  
**Version:** `2.0.0+` (`main`)  
**Test Suite:** `tests/e2e/hardening-rounds-11-to-20.test.ts`  
**Final Verification:** **144/144 tests passing** (`29/29` root test files = `138/138` + `6/6` `demo-checkout`), `0` typecheck errors, `0` audit vulnerabilities, **`p50 = 0.234 ms | p95 = 0.519 ms | p99 = 1.061 ms | max = 1.386 ms`** (`0` LLM calls in runtime hot path).

## Static Codebase Scan
- `TODO` / `FIXME`: **0**
- Forbidden tokens (`@ts-ignore`, `@ts-expect-error`, `as any`, `as unknown as`, `eval(`, `new Function(`, `.skip(`, `.only(`, empty `catch {}`): **0** actual usages
- Unstructured `console.log` in hot path: **0** (only startup banner in `src/server/index.ts` and IPC stdout protocol in `src/surgery/sandbox-worker.ts`)

## Round-by-Round Results

| Round | Focus Area | Result | Finding / Fix |
|---|---|---|---|
| **11** | Binary / non-UTF-8, `problem+json`, `>2 MB` responses via standalone proxy | **FAIL → FIXED → PASS** | **Real production bug caught:** `AirbagProxy` UTF-8-decoded non-JSON binary responses, corrupting a 12-byte PNG into 18 bytes of `U+FFFD`. Fixed with `readBodyCappedBuffer()` + `rawBodyBuffer?: Buffer` byte-exact passthrough in `src/proxy/proxy.ts` / `types.ts` / `src/cli/proxy-cmd.ts`. Also added RFC 7807 / JSON:API `application/*+json` recognition and preserved query strings on 404 route-move retries. |
| **12** | Shadow stacked drift (`v1 → v2 → v3`) & policy tightening purge | **PASS** | Staged shadow rule dry-runs on `v3` and reports `wouldBlockCount` (`x-airbag-shadow-would-block: shim_op_failed`) without HTTP `422`; `setPolicy()` immediately purges disallowed staged rules. |
| **13** | Multi-key stratum delimiter collision, nested envelope & epoch double-fire | **PASS** | `(USD:EU, west)` and `(USD, EU:west)` stay strictly isolated; nested `payment.amount` 100× shift caught; nested `meta.created_at` ns overflow emits `semantic_epoch` only (no double-fire). |
| **14** | JSON escape dup-keys, signed int64 bounds, sentinel spoof & PII tokenizer | **PASS** | `\u0061mount` caught; `±9223372036854775807/8` preserved verbatim; raw-int sentinel spoof safely JSON-escaped; email/phone/JWT/PAN redacted while `ledger_seq` stays untouched. |
| **15** | Full IPv4/IPv6/DNS-rebinding SSRF matrix & GitHub webhook HMAC tampering | **PASS** | 21 private/reserved/mapped/NAT64/6to4 IPv4/IPv6 vectors blocked; credentialed URLs, `localhost.`, mixed public+private DNS records, wrong-length/whitespace HMACs, and unmerged PRs all fail closed. |
| **16** | `AuditLog` canonical key stability, tamper detection & store validation | **PASS** | Recursive canonical hashing keeps reordered `details` valid; deleting line 1 breaks chain; corrupted JSON & wrong snapshot version return `null`. |
| **17** | CLI flag fuzzing, `--seed` safety & LRU rate-limiter expiry pruning | **PASS** | Invalid ports, `--flag`-as-value, unknown flags, and disallowed `--seed` endpoints rejected; expired keys pruned before evicting active blocked offenders. |
| **18** | AST migrator (`TemplateHead`, alias, shorthand, overlap, escape) & Anti-Gaming | **PASS** | `checkoutDir` traversal and conflicting overlapping spans throw; `src/__tests__/` untouched; Anti-Gaming flags all 5 forbidden rule categories. |
| **19** | `McpDriftGuard` bounds/reset & `PostHmacWebhookGuard` fail-closed HMAC | **PASS** | Bounded `maxTrackedTools` eviction & `reset()` verified; invalid HMAC returns `invalid_signature` before JSON parsing; valid HMAC auto-heals and unwraps. *(Corrected test call argument order.)* |
| **20** | 50-request concurrency soak, persisted audit chain & clean restart recovery | **PASS** | 50/50 concurrent mixed USD/JPY requests returned `200`, `airbag_llm_hot_path_calls_total 0`, graceful shutdown `< 3 s`, persisted shadow mode and audit chain intact across restart. |

## Remaining Product Gaps (External / Multi-Tenant Scope)
- **Cloud-scale storage & auth:** Postgres + shared Redis rate limiter, OIDC/SSO + RBAC (beyond single `AIRBAG_ADMIN_TOKEN`), and ephemeral `--network=none` container/microVM sandboxing for untrusted consumer repos.
- **Real-world traffic proof:** Run `verify-github-e2e.ts` with a fine-grained PAT on a throwaway repo and run a 2-week shadow pilot against one real staging API (`docs/PILOT-SETUP.md`).
