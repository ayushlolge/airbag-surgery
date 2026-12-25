# Launch & Demo Kit — Airbag + Surgery `v2.1.0`

Ready-to-paste copy and 60-second demo script once you decide to share the repository publicly.

---

## 60-Second Screen Recording Script
1. **0–15s (`npm start` → http://127.0.0.1:3100):** Healthy baseline (`$49.99 USD` + `¥7500 JPY`, 0 false alarms).
2. **15–30s (Structural Drift):** Switch to **v2 · Structural Break** → click **Pay $49.99** → auto-recovers via 6-op non-Turing DSL with **`0` LLM tokens** and `X-Airbag-Transform-Id`.
3. **30–45s (Silent `100×` Money Bug):** Switch to **v2.1 · Silent 100× Bug** → blocked fail-closed with **HTTP `422` + `X-Airbag-No-Retry: true`** and opens **1 deduplicated Issue**.
4. **45–60s (`npm run demo:mcp`):** Terminal split showing `search_orders` Calls #1–#3 healthy → Call #4 silently renames `query → search_query` → `airbag mcp-guard` catches it and returns `isError: true` instead of empty `{"items":[]}`.

---

## Show HN Draft
**Title:** Show HN: Airbag + Surgery – Zero-LLM API drift firewall and two-phase cleanup PRs (plus MCP tool-drift guard)

**Body:**
> I built **Airbag + Surgery** (MIT, TypeScript) to solve two related problems:
> 1. **Partner API drift without permanent hacks:** sits in front of an upstream API in shadow or enforce mode, heals allowlisted structural breaks (route moves, envelope wraps, renames) with a non-Turing 6-op DSL (`p50 = 0.23 ms`, `p99 = 1.06 ms`, **0 LLM calls in the hot path**), fails closed (`422` + `X-Airbag-No-Retry: true`) on silent `100×` amount/epoch bugs, and opens two-phase PRs using the TypeScript Compiler API (PR #1 migrates callers + adds `X-Airbag-Schema-Version: v2`; PR #2 deletes the temporary shim after zero-v1 drain).
> 2. **Silent MCP tool-schema drift (`airbag mcp-guard`):** wraps any MCP stdio server and turns sudden post-baseline empty `{}` / `[]` tool responses into explicit `isError: true` alerts on stderr/result so agents don't hallucinate "no results found."
>
> Live demo: https://airbag-surgery-demo.onrender.com  
> Repo: https://github.com/ayushlolge/airbag-surgery  
> Quick tries: `npm run demo:mcp` or `npm start`  
> Verified with 30 test suites, live HTTPS shadow pilot, Linux CI + non-root Docker build, and live GitHub Issue + PR #1 / PR #2 runs. Looking for brutal feedback from teams running brittle partner APIs or MCP servers.

---

## Short X / LinkedIn Post
> Built **Airbag + Surgery v2.1** (MIT): a zero-LLM runtime firewall for breaking APIs & AI-agent MCP tools.
>
> - Heals allowlisted structural breaks in **~1 ms p99** with a deterministic 6-op DSL
> - Refuses to guess on silent **100× money/epoch bugs** (`422` + `X-Airbag-No-Retry`)
> - Opens **2-phase compiler-verified PRs** (migrate first, auto-delete the shim after drain)
> - Includes `airbag mcp-guard` to stop LLMs hallucinating on silent empty `{}` MCP tool drift
>
> Try it locally in 60s (`npm run demo:mcp` or `npm start`): https://github.com/ayushlolge/airbag-surgery
