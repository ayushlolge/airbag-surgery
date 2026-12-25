# Spec: `control-plane-ui` — V1

Module ID: `control-plane-ui` | Depends on: `vendor-fixture`, `proxy-core`, `escalation-bot`, `surgery-engine` | Blueprint refs: §09, §10 (T9), §11 + `Airbag + Surgery — Demo Video.mp4`

## Objective

Serve the Fastify backend API + real-time **Server-Sent Events (SSE)** stream and a polished React 19 + Vite dark-mode console matching the 75-second live demo choreography (3-column live console + Two-Phase Surgery PR #1 / Drain / PR #2 view), readable from the back of a room at 1080p.

## Backend HTTP API Contract (`src/server/index.ts`)

Consistent error envelope on every 4xx/5xx:
```ts
interface ApiError {
  error: { code: string; message: string; details?: unknown };
}
```

| Method & Path | Request Body / Params | Response (`200` / `201`) | Purpose |
|---|---|---|---|
| `GET /api/health` | — | `{ ok: true, vendorMode, llmCallsInHotPath: 0 }` | Health check |
| `GET /api/state` | — | `ControlPlaneSnapshot` (full snapshot: mode, policy summary, trafficStats, cohorts, activeRules, retiredRules, issues, pullRequests, events, proofChecklist) | Initial dashboard load |
| `GET /api/events` | SSE stream | `event: state` / `event: log` JSON frames | Real-time live event stream (heartbeat every 15s) |
| `POST /api/checkout/pay` | `{ amount?: number; currency?: 'USD'\|'EUR'\|'GBP'\|'JPY'; phone?: string; callerVersion?: 'v1'\|'v2'; idempotencyKey?: string }` | `{ ok, status, callerVersion, shimmed, blocked, ruleId, overheadMs, headers, body, receipt? }` | Executes a real request through `AirbagProxy` → `vendor-fixture` |
| `POST /api/vendor/mode` | `{ mode: VendorMode }` | `{ mode, previousMode }` | Vendor Chaos Switch (switching back to `v1` or `v1_jpy` clears active route rewrite automatically so pre-route-move baseline traffic works without manual reset) |
| `POST /api/surgery/pr1` | `{}` | `PullRequestRecord` (PR #1) | Triggers real `SurgeryEngine.runPr1Migration` using `proxy.getVerifiedV2Samples()` (excludes blocked `v2_semantic` payloads!) |
| `POST /api/surgery/drain` | `{ v1Count?: number; v2Count?: number; drainDays?: number }` | `{ drainCheck, pr2?: PullRequestRecord }` | Updates drain telemetry & opens PR #2 when eligible (marks rule `pending_retirement`, never auto-merges!) |
| `POST /api/surgery/pr2/merge` | `{ prId: string }` | `{ merged: true, retiredRuleId, rollbackUntil }` | Explicit human-triggered "Simulate PR #2 Merge" action calling `proxy.retireRule()` and moving shim to 14d rollback snapshot |
| `POST /api/demo/reset` | — | `ControlPlaneSnapshot` | Clean 1-click reset to Act 0 (`v1`, 50 seeded USD + 50 JPY baseline samples) |
| `POST /api/traffic/burst` | `{ count?: number; currency?: 'USD'\|'JPY'; callerVersion?: 'v1'\|'v2' }` | `{ sent, succeeded, shimmed, blocked, llmCallsUsed: 0 }` | Proves 0-LLM runtime throughput & USD/JPY immunity live |
| `GET /*` | Static assets | Serves `dist/web/` SPA | Production build UI |

## Visual Layout & UX Specification (Aligned with Demo Video)

**Theme:** Crisp dark-mode control-plane aesthetic (`#090d16` background, `#0f1623` elevated cards, `#1f2a44` hairline borders, `#3b82f6` primary blue, `#10b981` green healed/pass, `#f59e0b` amber dual-mode/warning, `#ef4444` red blocked/anomaly, monospace font for logs/JSON/diffs/headers).

**Top Bar:**
- Brand mark + `Airbag + Surgery` title + subtitle `Zero-downtime API drift defense`
- Live status badge reflecting current demo act: `ACT 0 · HEALTHY BASELINE` / `ACT 1 · SHIM ACTIVE (0 LLM)` / `ACT 2 · SEMANTIC BLOCKED` / `ACT 3 · SURGERY PR #1` / `ACT 3 · PR #2 SHIM DELETED`
- Mode indicator pill: `LIVE LOCAL ENGINE · 0 DOCKER` (and badge showing `GITHUB CONNECTED` or `LOCAL PREVIEW`)
- View toggle tabs: `Live Control Plane` | `Two-Phase Surgery (PR #1 / #2)`

**Tab 1: Live Control Plane (3 Columns):**
1. **Column 1 — `1 · CHECKOUT APP`:**
   - Plan card: `Pro Team Plan (Monthly)`, `$49.99 USD`, Customer Phone `+1-555-0198`
   - Optional caller toggle (`v1 caller` vs `v2 caller (header: v2)`) so judges can watch simultaneous dual-mode routing!
   - Primary button: `Pay $49.99` (with subtle spinner during fetch) + secondary `Send 10× Burst` & `Test JPY ¥7500` buttons
   - Live outcome card:
     - Green: `200 OK · PAYMENT SUCCEEDED` (baseline)
     - Emerald/Teal: `200 OK · AUTO-RECOVERED` (shows `user_phone <- data.customer_mobile`, `X-Airbag-Transform-Id`, `0 LLM tokens`)
     - Red: `BLOCKED · 100× AMOUNT ANOMALY` (shows `Vendor sent 4999 (HTTP 200) vs baseline 49.99`, `X-Airbag-No-Retry: true`, Issue link)
   - Compact `airbag.policy.yaml` card highlighting `safe_to_auto_shim` (green) vs `critical_never_auto_heal` (red).
2. **Column 2 — `2 · AIRBAG + SURGERY CONTROL PLANE (LIVE SSE)`:**
   - 4-card KPI strip: `LLM CALLS / REQ` (`0`), `ACTIVE SHIMS`, `BLOCKED`, `COHORT` (`v1 (N=50)`)
   - `LIVE EVENT STREAM` (scrolling monospace feed with color-coded stage tags `[PROXY]`, `[POLICY]`, `[DRIFT]`, `[SHIM]`, `[BLOCK]`, `[SURGERY]`, `[DRAIN]`)
   - Context Inspector panel (switches dynamically to show the most relevant artifact):
     - Act 0: Frozen baseline cohort JSON snapshot
     - Act 1: Compiled `Airbag Ops DSL` YAML/JSON rule (`unwrap`, `rename`, `route_rewrite`, `bigint_safe: true`)
     - Act 2: Dramatic side-by-side comparison — Left: `oasdiff / JSON Schema: VALID — 200 OK (typeof amount === "number", would silently bill $4,999.00)` vs Right: `Airbag Semantic Guard: BLOCKED — 100× JUMP (USD median 49.99 → 4999 cents, refused to guess /100)` + Issue card!
3. **Column 3 — `3 · VENDOR CHAOS SWITCH`:**
   - Selectable radio-style mode cards:
     - `v1 · Healthy Baseline`
     - `v2 · Structural Break` (route move + `data{}` + rename)
     - `v2.1 · Silent 100× Bug` (HTTP 200 · `49.99 → 4999 cents`)
     - Extra chaos toggles (collapsible/compact): `v2_epoch_ms`, `v2_error_200`, `v2_ambiguous`, `v1_jpy`
   - Surgery action buttons: `Open Surgery PR #1` → `Simulate 14d Zero-v1 Drain → PR #2` → `Reset Demo`
   - `LIVE PROOF CHECKLIST` (checks flip green automatically as live proof events occur: No OpenAPI spec required, Non-Turing 6-op DSL shim, `X-Airbag-Transform-Id` trace, HTTP 200 100× shift blocked, Zero double-charge retries, Deduplicated Issue, PR #1 `tsc` + anti-gaming pass, PR #2 shim deleted).

**Tab 2: Two-Phase Surgery (`PR #1` & `PR #2`):**
- Left rail: `T0 Drift Absorbed` → `T1 PR #1 Rolling Deploy` → `T2 Drain Window (14d)` → `T3 PR #2 Delete Shim` vertical lifecycle stepper + live traffic bar chart (`v1 callers (shimmed)` % vs `v2 callers (header: v2)` %).
- Main pane: Toggle between **PR #1** (`fix(partner-pay): migrate charge caller to v2 contract + add capability header`) and **PR #2** (`chore(airbag): delete temporary shim after 14d zero-v1 drain`), displaying verification badges (`tsc --noEmit: PASS`, `Anti-Gaming Gate: PASS`, `v2 Contract Replay: PASS`, `Dual-Mode Safe`), syntax-colored unified diff viewer, untyped boundary checklist, and real GitHub link if connected.

## Accessibility & Security

- Proper button labels, `aria-live="polite"` on outcome card & SSE status, visible keyboard focus rings, high contrast text (WCAG AA on dark bg).
- **Never** use `dangerouslySetInnerHTML` on upstream/PR strings — React auto-escapes everything.
- Security headers on Fastify responses: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
- Binds to `127.0.0.1` by default.

## Testing Strategy (`tests/server/control-plane.test.ts` & `tests/e2e/demo-loop.test.ts`)

- Full end-to-end 3-act API test driving the real Fastify server + vendor fixture + proxy + drift detector + escalation bot + Surgery engine:
  - Act 0: `/api/checkout/pay` returns `200`, `shimmed: false`, `llmCallsInHotPath: 0`.
  - Act 1: Switch vendor to `v2_structural` → `/api/checkout/pay` returns `200`, `shimmed: true`, `X-Airbag-Transform-Id` present, receipt `phone === '+1-555-0198'`; burst of 20 requests uses `0` LLM calls; dual-mode `callerVersion: 'v2'` receives raw v2 envelope.
  - Act 2: Switch vendor to `v2_semantic` → `/api/checkout/pay` returns `422`, `blocked: true`, header `X-Airbag-No-Retry: true`; triggering twice creates exactly `1` Issue.
  - Act 3: `/api/surgery/pr1` runs real `tsc` + Anti-Gaming Gate and returns PR #1 containing `X-Airbag-Schema-Version`; `/api/surgery/drain` with `v1Count: 0, drainDays: 14` opens PR #2 deleting shim; `/api/demo/reset` returns cleanly to Act 0.
- `npm run build` compiles React/Vite UI cleanly to `dist/web/` with zero errors.
