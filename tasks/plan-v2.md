# V2 Plan Tracker — Airbag + Surgery

Canonical detailed plan: [`docs/superpowers/plans/2026-12-25-airbag-v2-plan.md`](../docs/superpowers/plans/2026-12-25-airbag-v2-plan.md)

## Phase A — Hygiene, Full Baseline Persistence & Canary Quorum
- [x] **A1:** Untrack `Airbag-Surgery-Complete-Conversation-Log.docx` & add `*.docx` to `.gitignore`
- [x] **A2:** Persist & hydrate `DriftDetector` cohorts + stratum stats in `StatePersistenceStore`
- [x] **A3:** Add `min_drift_occurrences` quorum damping in `airbag.policy.yaml` + `AirbagProxy`
- [x] **Checkpoint A**

## Phase B — Standalone CLI Proxy, Shadow Pilot Report & Alert Webhooks
- [x] **B1:** Add `airbag proxy` subcommand to `src/cli.ts` (`--policy`, `--upstream`, `--shadow`)
- [x] **B2:** Add `GET /api/shadow/report` (JSON + `?format=markdown`)
- [x] **B3:** Add SSRF-safe outbound Slack / alert webhook notifier in `EscalationBot`
- [x] **Checkpoint B**

## Phase C — Secret-Isolated Surgery Sandbox & Live GitHub E2E
- [x] **C1:** Replace in-process `import()` with secret-stripped child subprocess (`src/surgery/sandbox-runner.ts`)
- [x] **C2:** Support arbitrary consumer repo verification script (`contractVerifyArgs`)
- [x] **C3:** Add `scripts/verify-github-e2e.ts` with `--confirm-demo-repo` safety guard
- [x] **Checkpoint C**

## Phase D — Nested Drift, Container Packaging & MCP Wedge PoC
- [x] **D1:** Recursive depth-2 nested object leaf flattening + end-to-end `move_path` healing
- [x] **D2:** Multi-stage non-root `Dockerfile`, `.dockerignore`, and `docker-compose.yml`
- [x] **D3:** `McpDriftGuard` PoC (`src/sdk/mcp-drift-guard.ts`) catching silent empty `{}` tool drift
- [x] **Checkpoint D (V2 Complete)**
