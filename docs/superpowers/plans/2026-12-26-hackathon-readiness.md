# Airbag + Surgery — Hackathon Readiness Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Eliminate the 4 live-demo risks identified in the Dec 25 readiness review and add a 1-click guided 4-act demo + KitBreeze Round 1–3 pitch package while keeping every `CONSTRAINTS.md` invariant green.

**Architecture:** Harden the container runtime (`Dockerfile` + `render.yaml`) so `git worktree` Surgery PR #1/#2 work in Docker/Render, protect `PUT /api/policy` on unauthenticated shared demos via `PUBLIC_DEMO_READONLY_POLICY=true`, elevate **Reset Demo** and a **1-Click 4-Act Guided Demo** into the top bar with accurate `LOCAL WORKTREE · ZERO SECRETS` status copy, and document verified Round 1–3 hackathon assets.

**Tech Stack:** TypeScript, Fastify, React 19, Vite, Vitest, Docker, Git worktrees.

## Global Constraints

- Zero LLM calls in the runtime hot path (`airbag_llm_hot_path_calls_total 0`).
- Zero new suppression comments (`@ts-ignore`, `@ts-expect-error`, `eslint-disable`, `as any`, `as unknown as`).
- Zero unimplemented stubs or skipped/deleted tests.
- Root + `demo-checkout` `tsc --noEmit` must exit 0.
- Main UI JS bundle size (gzip) must stay within +15% of `75.77 kB` (`<= 87.1 kB` gzip).
- `npm audit --omit=dev` must remain 0 known vulnerabilities.

## Review Focus

- `PUT /api/policy` when `PUBLIC_DEMO_READONLY_POLICY=true` AND `AIRBAG_ADMIN_TOKEN` is set: Bearer-authenticated admin requests must still be allowed.
- `PUT /api/policy` when `PUBLIC_DEMO_READONLY_POLICY=true` AND `AIRBAG_ADMIN_TOKEN` is unset: `GET /api/policy` remains readable while `PUT /api/policy` returns `403 DEMO_POLICY_LOCKED` and logs a denied audit event.
- `Dockerfile` Stage 2 running as non-root `USER node`: `git init -b main`, `safe.directory`, and `chown` must allow `git worktree add` and `git rm` without dubious-ownership or permission errors.
- `POST /api/demo/reset` after Act 2/3 cleanly restores Act 0 (`lastResponse: null`, `activeRules: []`, `issues: []`, `pullRequests: []`) so concurrent judges can reset from the top bar.
- Guided 4-Act Demo runs only existing endpoints sequentially (`reset → Act 0 → Act 1 → Act 2 → Act 1 recovery → PR #1 → Drain → PR #2 Merge`) and surfaces errors cleanly without leaving `busy` stuck.

---

### Task 1: Public Demo Policy Lock (`PUBLIC_DEMO_READONLY_POLICY`)

**Files:**
- Modify: `src/server/index.ts` (`createControlPlaneServer` options, `ControlPlaneSnapshot`, `PUT /api/policy`)
- Modify: `web/src/types.ts` (`publicDemoReadonlyPolicy?: boolean`)
- Modify: `web/src/components/OpsPanel.tsx` (read-only notice & disabled save button when locked)
- Modify: `.env.example` (document `PUBLIC_DEMO_READONLY_POLICY=false`)
- Test: `tests/e2e/hackathon-readiness.test.ts`

**Interfaces:**
- Produces: `ControlPlaneSnapshot.publicDemoReadonlyPolicy?: boolean` and `createControlPlaneServer({ publicDemoReadonlyPolicy?: boolean })`

- [ ] **Step 1: Write the failing test**
  Create `tests/e2e/hackathon-readiness.test.ts` testing:
  1. `publicDemoReadonlyPolicy: true` without `adminToken` returns `403 DEMO_POLICY_LOCKED` on `PUT /api/policy` and `200` on `GET /api/policy`, while recording a `denied` audit entry.
  2. `publicDemoReadonlyPolicy: true` with `adminToken` allows `PUT /api/policy` when valid `Authorization: Bearer ...` header is sent.
- [ ] **Step 2: Run test to verify it fails**
  Run: `npx vitest run tests/e2e/hackathon-readiness.test.ts`
  Expected: FAIL (`PUT /api/policy` returns 200 instead of 403).
- [ ] **Step 3: Implement `publicDemoReadonlyPolicy` guard in `src/server/index.ts`, `web/src/types.ts`, `web/src/components/OpsPanel.tsx`, and `.env.example`**
- [ ] **Step 4: Run test to verify it passes**
  Run: `npx vitest run tests/e2e/hackathon-readiness.test.ts`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git commit -m "feat(security): lock PUT /api/policy on shared public demos"`

---

### Task 2: Docker & Render Runtime Act 3 `git worktree` Hardening

**Files:**
- Modify: `Dockerfile`
- Create: `render.yaml`
- Test: `tests/e2e/hackathon-readiness.test.ts`

**Interfaces:**
- Produces: Docker runtime with `git` installed, `/app` initialized on `main`, `safe.directory /app`, writable `/app/.git`, `/app/.airbag-state`, `/app/.airbag-worktrees`, `/app/shims`, `/app/demo-checkout` for `USER node`, plus `render.yaml`.

- [ ] **Step 1: Write the failing test**
  Add a test in `tests/e2e/hackathon-readiness.test.ts` verifying `Dockerfile` installs `git` in Stage 2, initializes git on `main` with `demo-checkout`, `airbag.policy.yaml`, `package.json`, and `tsconfig.json`, sets `safe.directory`, and `chown`s `.git` and `.airbag-worktrees` to `node:node`.
- [ ] **Step 2: Run test to verify it fails**
  Run: `npx vitest run tests/e2e/hackathon-readiness.test.ts`
  Expected: FAIL (`Dockerfile` missing `git` and `git init`).
- [ ] **Step 3: Update `Dockerfile` and create `render.yaml`**
- [ ] **Step 4: Run test to verify it passes**
  Run: `npx vitest run tests/e2e/hackathon-readiness.test.ts`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git commit -m "fix(docker): initialize git repo and worktree permissions for Act 3 Surgery"`

---

### Task 3: Top-Bar `Reset Demo`, `LOCAL WORKTREE · ZERO SECRETS` Badge & 1-Click Guided Demo

**Files:**
- Modify: `web/src/App.tsx`
- Modify: `web/src/styles.css`
- Test: `tests/e2e/hackathon-readiness.test.ts`

**Interfaces:**
- Consumes: `api.resetDemo()`, `api.setMode()`, `api.pay()`, `api.runPr1()`, `api.runDrain()`, `api.mergePr2()`

- [ ] **Step 1: Write the failing test**
  Add tests in `tests/e2e/hackathon-readiness.test.ts` verifying:
  1. `POST /api/demo/reset` cleanly restores `ACT_0_BASELINE` with `lastResponse === null` and empty `activeRules`, `issues`, and `pullRequests` after Act 2/3 state.
  2. `web/src/App.tsx` renders top-bar `Reset Demo`, `Run Guided Demo`, and `LOCAL WORKTREE · ZERO SECRETS` pill copy.
- [ ] **Step 2: Run test to verify it fails**
  Run: `npx vitest run tests/e2e/hackathon-readiness.test.ts`
  Expected: FAIL (App.tsx missing `LOCAL WORKTREE · ZERO SECRETS` and top-bar `Reset Demo` / `Run Guided Demo`).
- [ ] **Step 3: Update `web/src/App.tsx` and `web/src/styles.css`**
- [ ] **Step 4: Run test & build to verify pass + bundle size**
  Run: `npx vitest run tests/e2e/hackathon-readiness.test.ts && npm run build`
  Expected: PASS and UI JS gzip <= 87.1 kB.
- [ ] **Step 5: Commit**
  `git commit -m "feat(ui): add top-bar Reset Demo, Guided 4-Act Demo, and Zero-Secrets badge"`

---

### Task 4: KitBreeze Hackathon Pitch Package & Full Verification

**Files:**
- Create: `docs/HACKATHON-PITCH.md`

- [ ] **Step 1: Write `docs/HACKATHON-PITCH.md`**
  Include verified Round 1 competitor pricing matrix (`Postman`, `Speakeasy`, `Kong Konnect`), Round 2 90-second LinkedIn script, KitBreeze official 6-slide PPT outline, and 3 Q&A counters.
- [ ] **Step 2: Run full verification suite**
  Run: `npm run typecheck && npm run test:serial && npm run test:checkout && npm run build && npm run bench` and `npm audit --omit=dev`.
- [ ] **Step 3: Commit docs**
  `git commit -m "docs: add KitBreeze Round 1-3 pitch deck, competitor matrix, and demo script"`
