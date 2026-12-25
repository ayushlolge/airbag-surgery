# Hosting the Live Interactive Demo (\$0/month)

This repository includes a ready-to-deploy `Dockerfile` (with `git` + a local baseline repo so **Act 0 → Act 1 → Act 2 → Act 3 Surgery PR #1 & PR #2** all run live with zero external tokens) and a [`render.yaml`](../render.yaml) blueprint.

## Option 1 — Render (\$0 Free Tier, Recommended)
1. Sign in at https://dashboard.render.com/ with your GitHub account.
2. Click **New +** → **Blueprint** → select `ayushlolge/airbag-surgery`.
3. Render reads `render.yaml` automatically (`AIRBAG_DEMO_MODE=1`, `HOST=0.0.0.0`, `PORT=3100`, healthcheck `/api/health`).
4. Click **Apply** — in ~2 minutes you'll get a live HTTPS URL like `https://airbag-surgery-demo.onrender.com`.

> **Safety notes for public demos:**
> - **Do NOT** add `GITHUB_TOKEN` or `OPENAI_API_KEY` on a public demo URL (keeps cost at \$0 and prevents spam).
> - `AIRBAG_DEMO_MODE=1` locks `PUT /api/policy` to read-only (`403 DEMO_READONLY_POLICY`) while keeping Checkout, Burst, Chaos, Surgery PR #1, Drain PR #2, Shadow Toggle, and Reset interactive.
> - On Render's free tier, instances spin down after idle traffic and wake on the next request.

## Option 2 — Railway or Fly.io
- **Railway:** **New Project → Deploy from GitHub Repo** → select `ayushlolge/airbag-surgery`, add env var `AIRBAG_DEMO_MODE=1`.
- **Fly.io:** Run `fly launch` in the repo root (detects `Dockerfile`), set `fly secrets set AIRBAG_DEMO_MODE=1`, and deploy on port `3100`.
