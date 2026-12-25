# Pilot & External Setup Checklist (5 Minutes)

Everything local in **Airbag + Surgery `v2.0.0`** is built, verified (`134/134` tests, `0` audit vulnerabilities), and tagged. Complete these three steps when you are ready to connect external infrastructure.

## 1. Push to GitHub & Run CI (Includes `docker build`)
Create an empty repository on GitHub, then push `main` and the `v2.0.0` tag:

```powershell
git remote add origin https://github.com/<your-user>/<your-repo>.git
git push -u origin main --tags
```

GitHub Actions (`.github/workflows/ci.yml`) automatically runs typecheck, all tests, UI build, benchmark, `npm audit --omit=dev`, and `docker build -t airbag-surgery:ci .`.

## 2. Live GitHub Issue + PR #1 / PR #2 Verification
1. Create a **throwaway** demo repo on GitHub.
2. Create a free fine-grained Personal Access Token (GitHub Settings → Developer settings → Personal access tokens → Fine-grained tokens) scoped ONLY to that demo repo:
   - `Contents`: Read and write
   - `Pull requests`: Read and write
   - `Issues`: Read and write
   - **Do NOT grant `Workflows`.**
3. Run:

```powershell
$env:GITHUB_TOKEN="<your-pat>"
$env:GITHUB_OWNER="<your-user>"
$env:GITHUB_REPO="<throwaway-demo-repo>"
npx tsx scripts/verify-github-e2e.ts --confirm-demo-repo
```

Confirm 1 deduplicated Issue (`occurrences=2`), PR #1, and PR #2 open with **0 auto-merges**.

## 3. Run a 2-Week Shadow Pilot on One Real Staging API
1. Add your staging API origin to `upstream_allowlist` in `airbag.policy.yaml`.
2. Export 50+ healthy JSON response samples into `seed.json` (keyed by endpoint, e.g. `{ "POST /v1/charge": [...] }`).
3. Start the compiled standalone proxy in shadow mode:

```powershell
$env:AIRBAG_ADMIN_TOKEN="<strong-random-secret>"
node dist/cli/cli.js proxy `
  --policy airbag.policy.yaml `
  --upstream https://<your-staging-api> `
  --shadow `
  --seed seed.json `
  --state .airbag-state/pilot-state.json
```

4. Check `/_airbag/health` (public) and scrape `/_airbag/metrics` + `/_airbag/shadow-report?format=markdown` with `Authorization: Bearer <token>`.
5. Promote rules explicitly via `POST /_airbag/shadow/promote` only after reviewing the shadow report.
