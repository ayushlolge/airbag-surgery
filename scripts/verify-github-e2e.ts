import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { DriftDetector } from '../src/drift/detector.js';
import { EscalationBot } from '../src/escalation/bot.js';
import { parsePolicyYaml } from '../src/policy/loader.js';
import { synthesizeShim } from '../src/shim/synthesizer.js';
import { SurgeryEngine } from '../src/surgery/engine.js';

function printHelp(): void {
  console.log(
    [
      'Airbag + Surgery — Live GitHub E2E Verification Harness',
      '',
      'Usage:',
      '  npx tsx scripts/verify-github-e2e.ts --confirm-demo-repo',
      '',
      'Required environment variables:',
      '  GITHUB_TOKEN        Fine-grained PAT (Contents: RW, Pull requests: RW, Issues: RW — NO Workflows)',
      '  GITHUB_OWNER        GitHub username or org owning the throwaway demo repo',
      '  GITHUB_REPO         Throwaway demo repository name',
      '',
      'Optional:',
      '  GITHUB_BASE_BRANCH  Base branch name (default: main)',
      '',
      'Safety:',
      '  - Refuses to run without --confirm-demo-repo',
      '  - NEVER auto-merges PR #1 or PR #2',
    ].join('\n')
  );
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.includes('--help') || args.includes('-h')) {
    printHelp();
    process.exit(0);
  }
  if (!args.includes('--confirm-demo-repo')) {
    console.error('Refusing to run against GitHub without explicit --confirm-demo-repo flag.');
    printHelp();
    process.exit(2);
  }

  const token = process.env.GITHUB_TOKEN?.trim();
  const owner = process.env.GITHUB_OWNER?.trim();
  const repo = process.env.GITHUB_REPO?.trim();
  const baseBranch = process.env.GITHUB_BASE_BRANCH?.trim() || 'main';

  if (!token || !owner || !repo) {
    console.error('Missing required env vars: GITHUB_TOKEN, GITHUB_OWNER, GITHUB_REPO.');
    console.error('Required fine-grained PAT scopes: Contents: RW, Pull requests: RW, Issues: RW (NO Workflows).');
    process.exit(2);
  }

  console.log(`Starting live GitHub E2E verification against ${owner}/${repo} (base: ${baseBranch})...`);

  const policy = parsePolicyYaml(readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8'));
  const v1 = {
    charge_id: 'ch_e2e_1',
    status: 'paid',
    amount: 49.99,
    currency: 'USD',
    user_phone: '+1-555-0198',
    created_at: 1735130000,
  };
  const v2 = {
    data: {
      charge_id: 'ch_e2e_1',
      status: 'paid',
      amount: 49.99,
      currency: 'USD',
      customer_mobile: '+1-555-0198',
      created_at: 1735130000,
    },
  };

  // 1. Issue creation + deduplication check
  const bot = new EscalationBot({ github: { token, owner, repo } });
  const driftEvent = {
    eventId: `e2e_${Date.now()}`,
    signature: `e2e_sig_${Date.now().toString(36)}`,
    endpointKey: 'POST /v1/charge',
    kind: 'semantic_magnitude' as const,
    severity: 'CRITICAL' as const,
    timestamp: new Date().toISOString(),
    baselineCohortId: 'v1',
    observedCohortId: 'v2.1',
    envelopeDetected: null,
    routeMovedTo: null,
    removedPaths: [],
    addedPaths: [],
    typeChanges: [],
    sanitizedSample: { amount: 4999, currency: 'USD' },
  };
  const res1 = await bot.escalate({ drift: driftEvent, reason: 'Live E2E 100x money bug probe' });
  const res2 = await bot.escalate({ drift: driftEvent, reason: 'Live E2E 100x money bug probe (dedup check)' });
  console.log(`Issue check: mode=${res1.issue.mode} url=${res1.issue.url} occurrences=${res2.issue.occurrences} deduplicated=${res2.deduplicated}`);
  if (res2.issue.occurrences !== 2 || !res2.deduplicated) {
    throw new Error(`Expected deduplicated occurrences=2, got ${res2.issue.occurrences}`);
  }

  // 2. Synthesize deterministic rule for structural migration
  const detector = new DriftDetector();
  detector.seedBaseline('POST /v1/charge', [v1], 200);
  const structural = detector
    .observe('POST /v1/charge', v2, { statusCode: 200, routeMovedTo: '/v2/payments/charge' })
    .find((e) => e.kind === 'structural_drift');
  if (!structural) throw new Error('Expected structural_drift event');

  const synth = synthesizeShim({
    policy,
    drift: structural,
    baselineCohort: detector.getBaselineCohort('POST /v1/charge')!,
    v2Samples: [v2],
  });
  if (synth.status !== 'compiled') throw new Error(`Rule compilation failed: ${synth.details}`);

  // 3. Open PR #1 and PR #2 (never auto-merged!)
  const engine = new SurgeryEngine({
    repoRoot: process.cwd(),
    github: { token, owner, repo, baseBranch },
  });
  const pr1 = await engine.runPr1Migration({ rule: synth.rule, v2Sample: v2 });
  console.log(`PR #1: mode=${pr1.mode} number=${pr1.number} url=${pr1.url}`);

  const pr2 = await engine.runPr2DeleteShim({ rule: synth.rule, pr1, drainDaysElapsed: 14 });
  console.log(`PR #2: mode=${pr2.mode} number=${pr2.number} url=${pr2.url}`);

  console.log('DONE — inspect and close/merge the opened Issue, PR #1, and PR #2 manually in GitHub (0 auto-merges).');
}

main().catch((err) => {
  console.error(`Live GitHub E2E FAILED: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
