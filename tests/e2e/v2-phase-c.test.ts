import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { DriftDetector } from '../../src/drift/detector.js';
import { parsePolicyYaml } from '../../src/policy/loader.js';
import { synthesizeShim } from '../../src/shim/synthesizer.js';
import { SurgeryEngine } from '../../src/surgery/engine.js';
import { buildSanitizedChildEnv, runCustomContractVerify } from '../../src/surgery/sandbox-runner.js';

const BASE_POLICY = parsePolicyYaml(readFileSync(resolve(process.cwd(), 'airbag.policy.yaml'), 'utf8'));

describe('V2 Phase C — Secret-Isolated Surgery Sandbox & Generic Repo Adapter', () => {
  it('C1: strips all secrets from child env while passing Surgery PR #1 contract replay in subprocess', async () => {
    const dirtyEnv: NodeJS.ProcessEnv = {
      PATH: '/usr/bin',
      HOME: '/home/node',
      NODE_ENV: 'test',
      GITHUB_TOKEN: 'ghp_super_secret',
      OPENAI_API_KEY: 'sk-super-secret',
      AIRBAG_ADMIN_TOKEN: 'adm_super_secret',
      AWS_SECRET_ACCESS_KEY: 'aws_secret',
    };
    const clean = buildSanitizedChildEnv(dirtyEnv);
    expect(clean.PATH).toBe('/usr/bin');
    expect(clean.HOME).toBe('/home/node');
    expect(clean.NODE_ENV).toBe('test');
    expect(clean.GITHUB_TOKEN).toBeUndefined();
    expect(clean.OPENAI_API_KEY).toBeUndefined();
    expect(clean.AIRBAG_ADMIN_TOKEN).toBeUndefined();
    expect(clean.AWS_SECRET_ACCESS_KEY).toBeUndefined();

    // Real Surgery PR #1 run with fake secrets in parent process.env
    const v1 = {
      charge_id: 'ch_sb_1',
      status: 'paid',
      amount: 49.99,
      currency: 'USD',
      user_phone: '+1-555-0198',
      created_at: 1735130000,
    };
    const v2 = {
      data: {
        charge_id: 'ch_sb_1',
        status: 'paid',
        amount: 49.99,
        currency: 'USD',
        customer_mobile: '+1-555-0198',
        created_at: 1735130000,
      },
    };
    const detector = new DriftDetector();
    detector.seedBaseline('POST /v1/charge', [v1], 200);
    const drift = detector
      .observe('POST /v1/charge', v2, { statusCode: 200, routeMovedTo: '/v2/payments/charge' })
      .find((e) => e.kind === 'structural_drift')!;
    const synth = synthesizeShim({
      policy: BASE_POLICY,
      drift,
      baselineCohort: detector.getBaselineCohort('POST /v1/charge')!,
      v2Samples: [v2],
    });
    expect(synth.status).toBe('compiled');
    if (synth.status !== 'compiled') return;

    const engine = new SurgeryEngine({ repoRoot: process.cwd() });
    const pr1 = await engine.runPr1Migration({ rule: synth.rule, v2Sample: v2 });
    expect(pr1.checks.v2ContractPassed).toBe(true);
    expect(pr1.checks.v2ContractOutput).toContain('PASS:');
    expect(pr1.checks.v2ContractOutput).toContain('X-Airbag-Schema-Version: v2');
  });

  it('C2: custom contractVerifyArgs rejects shell metacharacters and executes scripts with stripped env', () => {
    const dir = mkdtempSync(join(tmpdir(), 'airbag-v2c-'));
    try {
      const rejected = runCustomContractVerify({
        cwd: dir,
        args: ['verify.mjs; rm -rf /'],
      });
      expect(rejected.passed).toBe(false);
      expect(rejected.output).toContain('shell metacharacter');

      const scriptPath = join(dir, 'verify.mjs');
      writeFileSync(
        scriptPath,
        [
          "const leaked = ['GITHUB_TOKEN', 'OPENAI_API_KEY', 'AIRBAG_ADMIN_TOKEN'].filter((k) => Boolean(process.env[k]));",
          'if (leaked.length > 0) { console.error("LEAKED:" + leaked.join(",")); process.exit(1); }',
          'console.log("ISOLATED_OK");',
        ].join('\n'),
        'utf8'
      );

      const res = runCustomContractVerify({
        cwd: dir,
        args: [scriptPath],
        env: {
          ...process.env,
          GITHUB_TOKEN: 'ghp_must_strip',
          OPENAI_API_KEY: 'sk-must-strip',
          AIRBAG_ADMIN_TOKEN: 'adm_must_strip',
        },
      });
      expect(res.passed).toBe(true);
      expect(res.output).toContain('ISOLATED_OK');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
