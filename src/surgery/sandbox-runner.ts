import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, realpathSync } from 'node:fs';
import { dirname, extname, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const ALLOWED_CHILD_ENV_KEYS = new Set([
  'PATH',
  'PATHEXT',
  'SYSTEMROOT',
  'HOME',
  'USERPROFILE',
  'TMPDIR',
  'TEMP',
  'TMP',
  'NODE_ENV',
]);

const ALLOWED_SCRIPT_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts']);
const SHELL_META_RE = /[;&|`$<>\r\n]/;

/**
 * Construct a strict allowlisted environment for child verification subprocesses.
 * Guarantees secrets like GITHUB_TOKEN, OPENAI_API_KEY, and AIRBAG_ADMIN_TOKEN
 * are never visible inside patched consumer code.
 */
export function buildSanitizedChildEnv(sourceEnv: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const sanitized: Record<string, string> = {};
  for (const [key, value] of Object.entries(sourceEnv)) {
    if (typeof value !== 'string') continue;
    const upper = key.toUpperCase();
    if (ALLOWED_CHILD_ENV_KEYS.has(upper)) {
      sanitized[upper] = value;
    }
  }
  return sanitized;
}

export interface SandboxReplayInput {
  repoRoot: string;
  serviceFile: string;
  capabilityHeader: string;
  newField: string;
  unwrapKey: string | null;
  v2Sample: Record<string, unknown>;
  timeoutMs?: number;
  env?: NodeJS.ProcessEnv;
}

/**
 * Execute migrated v2 contract replay inside an isolated, secret-stripped child Node
 * subprocess instead of importing patched consumer code into the control-plane process.
 */
export function runContractReplayInSandbox(input: SandboxReplayInput): { passed: boolean; output: string } {
  const tsxCli = resolve(input.repoRoot, 'node_modules/tsx/dist/cli.mjs');
  const here = dirname(fileURLToPath(import.meta.url));
  const workerTs = resolve(here, 'sandbox-worker.ts');
  const workerPath = existsSync(workerTs) ? workerTs : resolve(here, 'sandbox-worker.js');
  const childEnv = buildSanitizedChildEnv(input.env ?? process.env);
  const nonce = `ab_${randomBytes(12).toString('hex')}`;
  const prefix = `${nonce}:`;

  try {
    const stdout = execFileSync(process.execPath, ['--max-old-space-size=192', tsxCli, workerPath], {
      cwd: input.repoRoot,
      env: childEnv,
      input: JSON.stringify({
        nonce,
        serviceFile: input.serviceFile,
        capabilityHeader: input.capabilityHeader,
        newField: input.newField,
        unwrapKey: input.unwrapKey,
        v2Sample: input.v2Sample,
      }),
      encoding: 'utf8',
      stdio: ['pipe', 'pipe', 'pipe'],
      timeout: input.timeoutMs ?? 15000,
    });
    const lastLine = stdout.trim().split(/\r?\n/).pop() ?? '';
    if (!lastLine.startsWith(prefix)) {
      return { passed: false, output: 'Sandbox contract replay rejected: missing integrity nonce on worker output' };
    }
    const parsed = JSON.parse(lastLine.slice(prefix.length)) as { passed: boolean; output: string };
    return { passed: Boolean(parsed.passed), output: String(parsed.output) };
  } catch (err) {
    const e = err as { stdout?: string; stderr?: string; message?: string };
    const stdoutTrim = (e.stdout ?? '').trim();
    if (stdoutTrim) {
      const lastLine = stdoutTrim.split(/\r?\n/).pop() ?? '';
      if (lastLine.startsWith(prefix)) {
        try {
          const parsed = JSON.parse(lastLine.slice(prefix.length)) as { passed?: boolean; output?: string };
          if (typeof parsed.output === 'string') {
            return { passed: Boolean(parsed.passed), output: parsed.output };
          }
        } catch {
          // Fall through to diagnostic output
        }
      }
    }
    const out = [e.stdout, e.stderr, e.message].filter(Boolean).join('\n').trim();
    return { passed: false, output: `Sandbox contract replay failed: ${out || 'unknown error'}` };
  }
}

export interface CustomVerifyInput {
  cwd: string;
  args: string[];
  timeoutMs?: number;
  env?: NodeJS.ProcessEnv;
}

/**
 * Execute an arbitrary consumer-repo Node verification script via array-only execFileSync.
 * Blocks shell metacharacters, Node CLI flags (e.g. --env-file, -e, -r, --import), and
 * script paths escaping `input.cwd`.
 */
export function runCustomContractVerify(input: CustomVerifyInput): { passed: boolean; output: string } {
  if (!Array.isArray(input.args) || input.args.length === 0) {
    return { passed: false, output: 'contractVerifyArgs must be a non-empty string array' };
  }
  for (const arg of input.args) {
    if (typeof arg !== 'string' || arg.length === 0) {
      return { passed: false, output: 'contractVerifyArgs entries must be non-empty strings' };
    }
    if (SHELL_META_RE.test(arg)) {
      return { passed: false, output: `Rejected unsafe shell metacharacter in contractVerifyArgs: ${arg}` };
    }
  }

  const scriptArg = input.args[0]!;
  if (scriptArg.startsWith('-')) {
    return {
      passed: false,
      output: `Rejected Node CLI flag in contractVerifyArgs[0]: ${scriptArg} (must be a script path inside cwd)`,
    };
  }
  const ext = extname(scriptArg).toLowerCase();
  if (!ALLOWED_SCRIPT_EXTS.has(ext)) {
    return {
      passed: false,
      output: `Rejected unsupported script extension in contractVerifyArgs[0]: ${scriptArg}`,
    };
  }
  const candidatePath = resolve(input.cwd, scriptArg);
  if (!existsSync(candidatePath) || !existsSync(input.cwd)) {
    return { passed: false, output: `Verification script not found: ${scriptArg}` };
  }
  const realCwd = realpathSync(input.cwd);
  const realScript = realpathSync(candidatePath);
  const cwdPrefix = realCwd.endsWith(sep) ? realCwd : realCwd + sep;
  if (!realScript.startsWith(cwdPrefix)) {
    return {
      passed: false,
      output: `Rejected script path escaping cwd: ${scriptArg}`,
    };
  }

  try {
    const stdout = execFileSync(process.execPath, [realScript, ...input.args.slice(1)], {
      cwd: realCwd,
      env: buildSanitizedChildEnv(input.env ?? process.env),
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: input.timeoutMs ?? 15000,
    });
    const summary = stdout.trim() || 'custom verification exited 0';
    return { passed: true, output: `PASS: ${summary.slice(0, 300)}` };
  } catch (err) {
    const e = err as { stdout?: string; stderr?: string; message?: string };
    const out = [e.stdout, e.stderr, e.message].filter(Boolean).join('\n').trim();
    return { passed: false, output: `Custom verification failed: ${out || 'non-zero exit'}` };
  }
}
