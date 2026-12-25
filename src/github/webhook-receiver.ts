import { createHmac, timingSafeEqual } from 'node:crypto';

export function verifyGitHubWebhookSignature(input: {
  rawBody: Buffer | string;
  signatureHeader: string | undefined;
  secret: string;
}): boolean {
  if (!input.secret || !input.signatureHeader) return false;
  if (!input.signatureHeader.startsWith('sha256=')) return false;

  const providedHex = input.signatureHeader.slice('sha256='.length).trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(providedHex)) return false;

  const expectedHex = createHmac('sha256', input.secret)
    .update(typeof input.rawBody === 'string' ? Buffer.from(input.rawBody, 'utf8') : input.rawBody)
    .digest('hex');

  const provided = Buffer.from(providedHex, 'hex');
  const expected = Buffer.from(expectedHex, 'hex');
  return provided.length === expected.length && timingSafeEqual(provided, expected);
}

export interface GitHubPrMergedAction {
  kind: 'pr_merged';
  prNumber: number;
  headBranch: string;
  mergedBy: string;
}

export type ParsedGitHubWebhook =
  | { kind: 'ping' }
  | GitHubPrMergedAction
  | { kind: 'ignored'; reason: string };

/**
 * Parse a signature-verified GitHub webhook payload into a minimal typed event.
 * ONLY `pull_request` events with `action === 'closed'` and `merged === true` trigger
 * downstream PR #2 shim retirement confirmation (human merge required).
 */
export function parseGitHubWebhookEvent(eventName: string | undefined, payload: unknown): ParsedGitHubWebhook {
  const evt = (eventName ?? '').toLowerCase();
  if (evt === 'ping') return { kind: 'ping' };
  if (evt !== 'pull_request') {
    return { kind: 'ignored', reason: `Unsupported event: ${evt || 'unknown'}` };
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { kind: 'ignored', reason: 'Malformed pull_request payload' };
  }
  const obj = payload as {
    action?: unknown;
    pull_request?: {
      number?: unknown;
      merged?: unknown;
      head?: { ref?: unknown };
      merged_by?: { login?: unknown } | null;
    };
  };
  if (obj.action !== 'closed' || obj.pull_request?.merged !== true) {
    return { kind: 'ignored', reason: 'Pull request not closed+merged' };
  }
  const prNumber = typeof obj.pull_request.number === 'number' ? obj.pull_request.number : 0;
  const headBranch = typeof obj.pull_request.head?.ref === 'string' ? obj.pull_request.head.ref : '';
  const mergedBy =
    typeof obj.pull_request.merged_by?.login === 'string' ? obj.pull_request.merged_by.login : 'github-human';

  if (!headBranch) {
    return { kind: 'ignored', reason: 'Missing pull_request.head.ref' };
  }
  return { kind: 'pr_merged', prNumber, headBranch, mergedBy };
}
