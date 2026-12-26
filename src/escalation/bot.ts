import { Octokit } from '@octokit/rest';
import type { DriftEvent } from '../drift/types.js';
import type { DeadLetterRecord } from '../proxy/types.js';
import { sendAlertWebhook, type AlertWebhookOptions } from './webhook-notifier.js';

export interface EscalationIssue {
  issueId: string;
  number: number;
  signature: string;
  endpointKey: string;
  title: string;
  bodyMarkdown: string;
  reason: string;
  severity: 'WARNING' | 'CRITICAL';
  occurrences: number;
  firstSeenAt: string;
  lastSeenAt: string;
  status: 'open' | 'resolved';
  mode: 'github' | 'local';
  url: string;
  deadLetterId?: string;
}

export interface EscalationBotOptions {
  maxHourlyIssuesPerEndpoint?: number;
  maxTrackedIssues?: number;
  github?: {
    token: string;
    owner: string;
    repo: string;
  };
  alertWebhook?: AlertWebhookOptions;
  onWebhookFailure?: (info: { issueNumber: number; endpointKey: string; reason: string }) => void;
}

/**
 * Neutralize untrusted HTML tags and @mentions before placing upstream-derived
 * text inside GitHub Issue Markdown bodies (OWASP LLM01).
 */
export function escapeUntrustedMarkdown(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/@([A-Za-z0-9_\-]+)/g, '@\u200b$1')
    .replace(/\[([^\]]+)\]\(([^)]+)\)/g, '$1 ($2)');
}

export class EscalationBot {
  private readonly maxHourlyIssuesPerEndpoint: number;
  private readonly maxTrackedIssues: number;
  private readonly github?: { token: string; owner: string; repo: string };
  private readonly alertWebhook?: AlertWebhookOptions;
  private readonly onWebhookFailure?: (info: { issueNumber: number; endpointKey: string; reason: string }) => void;
  private readonly octokit?: Octokit;
  private readonly issuesBySignature = new Map<string, EscalationIssue>();
  private readonly inFlightBySignature = new Map<
    string,
    Promise<{ issue: EscalationIssue; deduplicated: boolean; rateLimited?: boolean }>
  >();
  private readonly endpointIssueTimestamps = new Map<string, number[]>();
  private nextIssueNumber = 1;

  constructor(options: EscalationBotOptions = {}) {
    this.maxHourlyIssuesPerEndpoint = options.maxHourlyIssuesPerEndpoint ?? 5;
    this.maxTrackedIssues = Math.max(10, options.maxTrackedIssues ?? 500);
    this.github = options.github;
    this.alertWebhook = options.alertWebhook;
    this.onWebhookFailure = options.onWebhookFailure;
    if (options.github) {
      this.octokit = new Octokit({ auth: options.github.token });
    }
  }

  private isRateLimited(endpointKey: string, nowMs: number): boolean {
    const oneHourAgo = nowMs - 60 * 60 * 1000;
    const history = (this.endpointIssueTimestamps.get(endpointKey) ?? []).filter((ts) => ts >= oneHourAgo);
    this.endpointIssueTimestamps.set(endpointKey, history);
    return history.length >= this.maxHourlyIssuesPerEndpoint;
  }

  private buildBody(drift: DriftEvent, reason: string, deadLetter?: DeadLetterRecord): string {
    const safeReason = escapeUntrustedMarkdown(reason);
    const safeField = escapeUntrustedMarkdown(
      drift.semanticDetails?.field ?? (drift.removedPaths.map((p) => p.path).join(', ') || 'payload')
    );
    const safeSample = escapeUntrustedMarkdown(JSON.stringify(drift.sanitizedSample, null, 2));
    const lines = [
      `## Airbag Escalation — Do Not Auto-Heal`,
      ``,
      `- **Endpoint:** \`${escapeUntrustedMarkdown(drift.endpointKey)}\``,
      `- **Drift Kind:** \`${drift.kind}\``,
      `- **Severity:** \`${drift.severity}\``,
      `- **Target Field:** \`${safeField}\``,
      `- **Reason:** ${safeReason}`,
    ];

    if (drift.semanticDetails) {
      const sd = drift.semanticDetails;
      lines.push(
        ``,
        `### Semantic Invariant Details`,
        `- Stratum: \`${escapeUntrustedMarkdown(sd.stratum ?? 'default')}\``,
        ...(sd.baselineMedian !== undefined ? [`- Baseline Median: \`${sd.baselineMedian}\``] : []),
        ...(sd.observedValue !== undefined ? [`- Observed Value: \`${sd.observedValue}\``] : []),
        ...(sd.ratio !== undefined ? [`- Observed Ratio: \`${sd.ratio}x\``] : []),
        ...(sd.errorValueSummary ? [`- Error Envelope Summary: \`${escapeUntrustedMarkdown(sd.errorValueSummary)}\``] : [])
      );
    }

    if (deadLetter) {
      lines.push(
        ``,
        `### Mutation Safety (No Double-Charge)`,
        `- Sent terminal header: \`X-Airbag-No-Retry: true\``,
        `- Dead-letter audit ID: \`${deadLetter.id}\``,
        `- Action required: reconcile upstream transaction state before retrying.`
      );
    }

    lines.push(
      ``,
      `### Tokenized Payload Snapshot (No Raw PII/Secrets)`,
      '```json',
      safeSample,
      '```'
    );

    return lines.join('\n');
  }

  async escalate(input: {
    drift: DriftEvent;
    reason: string;
    deadLetter?: DeadLetterRecord;
  }): Promise<{ issue: EscalationIssue; deduplicated: boolean; rateLimited?: boolean }> {
    const { drift, reason, deadLetter } = input;
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();

    // 1. Fingerprint deduplication (prevents alert/Issue storms!)
    const existing = this.issuesBySignature.get(drift.signature);
    if (existing) {
      existing.occurrences++;
      existing.lastSeenAt = nowIso;
      if (deadLetter) existing.deadLetterId = deadLetter.id;
      return { issue: existing, deduplicated: true };
    }

    // 1b. Coalesce concurrent identical escalations before the first await.
    const inFlight = this.inFlightBySignature.get(drift.signature);
    if (inFlight) {
      const res = await inFlight;
      const settled = this.issuesBySignature.get(drift.signature);
      if (settled) {
        settled.occurrences++;
        settled.lastSeenAt = new Date().toISOString();
        if (deadLetter) settled.deadLetterId = deadLetter.id;
        return { issue: settled, deduplicated: true };
      }
      return { ...res, deduplicated: true };
    }

    const run = async (): Promise<{ issue: EscalationIssue; deduplicated: boolean; rateLimited?: boolean }> => {
      // 2. Per-endpoint hourly cap (OWASP LLM10)
      if (this.isRateLimited(drift.endpointKey, nowMs)) {
        const fallbackNumber = this.nextIssueNumber++;
        const limited: EscalationIssue = {
          issueId: `rate_limited_${fallbackNumber}`,
          number: fallbackNumber,
          signature: drift.signature,
          endpointKey: drift.endpointKey,
          title: escapeUntrustedMarkdown(`[Rate-Limited] ${drift.endpointKey} ${drift.kind}`),
          bodyMarkdown: escapeUntrustedMarkdown(`Hourly cap reached for ${drift.endpointKey}. ${reason}`),
          reason,
          severity: drift.severity === 'CRITICAL' ? 'CRITICAL' : 'WARNING',
          occurrences: 1,
          firstSeenAt: nowIso,
          lastSeenAt: nowIso,
          status: 'open',
          mode: 'local',
          url: `#rate-limited-${fallbackNumber}`,
          deadLetterId: deadLetter?.id,
        };
        return { issue: limited, deduplicated: false, rateLimited: true };
      }

      const safeTitle = escapeUntrustedMarkdown(
        `[Airbag ${drift.severity}] ${drift.endpointKey}: ${drift.kind}${drift.semanticDetails?.ratio ? ` (${drift.semanticDetails.ratio}x)` : ''}`
      );
      const bodyMarkdown = this.buildBody(drift, reason, deadLetter);

      let mode: 'github' | 'local' = 'local';
      let issueNumber = this.nextIssueNumber++;
      let url = `#issue-${issueNumber}`;

      if (this.octokit && this.github) {
        try {
          const created = await this.octokit.issues.create({
            owner: this.github.owner,
            repo: this.github.repo,
            title: safeTitle,
            body: bodyMarkdown,
            labels: ['airbag-escalation', 'do-not-auto-heal'],
          });
          mode = 'github';
          issueNumber = created.data.number;
          url = created.data.html_url;
        } catch {
          // Offline / Wi-Fi drop fallback: keep structured local issue so demo never crashes.
          mode = 'local';
        }
      }

      const issue: EscalationIssue = {
        issueId: `issue_${issueNumber}`,
        number: issueNumber,
        signature: drift.signature,
        endpointKey: drift.endpointKey,
        title: safeTitle,
        bodyMarkdown,
        reason,
        severity: drift.severity === 'CRITICAL' ? 'CRITICAL' : 'WARNING',
        occurrences: 1,
        firstSeenAt: nowIso,
        lastSeenAt: nowIso,
        status: 'open',
        mode,
        url,
        deadLetterId: deadLetter?.id,
      };

      if (!this.issuesBySignature.has(drift.signature) && this.issuesBySignature.size >= this.maxTrackedIssues) {
        const oldest = this.issuesBySignature.keys().next().value;
        if (oldest !== undefined) this.issuesBySignature.delete(oldest);
      }
      this.issuesBySignature.set(drift.signature, issue);
      if (!this.endpointIssueTimestamps.has(drift.endpointKey) && this.endpointIssueTimestamps.size >= 200) {
        const oldestEp = this.endpointIssueTimestamps.keys().next().value;
        if (oldestEp !== undefined) this.endpointIssueTimestamps.delete(oldestEp);
      }
      const history = this.endpointIssueTimestamps.get(drift.endpointKey) ?? [];
      history.push(nowMs);
      this.endpointIssueTimestamps.set(drift.endpointKey, history);

      // Send outbound alert webhook ONLY on newly created issues (never on deduplicated repeats!)
      if (this.alertWebhook) {
        const webhookResult = await sendAlertWebhook(this.alertWebhook, {
          issueNumber: issue.number,
          title: issue.title,
          severity: issue.severity,
          endpointKey: escapeUntrustedMarkdown(issue.endpointKey),
          reason: escapeUntrustedMarkdown(reason),
          url: issue.url,
        });
        if (!webhookResult.sent) {
          this.onWebhookFailure?.({
            issueNumber: issue.number,
            endpointKey: escapeUntrustedMarkdown(issue.endpointKey),
            reason: webhookResult.reason ?? 'unknown webhook delivery error',
          });
        }
      }

      return { issue, deduplicated: false };
    };

    const promise = run();
    this.inFlightBySignature.set(drift.signature, promise);
    try {
      return await promise;
    } finally {
      if (this.inFlightBySignature.get(drift.signature) === promise) {
        this.inFlightBySignature.delete(drift.signature);
      }
    }
  }

  hydrateIssues(issues: EscalationIssue[]): void {
    this.issuesBySignature.clear();
    let maxNum = 0;
    for (const issue of issues) {
      if (!issue || typeof issue !== 'object' || typeof issue.signature !== 'string' || typeof issue.number !== 'number') {
        continue;
      }
      this.issuesBySignature.set(issue.signature, issue);
      if (issue.number > maxNum) maxNum = issue.number;
    }
    this.nextIssueNumber = maxNum + 1;
  }

  listIssues(): EscalationIssue[] {
    return [...this.issuesBySignature.values()].sort((a, b) => b.number - a.number);
  }

  getIssue(issueId: string): EscalationIssue | undefined {
    for (const issue of this.issuesBySignature.values()) {
      if (issue.issueId === issueId) return issue;
    }
    return undefined;
  }

  reset(): void {
    this.issuesBySignature.clear();
    this.inFlightBySignature.clear();
    this.endpointIssueTimestamps.clear();
    this.nextIssueNumber = 1;
  }
}
