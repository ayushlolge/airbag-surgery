# Spec: `escalation-bot` — V1

Module ID: `escalation-bot` | Depends on: `policy-and-privacy`, `drift-detector` | Blueprint refs: §04, §07 (LLM10), §08 (#3, #4), §10 (T5)

## Objective

Handle unsafe, semantic, ambiguous, or policy-denied drift events with **zero silent auto-healing**: enforce fingerprint-based deduplication + cooldown windows (preventing alert/Issue storms), store redacted dead-letter mutation audit records, and open either a real GitHub Issue via Octokit (when `GITHUB_TOKEN`, `GITHUB_OWNER`, `GITHUB_REPO` are configured) or a structured local Issue record (when offline).

## Public Interfaces

```ts
// src/escalation/bot.ts
export interface EscalationIssue {
  issueId: string;           // e.g. "issue_1" or GitHub "#12"
  number: number;            // monotonic local or GitHub issue number
  signature: string;         // dedup key
  endpointKey: string;
  title: string;
  bodyMarkdown: string;      // escaped/sanitized markdown (no raw HTML/mentions)
  reason: string;
  severity: 'WARNING' | 'CRITICAL';
  occurrences: number;       // incremented on duplicate events instead of opening new issue!
  firstSeenAt: string;
  lastSeenAt: string;
  status: 'open' | 'resolved';
  mode: 'github' | 'local';
  url: string;               // real GitHub URL or local preview URL "#issue-<n>"
  deadLetterId?: string;
}

export interface EscalationBotOptions {
  cooldownMs?: number;       // default 300_000 (5 min) for duplicate alerts
  maxHourlyIssuesPerEndpoint?: number; // default 5
  github?: {
    token: string;
    owner: string;
    repo: string;
  };
}

export class EscalationBot {
  constructor(options?: EscalationBotOptions);
  escalate(input: {
    drift: DriftEvent;
    reason: string;
    deadLetter?: DeadLetterRecord;
  }): Promise<{ issue: EscalationIssue; deduplicated: boolean }>;
  listIssues(): EscalationIssue[];
  getIssue(issueId: string): EscalationIssue | undefined;
  reset(): void;
}
```

## Security & Anti-Storm Rules

1. **Deterministic Deduplication:** Keyed by `drift.signature` (`endpointKey + kind + sorted delta keys`). Triggering `v2_semantic` 2× or 50× opens **exactly 1** Issue and increments `occurrences`.
2. **Per-Endpoint Hourly Cap (OWASP LLM10):** Rejects opening > `maxHourlyIssuesPerEndpoint` distinct issues per endpoint per rolling hour, logging a rate-limit notice.
3. **Markdown & Mention Escaping (OWASP LLM01):** Before placing any upstream-derived field name or error summary into `bodyMarkdown`, escape HTML tags (`<`, `>`) and neutralize `@username` mentions (`@\u200busername`) so untrusted upstream strings cannot ping teams or inject HTML in GitHub Issues.
4. **No Raw PII / Secrets:** Uses `drift.sanitizedSample` and `deadLetter.sanitizedPayload` exclusively.
5. **Graceful GitHub / Local Fallback:** If `github` credentials are present, uses `@octokit/rest` `issues.create` with labels `['airbag-escalation', 'do-not-auto-heal']`. On network error or missing creds, gracefully records `mode: 'local'` with full identical structure so the live demo never crashes if Wi-Fi drops.

## Testing Strategy (`tests/escalation/escalation-bot.test.ts`)

- Calling `escalate` twice with identical `v2_semantic` signature produces `deduplicated: true` on the second call, `listIssues().length === 1`, and `occurrences === 2`.
- Upstream field containing `<script>alert(1)</script> @admin` is escaped safely in `bodyMarkdown`.
- Rate limit caps distinct issues per endpoint per hour.
- Missing GitHub config creates `mode: 'local'` issue cleanly without network calls.

## Boundaries

- **Always:** Include `X-Airbag-No-Retry: true` reconciliation warning for `kind: mutation`.
- **Never:** Request `workflows:write`, `admin`, or `secrets` scopes on GitHub.
