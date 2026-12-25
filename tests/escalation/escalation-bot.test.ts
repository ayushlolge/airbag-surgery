import { describe, expect, it } from 'vitest';
import { EscalationBot } from '../../src/escalation/bot.js';
import type { DriftEvent } from '../../src/drift/types.js';

function makeSemanticDrift(signature: string, field = 'amount'): DriftEvent {
  return {
    eventId: 'evt_1',
    signature,
    endpointKey: 'POST /v1/charge',
    kind: 'semantic_magnitude',
    severity: 'CRITICAL',
    timestamp: new Date().toISOString(),
    baselineCohortId: 'v1',
    observedCohortId: 'cand_1',
    envelopeDetected: 'data',
    routeMovedTo: '/v2/payments/charge',
    removedPaths: [],
    addedPaths: [],
    typeChanges: [],
    semanticDetails: {
      field,
      stratum: 'USD',
      baselineMedian: 49.99,
      observedValue: 4999,
      ratio: 100,
      sampleCount: 50,
      belowSampleFloor: false,
    },
    sanitizedSample: { amount: 4999, currency: 'USD' },
  };
}

describe('EscalationBot', () => {
  it('deduplicates identical drift signatures into exactly 1 issue with incremented occurrences', async () => {
    const bot = new EscalationBot();
    const drift = makeSemanticDrift('sig_100x');

    const r1 = await bot.escalate({ drift, reason: '100x shift detected' });
    const r2 = await bot.escalate({ drift, reason: '100x shift detected' });

    expect(r1.deduplicated).toBe(false);
    expect(r2.deduplicated).toBe(true);
    expect(bot.listIssues()).toHaveLength(1);
    expect(bot.listIssues()[0]?.occurrences).toBe(2);
    expect(r1.issue.mode).toBe('local');
  });

  it('escapes HTML tags and @mentions in untrusted upstream strings', async () => {
    const bot = new EscalationBot();
    const drift = makeSemanticDrift('sig_xss', '<script>alert(1)</script> @admin');
    const { issue } = await bot.escalate({ drift, reason: 'bad field @security-team <img>' });

    expect(issue.bodyMarkdown).not.toContain('<script>');
    expect(issue.bodyMarkdown).toContain('&lt;script&gt;');
    expect(issue.bodyMarkdown).toContain('@\u200badmin');
    expect(issue.bodyMarkdown).toContain('@\u200bsecurity-team');
  });

  it('enforces per-endpoint hourly issue cap (OWASP LLM10)', async () => {
    const bot = new EscalationBot({ maxHourlyIssuesPerEndpoint: 2 });
    const a = await bot.escalate({ drift: makeSemanticDrift('sig_a'), reason: 'a' });
    const b = await bot.escalate({ drift: makeSemanticDrift('sig_b'), reason: 'b' });
    const c = await bot.escalate({ drift: makeSemanticDrift('sig_c'), reason: 'c' });

    expect(a.rateLimited).toBeUndefined();
    expect(b.rateLimited).toBeUndefined();
    expect(c.rateLimited).toBe(true);
    expect(bot.listIssues()).toHaveLength(2);
  });
});
