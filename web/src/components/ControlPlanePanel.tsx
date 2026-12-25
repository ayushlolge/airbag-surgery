import type { ControlPlaneSnapshot } from '../types';

interface Props {
  snapshot: ControlPlaneSnapshot;
}

export function ControlPlanePanel({ snapshot }: Props) {
  const { trafficStats, activeRules, issues, events, baselineCohort } = snapshot;
  const activeRule = activeRules[0];
  const latestIssue = issues[0];
  const showSemanticCompare =
    snapshot.act === 'ACT_2_SEMANTIC_BLOCKED' ||
    (snapshot.lastResponse?.blocked && snapshot.lastResponse.headers['x-airbag-blocked-kind'] === 'semantic_magnitude');

  return (
    <section className="card" aria-label="Airbag + Surgery Control Plane">
      <div className="card-header">
        <span className="card-title">2 · Airbag + Surgery Control Plane (Live SSE)</span>
        <span className="pill pill-green">HOT PATH: 0 LLM</span>
      </div>

      <div className="kpi-strip">
        <div className="kpi-card">
          <div className="kpi-label">LLM Calls / Req</div>
          <div className="kpi-value kpi-green">{trafficStats.llmCallsInHotPath}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Active Shims</div>
          <div className="kpi-value kpi-blue">{activeRules.length}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Blocked</div>
          <div className={`kpi-value ${trafficStats.blockedRequests > 0 ? 'kpi-red' : ''}`}>
            {trafficStats.blockedRequests}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Cohort</div>
          <div className="kpi-value kpi-amber" style={{ fontSize: 15 }}>
            {baselineCohort ? `${baselineCohort.cohortId} (N=${baselineCohort.sampleCount})` : '—'}
          </div>
        </div>
      </div>

      <div>
        <div className="card-title" style={{ marginBottom: 6 }}>Live Event Stream</div>
        <div className="log-feed">
          {events.length === 0 && <div className="plan-sub">Waiting for traffic…</div>}
          {[...events].reverse().map((ev) => (
            <div key={ev.id} className="log-row">
              <span className="log-time">{ev.timestamp.slice(11, 19)}</span>
              <span className={`log-tag tag-${ev.level}`}>{ev.level}</span>
              <span className="log-msg">{ev.message}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="inspector-box">
        {showSemanticCompare ? (
          <>
            <div className="card-title" style={{ color: '#f87171' }}>
              HTTP 200 Semantic “Ghost Bug” — Why Schema Tools Miss This
            </div>
            <div className="compare-grid">
              <div className="compare-card compare-schema">
                <div className="compare-head" style={{ color: '#fbbf24' }}>oasdiff / JSON Schema Says:</div>
                <div className="compare-big" style={{ color: '#fde68a' }}>VALID — 200 OK</div>
                <div className="mono" style={{ fontSize: 11, color: '#e2e8f0' }}>
                  typeof amount === "number"<br />
                  Would silently bill <strong>$4,999.00</strong>
                </div>
              </div>
              <div className="compare-card compare-airbag">
                <div className="compare-head" style={{ color: '#f87171' }}>Airbag Semantic Guard Says:</div>
                <div className="compare-big" style={{ color: '#fecaca' }}>BLOCKED — 100× JUMP</div>
                <div className="mono" style={{ fontSize: 11, color: '#fee2e2' }}>
                  USD median: 49.99 → 4999 (cents)<br />
                  Refused to guess /100 · No-Retry: true
                </div>
              </div>
            </div>
            {latestIssue && (
              <div className="mono" style={{ marginTop: 10, fontSize: 11, color: '#cbd5e1' }}>
                Deduplicated {latestIssue.mode === 'github' ? 'GitHub' : 'Local'} Issue #{latestIssue.number}:{' '}
                <strong>{latestIssue.title}</strong> (occurrences={latestIssue.occurrences})
              </div>
            )}
          </>
        ) : activeRule ? (
          <>
            <div className="card-title" style={{ color: '#34d399', marginBottom: 6 }}>
              Active Non-Turing Airbag Ops DSL Rule (0 LLM Tokens / Req)
            </div>
            <pre className="code-pre">
{JSON.stringify(
  {
    rule_id: activeRule.rule_id,
    endpoint: activeRule.endpoint,
    route_rewrite: activeRule.route_rewrite,
    capability_header: activeRule.capability_header,
    response_ops: activeRule.response_ops,
    bigint_safe: activeRule.bigint_safe,
    expires_after_zero_v1_days: activeRule.expires_after_zero_v1_days,
    pending_retirement: activeRule.pending_retirement ?? false,
  },
  null,
  2
)}
            </pre>
          </>
        ) : (
          <>
            <div className="card-title" style={{ marginBottom: 6 }}>
              Frozen Baseline Cohort (Zero OpenAPI Spec Required)
            </div>
            <pre className="code-pre">
{JSON.stringify(
  snapshot.lastResponse?.body ?? {
    endpoint: 'POST /v1/charge',
    seeded_strata: { USD: 'N=50 (median 49.99)', JPY: 'N=50 (median 7500)' },
    user_phone: '+1-555-0198 (format: e164_phone)',
    ledger_seq: '9007199254740993 (format: numeric_str)',
  },
  null,
  2
)}
            </pre>
          </>
        )}
      </div>
    </section>
  );
}
