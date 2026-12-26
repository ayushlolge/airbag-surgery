import { useEffect, useState } from 'react';
import type { ControlPlaneSnapshot, ProxyEvent } from '../types';

interface Props {
  snapshot: ControlPlaneSnapshot;
}

type InspectorTab = 'shims' | 'blocked' | 'baseline';
type EventFilter = 'ALL' | 'SHIM' | 'BLOCK' | 'SURGERY';

export function ControlPlanePanel({ snapshot }: Props) {
  const { trafficStats, activeRules, retiredRules, issues, events, baselineCohort } = snapshot;
  const activeRule = activeRules[0] ?? retiredRules[0]?.rule;
  const latestIssue = issues[0];
  const hasBlock =
    snapshot.act === 'ACT_2_SEMANTIC_BLOCKED' ||
    trafficStats.blockedRequests > 0 ||
    Boolean(snapshot.lastResponse?.blocked);

  const [inspectorTab, setInspectorTab] = useState<InspectorTab>('baseline');
  const [eventFilter, setEventFilter] = useState<EventFilter>('ALL');

  useEffect(() => {
    if (snapshot.lastResponse?.blocked) {
      setInspectorTab('blocked');
    } else if (activeRules.length > 0) {
      setInspectorTab('shims');
    } else {
      setInspectorTab('baseline');
    }
  }, [snapshot.lastResponse?.blocked, activeRules.length, snapshot.act]);

  const filteredEvents = events.filter((ev: ProxyEvent) => {
    if (eventFilter === 'ALL') return true;
    if (eventFilter === 'SURGERY') return ev.level === 'SURGERY' || ev.level === 'DRAIN';
    return ev.level === eventFilter;
  });

  return (
    <section className="card" aria-label="Airbag + Surgery Control Plane">
      <div className="card-header">
        <div>
          <div className="step-kicker">Step 2 · Proxy Defense</div>
          <h2 className="card-heading">Airbag Control Plane (Live SSE)</h2>
          <p className="card-sub">Learns healthy JSON baselines without OpenAPI; never calls an LLM on requests</p>
        </div>
        <span className="status-badge">
          <span className="status-dot dot-green" aria-hidden="true" />
          <span>HOT PATH: 0 LLM</span>
        </span>
      </div>

      <div className="kpi-strip">
        <div className="kpi-card">
          <div className="kpi-label">LLM Calls / Req</div>
          <div className="kpi-value kpi-green tabular-nums">{trafficStats.llmCallsInHotPath}</div>
          <div className="kpi-hint">Deterministic</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Active Shims</div>
          <div className="kpi-value kpi-blue tabular-nums">{activeRules.length}</div>
          <div className="kpi-hint">
            {retiredRules.length > 0
              ? `${retiredRules.length} retired`
              : trafficStats.shimmedRequests > 0
                ? `${trafficStats.shimmedRequests} reqs healed`
                : 'Auto-heals'}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Blocked</div>
          <div className={`kpi-value tabular-nums ${trafficStats.blockedRequests > 0 ? 'kpi-red' : ''}`}>
            {trafficStats.blockedRequests}
          </div>
          <div className="kpi-hint">
            {trafficStats.blockedRequests > 0 ? `${trafficStats.blockedRequests} reqs stopped` : 'Unsafe shifts'}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Baseline</div>
          <div className="kpi-value kpi-amber tabular-nums" style={{ fontSize: 16 }}>
            {baselineCohort ? `${baselineCohort.sampleCount} reqs` : '—'}
          </div>
          <div className="kpi-hint">{baselineCohort ? `${baselineCohort.cohortId} (no spec)` : 'Seeding'}</div>
        </div>
      </div>

      <div className="inspector-box">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <div className="card-title">Runtime Inspector</div>
          <div className="tab-bar" role="tablist" aria-label="Runtime inspector tabs">
            <button
              type="button"
              role="tab"
              aria-selected={inspectorTab === 'shims'}
              className={`tab-btn ${inspectorTab === 'shims' ? 'active' : ''}`}
              onClick={() => setInspectorTab('shims')}
            >
              Active Shims ({activeRules.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={inspectorTab === 'blocked'}
              className={`tab-btn ${inspectorTab === 'blocked' ? 'active' : ''}`}
              onClick={() => setInspectorTab('blocked')}
            >
              Blocked Anomalies ({trafficStats.blockedRequests})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={inspectorTab === 'baseline'}
              className={`tab-btn ${inspectorTab === 'baseline' ? 'active' : ''}`}
              onClick={() => setInspectorTab('baseline')}
            >
              Baseline Schema
            </button>
          </div>
        </div>

        {inspectorTab === 'blocked' ? (
          hasBlock ? (
            <>
              <div className="card-title" style={{ color: '#ff8a80' }}>
                HTTP 200 Semantic “Ghost Bug” — Why Schema Linters Miss This
              </div>
              <div className="compare-grid">
                <div className="compare-card compare-schema">
                  <div className="compare-head" style={{ color: '#ffb95f' }}>JSON Schema / oasdiff Says:</div>
                  <div className="compare-big" style={{ color: '#fde68a' }}>VALID — 200 OK</div>
                  <div className="mono" style={{ fontSize: 12, color: '#dfe2f0' }}>
                    typeof amount === &quot;number&quot;<br />
                    Would silently bill <strong>$4,999.00</strong>
                  </div>
                </div>
                <div className="compare-card compare-airbag">
                  <div className="compare-head" style={{ color: '#ff8a80' }}>Airbag Guard Says:</div>
                  <div className="compare-big" style={{ color: '#fecaca' }}>BLOCKED — 100× JUMP</div>
                  <div className="mono" style={{ fontSize: 12, color: '#fee2e2' }}>
                    USD median: 49.99 → 4999 (cents)<br />
                    Refused to guess /100 · No-Retry: true
                  </div>
                </div>
              </div>
              {latestIssue && (
                <div className="mono" style={{ fontSize: 12, color: '#cbd5e1' }}>
                  Deduplicated {latestIssue.mode === 'github' ? 'GitHub' : 'Local'} Issue #{latestIssue.number}:{' '}
                  <strong>{latestIssue.title}</strong> (occurrences={latestIssue.occurrences})
                </div>
              )}
              {snapshot.lastResponse?.blocked && (
                <details className="drawer">
                  <summary className="drawer-summary">Inspect Raw Guard Payload</summary>
                  <div className="drawer-body">
                    <pre className="code-pre">{JSON.stringify(snapshot.lastResponse.body, null, 2)}</pre>
                  </div>
                </details>
              )}
            </>
          ) : (
            <div className="plan-sub">
              No blocked anomalies yet. Trigger <strong>Act 2 · Silent 100× Bug</strong> and click{' '}
              <strong>Pay $49.99</strong> to see how Airbag catches HTTP 200 magnitude shifts.
            </div>
          )
        ) : inspectorTab === 'shims' ? (
          activeRule ? (
            <>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <span style={{ fontSize: 13, fontWeight: 700, color: '#4edea3' }}>
                  {retiredRules.length > 0 && activeRules.length === 0
                    ? 'Retired Temporary Shim (Archived for 14d Rollback)'
                    : 'Active 6-Op Deterministic Shim (0 LLM Tokens / Req)'}
                </span>
                <span className="mono" style={{ fontSize: 12, color: '#a4b0cc' }}>{activeRule.rule_id}</span>
              </div>
              <div className="plan-sub">
                Route: <code>{activeRule.endpoint}</code> → <code>{activeRule.route_rewrite?.to_path ?? 'same path'}</code> ·{' '}
                Dual-mode header: <code>{activeRule.capability_header}: v2</code>
              </div>
              <details className="drawer" open>
                <summary className="drawer-summary">Inspect Compiled 6-Op DSL Rule (YAML/JSON)</summary>
                <div className="drawer-body">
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
                </div>
              </details>
            </>
          ) : (
            <div className="plan-sub">
              No active shim compiled yet. Arm <strong>Act 1 · Structural Break</strong> in Step 3 and click{' '}
              <strong>Pay $49.99</strong> to synthesize a deterministic rule.
            </div>
          )
        ) : (
          <>
            <div style={{ fontSize: 13, fontWeight: 600 }}>
              Baseline Learned Without an OpenAPI Spec
            </div>
            <div className="plan-sub">
              Seeded from 50 USD (~$49.99) + 50 JPY (~¥7500) payments so currency scales never cause false alarms, while
              phone strings (<code>+1-555-0198</code>) and 64-bit IDs stay protected.
            </div>
            <details className="drawer">
              <summary className="drawer-summary">Inspect Baseline Cohort &amp; Last Response JSON</summary>
              <div className="drawer-body">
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
              </div>
            </details>
          </>
        )}
      </div>

      <div>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6, gap: 8, flexWrap: 'wrap' }}>
          <div className="card-title">Live Event Stream ({filteredEvents.length})</div>
          <div className="filter-row" role="group" aria-label="Filter events">
            {(['ALL', 'SHIM', 'BLOCK', 'SURGERY'] as const).map((lvl) => (
              <button
                key={lvl}
                type="button"
                className={`filter-pill ${eventFilter === lvl ? 'active' : ''}`}
                onClick={() => setEventFilter(lvl)}
              >
                {lvl === 'ALL' ? 'All' : lvl === 'SHIM' ? 'Shims' : lvl === 'BLOCK' ? 'Blocked' : 'Surgery'}
              </button>
            ))}
          </div>
        </div>
        <div className="log-feed">
          {filteredEvents.length === 0 && (
            <div className="plan-sub">
              {events.length === 0 ? 'Waiting for live traffic…' : `No ${eventFilter.toLowerCase()} events recorded yet.`}
            </div>
          )}
          {[...filteredEvents].reverse().map((ev) => (
            <div key={ev.id} className="log-row">
              <span className="log-time tabular-nums">{ev.timestamp.slice(11, 19)}</span>
              <span className={`log-tag tag-${ev.level}`}>{ev.level}</span>
              <span className="log-msg">{ev.message}</span>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
