import { useEffect, useState } from 'react';
import type { ControlPlaneSnapshot } from '../types';

interface Props {
  snapshot: ControlPlaneSnapshot;
  busy: boolean;
  onRunPr1: () => void;
  onRunDrain: () => void;
  onMergePr2: (prId: string) => void;
}

export function SurgeryView({ snapshot, busy, onRunPr1, onRunDrain, onMergePr2 }: Props) {
  const [selectedPhase, setSelectedPhase] = useState<'pr1_migrate' | 'pr2_delete_shim'>('pr1_migrate');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const pr1 = snapshot.pullRequests.find((p) => p.phase === 'pr1_migrate');
  const pr2 = snapshot.pullRequests.find((p) => p.phase === 'pr2_delete_shim');
  const activePr = selectedPhase === 'pr2_delete_shim' && pr2 ? pr2 : pr1 ?? pr2;
  const retired = snapshot.retiredRules.length > 0 || pr2?.status === 'merged';
  const { drainState } = snapshot;

  // Automatically reveal PR #2 when opened; reset to PR #1 when demo resets.
  useEffect(() => {
    setSelectedPhase(pr2 ? 'pr2_delete_shim' : 'pr1_migrate');
  }, [Boolean(pr2)]);

  const handleCopyDiff = async () => {
    if (!activePr) return;
    try {
      await navigator.clipboard.writeText(activePr.diff);
      setCopiedId(activePr.prId);
      setTimeout(() => setCopiedId(null), 2000);
    } catch {
      // Clipboard API unavailable in headless or restricted context
    }
  };

  return (
    <div className="surgery-grid">
      <aside className="card">
        <div className="card-header">
          <div>
            <div className="step-kicker">Two-Phase Safe Retirement</div>
            <h2 className="card-heading">Migration Lifecycle</h2>
          </div>
        </div>

        <div className={`phase-step ${snapshot.activeRules.length > 0 || retired ? 'done' : ''}`}>
          <div className="phase-title">T0 · Drift Absorbed</div>
          <div className="phase-sub">100% v1 callers · Airbag shim ON</div>
        </div>
        <div className={`phase-step ${pr1 ? (pr2 ? 'done' : 'active') : ''}`}>
          <div className="phase-title">T1 · PR #1 Rolling Deploy</div>
          <div className="phase-sub">no hdr → shim v1 | hdr:v2 → raw v2</div>
        </div>
        <div className={`phase-step ${pr2 ? 'done' : pr1 ? 'active' : ''}`}>
          <div className="phase-title">T2 · Drain Window (14d)</div>
          <div className="phase-sub">Wait for 0% v1 across cron/queue cycle</div>
        </div>
        <div className={`phase-step ${retired ? 'done' : pr2 ? 'active' : ''}`}>
          <div className="phase-title">T3 · PR #2 Delete Shim</div>
          <div className="phase-sub">0 debt left · 14d rollback snapshot</div>
        </div>

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap', marginTop: 4 }}>
          <div className="card-title" style={{ whiteSpace: 'nowrap' }}>Traffic By Header</div>
          <span className="pill pill-muted" style={{ fontSize: 11 }}>
            Simulated post-PR #1 pod traffic
          </span>
        </div>
        <div className="bar-wrap">
          <div className="bar-label tabular-nums">
            <span>v1 callers (shimmed)</span>
            <span style={{ color: '#ffb95f' }}>{drainState.v1Percent}% ({drainState.v1Count})</span>
          </div>
          <div className="bar-track">
            <div className="bar-fill-amber" style={{ width: `${drainState.v1Percent}%` }} />
          </div>
          <div className="bar-label tabular-nums">
            <span>v2 callers (header: v2)</span>
            <span style={{ color: '#4edea3' }}>{drainState.v2Percent}% ({drainState.v2Count})</span>
          </div>
          <div className="bar-track">
            <div className="bar-fill-green" style={{ width: `${drainState.v2Percent}%` }} />
          </div>
        </div>

        <div className="mono" style={{ fontSize: 12, color: '#a4b0cc' }}>
          {retired
            ? `Temporary shim deleted after ${drainState.drainDays}d zero-v1 drain (14d rollback snapshot retained).`
            : drainState.reason}
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          {!pr1 && (
            <button
              type="button"
              className={`btn-surgery ${snapshot.activeRules.length === 0 ? 'btn-disabled-locked' : ''}`}
              disabled={busy || snapshot.activeRules.length === 0}
              onClick={onRunPr1}
            >
              {snapshot.activeRules.length === 0 ? 'Locked · Run Act 1 Shim First' : 'Run Surgery PR #1'}
            </button>
          )}
          {pr1 && !pr2 && (
            <button type="button" className="btn-drain" disabled={busy} onClick={onRunDrain}>
              Simulate 14d Zero-v1 Drain → PR #2
            </button>
          )}
          {pr2 && pr2.status === 'open' && (
            <button type="button" className="btn-surgery" disabled={busy} onClick={() => onMergePr2(pr2.prId)}>
              Simulate Human PR #2 Merge (Retire Shim)
            </button>
          )}
        </div>
      </aside>

      <section className="card">
        <div className="card-header">
          <div>
            <div className="step-kicker">Compiler-Verified Pull Requests</div>
            <h2 className="card-heading">Generated Migration Diffs</h2>
          </div>
          <div className="tab-bar" role="tablist" aria-label="Pull request phase">
            <button
              type="button"
              role="tab"
              aria-selected={selectedPhase === 'pr1_migrate'}
              className={`tab-btn ${selectedPhase === 'pr1_migrate' ? 'active' : ''}`}
              onClick={() => setSelectedPhase('pr1_migrate')}
              disabled={!pr1}
            >
              PR #1 · Migrate
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={selectedPhase === 'pr2_delete_shim'}
              className={`tab-btn ${selectedPhase === 'pr2_delete_shim' ? 'active' : ''}`}
              onClick={() => setSelectedPhase('pr2_delete_shim')}
              disabled={!pr2}
            >
              PR #2 · Delete Shim
            </button>
          </div>
        </div>

        {!activePr ? (
          <div className="plan-box">
            <div className="plan-name">No Surgery PRs Generated Yet</div>
            <div className="plan-sub">
              In <strong>Live Control Plane</strong>, arm <strong>Act 1 · Structural Break (v2)</strong>, click{' '}
              <strong>Pay $49.99</strong> so Airbag compiles a runtime shim, then click <strong>Run Surgery PR #1</strong>{' '}
              (or click <strong>Run Guided Demo</strong> in the top bar).
            </div>
          </div>
        ) : (
          <>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 10, flexWrap: 'wrap' }}>
              <div>
                <div style={{ fontSize: 16, fontWeight: 700, marginBottom: 4 }}>{activePr.title}</div>
                <div className="mono" style={{ fontSize: 12, color: '#a4b0cc' }}>
                  Branch: {activePr.branch} · Mode: {activePr.mode}
                  {activePr.rollbackUntil ? ` · Rollback until: ${activePr.rollbackUntil.slice(0, 10)}` : ''}
                </div>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span className={`pill ${activePr.status === 'merged' ? 'pill-green' : 'pill-purple'}`}>
                  {activePr.status.toUpperCase()}
                </span>
                <button type="button" className="btn-quiet" onClick={() => void handleCopyDiff()}>
                  {copiedId === activePr.prId ? 'Copied!' : 'Copy Diff'}
                </button>
              </div>
            </div>

            <div className="badge-row">
              <span className={`pill ${activePr.checks.typecheckPassed ? 'pill-green' : 'pill-red'}`}>
                tsc --noEmit: {activePr.checks.typecheckPassed ? 'PASS' : 'FAIL'}
              </span>
              <span className={`pill ${activePr.checks.antiGamingPassed ? 'pill-green' : 'pill-red'}`}>
                Anti-Gaming Gate: {activePr.checks.antiGamingPassed ? 'PASS' : 'FAIL'}
              </span>
              <span className={`pill ${activePr.checks.v2ContractPassed ? 'pill-green' : 'pill-red'}`}>
                v2 Contract: {activePr.checks.v2ContractPassed ? 'PASS' : 'FAIL'}
              </span>
              <span className="pill pill-blue">
                {activePr.phase === 'pr1_migrate' ? 'Dual-Mode Kept Active' : 'Zero Tech Debt'}
              </span>
            </div>

            <div className="mono" style={{ fontSize: 12, color: '#cbd5e1', overflowWrap: 'anywhere' }}>
              {activePr.checks.v2ContractOutput}
            </div>

            <div className="diff-view" role="region" aria-label="Unified git diff">
              {activePr.diff.split(/\r?\n/).map((line, idx) => {
                const cls = line.startsWith('+++') || line.startsWith('---') || line.startsWith('@@')
                  ? 'diff-hunk'
                  : line.startsWith('+')
                    ? 'diff-add'
                    : line.startsWith('-')
                      ? 'diff-del'
                      : 'diff-ctx';
                return (
                  <div key={idx} className={`diff-line ${cls}`}>
                    {line || ' '}
                  </div>
                );
              })}
            </div>
          </>
        )}
      </section>
    </div>
  );
}
