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
  const pr1 = snapshot.pullRequests.find((p) => p.phase === 'pr1_migrate');
  const pr2 = snapshot.pullRequests.find((p) => p.phase === 'pr2_delete_shim');
  const activePr = (selectedPhase === 'pr2_delete_shim' && pr2) ? pr2 : pr1 ?? pr2;
  const retired = snapshot.retiredRules.length > 0;
  const { drainState } = snapshot;

  // Automatically reveal PR #2 when opened; reset to PR #1 when demo resets.
  useEffect(() => {
    setSelectedPhase(pr2 ? 'pr2_delete_shim' : 'pr1_migrate');
  }, [Boolean(pr2)]);

  return (
    <div className="surgery-grid">
      <aside className="card">
        <div className="card-header">
          <span className="card-title">Two-Phase Shim Retirement</span>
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

        <div className="card-title" style={{ marginTop: 6 }}>Live Traffic By Capability Header</div>
        <div className="bar-wrap">
          <div className="bar-label">
            <span>v1 callers (shimmed)</span>
            <span style={{ color: '#fbbf24' }}>{drainState.v1Percent}%</span>
          </div>
          <div className="bar-track">
            <div className="bar-fill-amber" style={{ width: `${drainState.v1Percent}%` }} />
          </div>
          <div className="bar-label">
            <span>v2 callers (header: v2)</span>
            <span style={{ color: '#34d399' }}>{drainState.v2Percent}%</span>
          </div>
          <div className="bar-track">
            <div className="bar-fill-green" style={{ width: `${drainState.v2Percent}%` }} />
          </div>
        </div>

        <div className="mono" style={{ fontSize: 11, color: '#94a3b8' }}>
          {drainState.reason}
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          {!pr1 && (
            <button
              type="button"
              className="btn-surgery"
              disabled={busy || snapshot.activeRules.length === 0}
              onClick={onRunPr1}
            >
              Run Surgery PR #1
            </button>
          )}
          {pr1 && !pr2 && (
            <button type="button" className="btn-drain" disabled={busy} onClick={onRunDrain}>
              Simulate 14d Zero-v1 Drain → PR #2
            </button>
          )}
          {pr2 && pr2.status === 'open' && (
            <button
              type="button"
              className="btn-surgery"
              disabled={busy}
              onClick={() => onMergePr2(pr2.prId)}
            >
              Simulate Human PR #2 Merge (Retire Shim)
            </button>
          )}
        </div>
      </aside>

      <section className="card">
        <div className="card-header">
          <span className="card-title">Compiler-Verified Pull Requests</span>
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
              Switch the vendor to <strong>v2 · Structural Break</strong>, click <strong>Pay $49.99</strong> to absorb
              drift with an Airbag shim, then click <strong>Run Surgery PR #1</strong>.
            </div>
          </div>
        ) : (
          <>
            <div>
              <div style={{ fontSize: 16, fontWeight: 700, marginBottom: 4 }}>{activePr.title}</div>
              <div className="mono" style={{ fontSize: 11, color: '#94a3b8' }}>
                Branch: {activePr.branch} · Status: {activePr.status.toUpperCase()} · Mode: {activePr.mode}
                {activePr.rollbackUntil ? ` · Rollback until: ${activePr.rollbackUntil.slice(0, 10)}` : ''}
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

            <div className="mono" style={{ fontSize: 11, color: '#cbd5e1', overflowWrap: 'anywhere' }}>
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
