import type { ControlPlaneSnapshot, VendorMode } from '../types';

interface Props {
  snapshot: ControlPlaneSnapshot;
  busy: boolean;
  onSetMode: (mode: VendorMode) => void;
  onRunPr1: () => void;
  onRunDrain: () => void;
  onOpenSurgeryTab: () => void;
}

const PRIMARY_MODES: Array<{ mode: VendorMode; name: string; desc: string; tone: 'green' | 'amber' | 'red' }> = [
  { mode: 'v1', name: 'Act 0 · Healthy Baseline (v1)', desc: 'Normal flat JSON ($49.99 USD) — baseline passes', tone: 'green' },
  { mode: 'v2_structural', name: 'Act 1 · Structural Break (v2)', desc: 'Endpoint moved, wrapped data{}, user_phone renamed', tone: 'amber' },
  { mode: 'v2_semantic', name: 'Act 2 · Silent 100× Bug (v2.1)', desc: 'Returns HTTP 200 with 4999 cents instead of 49.99', tone: 'red' },
];

const EXTRA_MODES: Array<{ mode: VendorMode; label: string }> = [
  { mode: 'v2_epoch_ms', label: 'Epoch s→ms' },
  { mode: 'v2_error_200', label: '200 {error}' },
  { mode: 'v2_ambiguous', label: 'Ambiguous 2-phone' },
  { mode: 'v1_jpy', label: 'JPY ¥7500' },
];

export function ChaosPanel({
  snapshot,
  busy,
  onSetMode,
  onRunPr1,
  onRunDrain,
  onOpenSurgeryTab,
}: Props) {
  const { proofChecklist, activeRules, pullRequests } = snapshot;
  const hasPr1 = pullRequests.some((p) => p.phase === 'pr1_migrate');
  const pr2 = pullRequests.find((p) => p.phase === 'pr2_delete_shim');
  const hasPr2 = Boolean(pr2);
  const pr2Merged = pr2?.status === 'merged';

  const checklistRows: Array<{ label: string; done: boolean }> = [
    { label: 'No OpenAPI spec required', done: proofChecklist.noOpenApiRequired },
    { label: 'Deterministic 6-op shim active', done: proofChecklist.sixOpDslActive },
    { label: 'X-Airbag-Transform-Id trace', done: proofChecklist.transformHeaderEmitted },
    { label: 'HTTP 200 100× shift blocked', done: proofChecklist.semantic100xBlocked },
    { label: 'Zero double-charge retries', done: proofChecklist.noRetryHeaderSent },
    { label: 'Deduplicated Issue opened', done: proofChecklist.deduplicatedIssueCreated },
    { label: 'PR #1 tsc + anti-gaming pass', done: proofChecklist.pr1TscAndAntiGamingPassed },
    { label: 'PR #2 temporary shim deleted', done: proofChecklist.pr2ShimDeleted },
  ];
  const doneCount = checklistRows.filter((item) => item.done).length;
  const pr1Locked = !hasPr1 && activeRules.length === 0;
  const pr2Locked = !hasPr1 && !hasPr2;

  return (
    <section className="card" aria-label="Vendor Chaos & Surgery">
      <div className="card-header">
        <div>
          <div className="step-kicker">Step 3 · Break &amp; Migrate</div>
          <h2 className="card-heading">Vendor &amp; Surgery</h2>
          <p className="card-sub">Simulate partner API faults, then migrate code cleanly</p>
        </div>
        <span className="pill pill-amber">{snapshot.vendorMode}</span>
      </div>

      <div className="mode-list" role="group" aria-label="Vendor simulation modes">
        {PRIMARY_MODES.map((m) => {
          const selected = snapshot.vendorMode === m.mode;
          return (
            <button
              key={m.mode}
              type="button"
              disabled={busy}
              aria-pressed={selected}
              className={`mode-btn ${selected ? `selected-${m.tone}` : ''}`}
              onClick={() => onSetMode(m.mode)}
            >
              <span className="mode-name">{selected ? '● ' : '○ '}{m.name}</span>
              <span className="mode-desc">{m.desc}</span>
            </button>
          );
        })}
      </div>

      <details className="drawer">
        <summary className="drawer-summary">
          <span>Red-Team Fault Probes ({EXTRA_MODES.length})</span>
          <span className="mono" style={{ fontSize: 11 }}>optional</span>
        </summary>
        <div className="drawer-body btn-secondary-row">
          {EXTRA_MODES.map((m) => (
            <button
              key={m.mode}
              type="button"
              disabled={busy}
              aria-pressed={snapshot.vendorMode === m.mode}
              className="btn-secondary"
              style={snapshot.vendorMode === m.mode ? { borderColor: '#f59e0b', color: '#fde68a' } : undefined}
              onClick={() => onSetMode(m.mode)}
            >
              {m.label}
            </button>
          ))}
        </div>
      </details>

      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
        <div className="card-title">Act 3 · Two-Phase Code Surgery</div>
        <button
          type="button"
          className={`btn-surgery ${pr1Locked ? 'btn-disabled-locked' : ''}`}
          disabled={busy || pr1Locked}
          onClick={() => {
            if (hasPr1) onOpenSurgeryTab();
            else onRunPr1();
          }}
        >
          {pr1Locked
            ? 'Locked · Run Act 1 Shim First'
            : hasPr1
              ? 'Open Surgery PR #1 (View Diff)'
              : 'Run Surgery PR #1 (tsc + Anti-Game)'}
        </button>
        <button
          type="button"
          className={`btn-drain ${pr2Locked ? 'btn-disabled-locked' : ''}`}
          disabled={busy || !hasPr1 || hasPr2}
          onClick={() => {
            if (hasPr2) onOpenSurgeryTab();
            else onRunDrain();
          }}
        >
          {pr2Merged
            ? 'PR #2 Merged (Shim Retired)'
            : hasPr2
              ? 'PR #2 Opened (Merge in Surgery Tab)'
              : pr2Locked
                ? 'Locked · Needs PR #1 + 14d Drain'
                : 'Simulate 14d Zero-v1 Drain → PR #2'}
        </button>
      </div>

      <div>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
          <div className="card-title">Live Proof Checklist</div>
          <span className="mono tabular-nums" style={{ fontSize: 12, color: doneCount === 8 ? '#4edea3' : '#adc6ff' }}>
            {doneCount} / 8 verified
          </span>
        </div>
        <div className="bar-track" style={{ marginBottom: 8 }}>
          <div className="bar-fill-green" style={{ width: `${(doneCount / 8) * 100}%` }} />
        </div>
        <div className="checklist">
          {checklistRows.map((item) => (
            <div key={item.label} className={`check-item ${item.done ? 'done' : ''}`}>
              <span className="check-dot" aria-hidden="true">{item.done ? '✓' : '○'}</span>
              <span>{item.label}</span>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
