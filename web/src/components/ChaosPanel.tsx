import type { ControlPlaneSnapshot, VendorMode } from '../types';

interface Props {
  snapshot: ControlPlaneSnapshot;
  busy: boolean;
  onSetMode: (mode: VendorMode) => void;
  onRunPr1: () => void;
  onRunDrain: () => void;
  onOpenSurgeryTab: () => void;
  onReset: () => void;
}

const PRIMARY_MODES: Array<{ mode: VendorMode; name: string; desc: string; tone: 'green' | 'amber' | 'red' }> = [
  { mode: 'v1', name: 'v1 · Healthy Baseline', desc: 'POST /v1/charge · flat JSON · USD 49.99', tone: 'green' },
  { mode: 'v2_structural', name: 'v2 · Structural Break', desc: 'route move + data{} + customer_mobile', tone: 'amber' },
  { mode: 'v2_semantic', name: 'v2.1 · Silent 100× Bug', desc: 'HTTP 200 · 49.99 → 4999 cents', tone: 'red' },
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
  onReset,
}: Props) {
  const { proofChecklist, activeRules, pullRequests } = snapshot;
  const hasPr1 = pullRequests.some((p) => p.phase === 'pr1_migrate');
  const pr2 = pullRequests.find((p) => p.phase === 'pr2_delete_shim');
  const hasPr2 = Boolean(pr2);
  const pr2Merged = pr2?.status === 'merged';

  const checklistRows: Array<{ label: string; done: boolean }> = [
    { label: 'No OpenAPI spec required', done: proofChecklist.noOpenApiRequired },
    { label: 'Non-Turing 6-op DSL shim', done: proofChecklist.sixOpDslActive },
    { label: 'X-Airbag-Transform-Id trace', done: proofChecklist.transformHeaderEmitted },
    { label: 'HTTP 200 100× shift blocked', done: proofChecklist.semantic100xBlocked },
    { label: 'Zero double-charge retries', done: proofChecklist.noRetryHeaderSent },
    { label: 'Deduplicated Issue opened', done: proofChecklist.deduplicatedIssueCreated },
    { label: 'PR #1 tsc + anti-gaming pass', done: proofChecklist.pr1TscAndAntiGamingPassed },
    { label: 'PR #2 temporary shim deleted', done: proofChecklist.pr2ShimDeleted },
  ];

  return (
    <section className="card" aria-label="Vendor Chaos Switch">
      <div className="card-header">
        <span className="card-title">3 · Vendor Chaos Switch</span>
        <span className="pill pill-amber">{snapshot.vendorMode}</span>
      </div>

      <div className="mode-list">
        {PRIMARY_MODES.map((m) => {
          const selected = snapshot.vendorMode === m.mode;
          return (
            <button
              key={m.mode}
              type="button"
              disabled={busy}
              className={`mode-btn ${selected ? `selected-${m.tone}` : ''}`}
              onClick={() => onSetMode(m.mode)}
            >
              <span className="mode-name">{selected ? '● ' : '○ '}{m.name}</span>
              <span className="mode-desc">{m.desc}</span>
            </button>
          );
        })}
      </div>

      <div>
        <div className="card-title" style={{ marginBottom: 6 }}>Additional Red-Team Modes</div>
        <div className="btn-secondary-row">
          {EXTRA_MODES.map((m) => (
            <button
              key={m.mode}
              type="button"
              disabled={busy}
              className="btn-secondary"
              style={snapshot.vendorMode === m.mode ? { borderColor: '#f59e0b', color: '#fde68a' } : undefined}
              onClick={() => onSetMode(m.mode)}
            >
              {m.label}
            </button>
          ))}
        </div>
      </div>

      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
        <div className="card-title">Two-Phase Surgery Actions</div>
        <button
          type="button"
          className="btn-surgery"
          disabled={busy || (!hasPr1 && activeRules.length === 0)}
          onClick={() => {
            if (hasPr1) onOpenSurgeryTab();
            else onRunPr1();
          }}
        >
          {hasPr1 ? 'View Surgery PR #1 (Opened)' : 'Run Surgery PR #1 (tsc + Anti-Game)'}
        </button>
        <button
          type="button"
          className="btn-drain"
          disabled={busy || !hasPr1 || hasPr2}
          onClick={() => {
            onRunDrain();
          }}
        >
          {pr2Merged
            ? 'PR #2 Merged (Shim Retired)'
            : hasPr2
              ? 'PR #2 Opened (See Surgery Tab)'
              : 'Simulate 14d Zero-v1 Drain → PR #2'}
        </button>
        <div className="btn-secondary-row">
          <button type="button" className="btn-secondary" onClick={onOpenSurgeryTab}>
            Inspect PRs
          </button>
          <button type="button" className="btn-secondary" disabled={busy} onClick={onReset}>
            Reset Demo
          </button>
        </div>
      </div>

      <div>
        <div className="card-title" style={{ marginBottom: 6 }}>Live Proof Checklist</div>
        <div className="checklist">
          {checklistRows.map((item) => (
            <div key={item.label} className={`check-item ${item.done ? 'done' : ''}`}>
              <span className="check-dot">{item.done ? '✓' : ''}</span>
              <span>{item.label}</span>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
