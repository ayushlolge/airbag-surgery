import { useEffect, useState } from 'react';
import { api } from '../api';
import type { ControlPlaneSnapshot } from '../types';

interface OpsPanelProps {
  snapshot: ControlPlaneSnapshot;
  busy: boolean;
  onPromoteRule: (endpoint: string) => void;
}

interface AuditSnapshot {
  integrity: { valid: boolean; checkedCount: number; brokenAtSeq?: number; reason?: string };
  entries: Array<{
    seq: number;
    timestamp: string;
    actor: string;
    action: string;
    target: string;
    outcome: string;
    hash: string;
  }>;
}

export function OpsPanel({ snapshot, busy, onPromoteRule }: OpsPanelProps) {
  const [policyYaml, setPolicyYaml] = useState('');
  const [policyDirty, setPolicyDirty] = useState(false);
  const [policyMsg, setPolicyMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [audit, setAudit] = useState<AuditSnapshot | null>(null);
  const [auditError, setAuditError] = useState<string | null>(null);

  const loadOpsData = (forcePolicy = false) => {
    if (forcePolicy || !policyDirty) {
      void api
        .getPolicy()
        .then((res) => {
          setPolicyYaml(res.yaml);
          setPolicyDirty(false);
        })
        .catch((e) => setPolicyMsg({ ok: false, text: e instanceof Error ? e.message : String(e) }));
    }
    void api
      .getAuditLog()
      .then((res) => {
        setAudit(res);
        setAuditError(null);
      })
      .catch((e) => setAuditError(e instanceof Error ? e.message : String(e)));
  };

  useEffect(() => {
    loadOpsData(false);
  }, [snapshot.activeRules.length, snapshot.stagedRules.length, snapshot.pullRequests.length]);

  const handleSavePolicy = async () => {
    setPolicyMsg(null);
    try {
      await api.updatePolicy(policyYaml);
      setPolicyDirty(false);
      setPolicyMsg({ ok: true, text: 'Policy validated and applied live.' });
      loadOpsData(true);
    } catch (e) {
      setPolicyMsg({ ok: false, text: e instanceof Error ? e.message : String(e) });
      loadOpsData(false);
    }
  };

  const policyLocked = Boolean(snapshot.publicDemoReadonlyPolicy || snapshot.adminAuthRequired);
  const staged = snapshot.stagedRules ?? [];

  return (
    <div className="ops-grid">
      <section className="card">
        <div className="card-header">
          <div>
            <div className="step-kicker">Shadow Staging &amp; Rules</div>
            <h2 className="card-heading">Staged Shadow Rules ({staged.length})</h2>
            <p className="card-sub">Rules learned while in Shadow mode stay staged here until promoted</p>
          </div>
          <span className={`pill ${snapshot.proxyMode === 'shadow' ? 'pill-amber' : 'pill-green'}`}>
            {snapshot.proxyMode.toUpperCase()}
          </span>
        </div>

        {staged.length === 0 ? (
          <div className="plan-sub">
            No unpromoted shadow rules. Toggle <strong>Enforce Mode</strong> off in the top bar to observe drift in Shadow
            mode before enforcing.
          </div>
        ) : (
          staged.map((rule) => (
            <div key={rule.rule_id} className="plan-box">
              <div style={{ fontWeight: 600, fontSize: 13 }}>{rule.endpoint} — <code>{rule.rule_id}</code></div>
              <pre className="code-pre" style={{ margin: '4px 0' }}>
                {JSON.stringify(rule.response_ops, null, 2)}
              </pre>
              <button
                type="button"
                className="btn-primary"
                disabled={busy}
                onClick={() => onPromoteRule(rule.endpoint)}
              >
                Promote to Enforce
              </button>
            </div>
          ))
        )}

        <hr style={{ border: 'none', borderTop: '1px solid #232f48', margin: '4px 0' }} />

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <div>
            <label htmlFor="policy-yaml-editor" style={{ fontWeight: 700, fontSize: 14, display: 'block' }}>
              Live Policy Editor (<code>airbag.policy.yaml</code>)
            </label>
            <span className="card-sub">Controls which fields Airbag may auto-heal vs. block</span>
          </div>
          <button
            type="button"
            className="btn-secondary"
            disabled={busy || policyLocked}
            title={
              snapshot.adminAuthRequired
                ? 'Policy editing requires Bearer AIRBAG_ADMIN_TOKEN via API.'
                : snapshot.publicDemoReadonlyPolicy
                  ? 'Policy editing is locked on the shared public demo.'
                  : undefined
            }
            onClick={() => void handleSavePolicy()}
          >
            {snapshot.adminAuthRequired
              ? 'Admin Token Required'
              : snapshot.publicDemoReadonlyPolicy
                ? 'Policy Locked (Demo)'
                : 'Validate & Apply Policy'}
          </button>
        </div>

        {policyLocked && (
          <div style={{ fontSize: 12.5, color: '#ffb95f' }}>
            {snapshot.adminAuthRequired
              ? 'Protected mode: policy edits require Authorization: Bearer AIRBAG_ADMIN_TOKEN.'
              : 'Shared demo mode: policy editing is read-only unless AIRBAG_ADMIN_TOKEN is configured.'}
          </div>
        )}

        <textarea
          id="policy-yaml-editor"
          value={policyYaml}
          readOnly={policyLocked}
          onChange={(e) => {
            setPolicyYaml(e.target.value);
            setPolicyDirty(true);
          }}
          rows={18}
          spellCheck={false}
          style={{
            width: '100%',
            fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
            fontSize: 12,
            background: '#090f1b',
            color: '#dfe2f0',
            border: '1px solid #334155',
            borderRadius: 8,
            padding: 10,
            boxSizing: 'border-box',
          }}
        />
        {policyMsg && (
          <div
            role="status"
            aria-live="polite"
            style={{ fontSize: 13, fontWeight: 600, color: policyMsg.ok ? '#4edea3' : '#ff8a80' }}
          >
            {policyMsg.text}
          </div>
        )}
      </section>

      <section className="card">
        <div className="card-header" style={{ flexWrap: 'wrap', gap: 8 }}>
          <div>
            <div className="step-kicker">Compliance &amp; Integrity</div>
            <h2 className="card-heading">Tamper-Evident Audit Log</h2>
            <p className="card-sub">SHA-256 hash chain persists across demo resets for full accountability</p>
          </div>
          <span className={`pill ${auditError ? 'pill-red' : audit?.integrity.valid ? 'pill-green' : 'pill-red'}`}>
            {auditError
              ? 'ERROR'
              : audit
                ? audit.integrity.valid
                  ? `CHAIN VERIFIED (${audit.integrity.checkedCount})`
                  : 'CHAIN TAMPERED'
                : 'LOADING'}
          </span>
        </div>

        {auditError && (
          <div role="alert" style={{ fontSize: 13, color: '#ff8a80', fontWeight: 600 }}>
            {auditError}
          </div>
        )}

        <div style={{ overflowX: 'auto', maxHeight: 540, overflowY: 'auto' }}>
          <table className="audit-table" aria-label="Audit log entries">
            <thead>
              <tr style={{ textAlign: 'left', borderBottom: '1px solid #2b3448', color: '#a4b0cc' }}>
                <th scope="col" style={{ padding: '6px 6px' }}>#</th>
                <th scope="col" style={{ padding: '6px 6px' }}>Action</th>
                <th scope="col" style={{ padding: '6px 6px' }}>Target</th>
                <th scope="col" style={{ padding: '6px 6px' }}>Outcome</th>
                <th scope="col" style={{ padding: '6px 6px' }}>Hash</th>
              </tr>
            </thead>
            <tbody>
              {(audit?.entries ?? []).length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ padding: 12, color: '#a4b0cc' }}>
                    No audit entries recorded yet. Mode switches, policy edits, shadow promotions, and PR #2 merges appear here.
                  </td>
                </tr>
              ) : (
                (audit?.entries ?? []).map((e) => (
                  <tr key={e.seq} style={{ borderBottom: '1px solid #1c253b' }}>
                    <td className="tabular-nums" style={{ padding: '6px 6px' }}>{e.seq}</td>
                    <td style={{ padding: '6px 6px' }}><code>{e.action}</code></td>
                    <td style={{ padding: '6px 6px', overflowWrap: 'anywhere' }}>{e.target}</td>
                    <td style={{ padding: '6px 6px', color: e.outcome === 'allowed' ? '#4edea3' : '#ff8a80' }}>
                      {e.outcome}
                    </td>
                    <td className="tabular-nums" style={{ padding: '6px 6px', fontFamily: 'monospace', color: '#a4b0cc' }}>
                      {e.hash.slice(0, 10)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
