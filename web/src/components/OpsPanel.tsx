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

  const staged = snapshot.stagedRules ?? [];

  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(0, 1fr))', gap: 16 }}>
      <section className="card" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <h2 style={{ margin: 0, fontSize: 15 }}>Staged Shadow Rules ({staged.length})</h2>
          <span className={`pill ${snapshot.proxyMode === 'shadow' ? 'pill-amber' : 'pill-green'}`}>
            {snapshot.proxyMode.toUpperCase()}
          </span>
        </div>
        {staged.length === 0 ? (
          <div style={{ opacity: 0.78, fontSize: 13 }}>
            No unpromoted shadow rules. Trigger structural drift in SHADOW mode to stage a rule for review before enforcing.
          </div>
        ) : (
          staged.map((rule) => (
            <div key={rule.rule_id} style={{ border: '1px solid #334155', borderRadius: 8, padding: 12 }}>
              <div style={{ fontWeight: 600, fontSize: 13 }}>{rule.endpoint} — <code>{rule.rule_id}</code></div>
              <pre style={{ fontSize: 11, margin: '8px 0', overflowX: 'auto', opacity: 0.9 }}>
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

        <hr style={{ border: 'none', borderTop: '1px solid #1e293b', margin: '4px 0' }} />

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
          <label htmlFor="policy-yaml-editor" style={{ fontWeight: 600, fontSize: 15 }}>
            Live Policy Editor (<code>airbag.policy.yaml</code>)
          </label>
          <button
            type="button"
            className="btn-secondary"
            disabled={busy}
            onClick={() => void handleSavePolicy()}
          >
            Validate &amp; Apply Policy
          </button>
        </div>
        <textarea
          id="policy-yaml-editor"
          value={policyYaml}
          onChange={(e) => {
            setPolicyYaml(e.target.value);
            setPolicyDirty(true);
          }}
          rows={14}
          spellCheck={false}
          style={{
            width: '100%',
            fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
            fontSize: 12,
            background: '#0f172a',
            color: '#e2e8f0',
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
            style={{ fontSize: 13, fontWeight: 600, color: policyMsg.ok ? '#86efac' : '#fca5a5' }}
          >
            {policyMsg.text}
          </div>
        )}
      </section>

      <section className="card" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <h2 style={{ margin: 0, fontSize: 15 }}>Tamper-Evident Audit Log</h2>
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
          <div role="alert" style={{ fontSize: 13, color: '#fca5a5', fontWeight: 600 }}>
            {auditError}
          </div>
        )}
        <div style={{ overflowX: 'auto', maxHeight: 480, overflowY: 'auto' }}>
          <table aria-label="Audit log entries" style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
            <thead>
              <tr style={{ textAlign: 'left', borderBottom: '1px solid #334155', opacity: 0.85 }}>
                <th scope="col" style={{ padding: '6px 4px' }}>#</th>
                <th scope="col" style={{ padding: '6px 4px' }}>Action</th>
                <th scope="col" style={{ padding: '6px 4px' }}>Target</th>
                <th scope="col" style={{ padding: '6px 4px' }}>Outcome</th>
                <th scope="col" style={{ padding: '6px 4px' }}>Hash</th>
              </tr>
            </thead>
            <tbody>
              {(audit?.entries ?? []).length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ padding: 12, opacity: 0.78 }}>
                    No audit entries recorded yet. Mode switches, policy edits, shadow promotions, and PR #2 merges appear here.
                  </td>
                </tr>
              ) : (
                (audit?.entries ?? []).map((e) => (
                  <tr key={e.seq} style={{ borderBottom: '1px solid #1e293b' }}>
                    <td style={{ padding: '6px 4px' }}>{e.seq}</td>
                    <td style={{ padding: '6px 4px' }}><code>{e.action}</code></td>
                    <td style={{ padding: '6px 4px', wordBreak: 'break-word' }}>{e.target}</td>
                    <td style={{ padding: '6px 4px', color: e.outcome === 'allowed' ? '#86efac' : '#fca5a5' }}>
                      {e.outcome}
                    </td>
                    <td style={{ padding: '6px 4px', fontFamily: 'monospace', opacity: 0.85 }}>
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
