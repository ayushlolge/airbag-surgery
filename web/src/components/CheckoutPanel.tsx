import { useState } from 'react';
import type { ControlPlaneSnapshot } from '../types';

interface Props {
  snapshot: ControlPlaneSnapshot;
  busy: boolean;
  onPay: (opts: { amount?: number; currency?: 'USD' | 'JPY'; callerVersion?: 'v1' | 'v2' }) => void;
  onBurst: (opts: { count: number; currency: 'USD' | 'JPY'; callerVersion: 'v1' | 'v2' }) => void;
}

export function CheckoutPanel({ snapshot, busy, onPay, onBurst }: Props) {
  const [callerVersion, setCallerVersion] = useState<'v1' | 'v2'>('v1');
  const last = snapshot.lastResponse;
  const lastBody = (last?.body ?? null) as Record<string, unknown> | null;
  const lastErr = lastBody && typeof lastBody.error === 'object' ? (lastBody.error as { message?: string }) : null;
  const activeRule = snapshot.activeRules[0];
  const renameOp = activeRule?.response_ops.find((op) => op.op === 'rename');
  const unwrapOp = activeRule?.response_ops.find((op) => op.op === 'unwrap');
  const mappingSummary =
    renameOp && unwrapOp
      ? `${String(renameOp.to)} ← ${String(unwrapOp.from)}.${String(renameOp.from)}`
      : renameOp
        ? `${String(renameOp.to)} ← ${String(renameOp.from)}`
        : 'Shim rule active';

  return (
    <section className="card" aria-label="Checkout App">
      <div className="card-header">
        <span className="card-title">1 · Checkout App</span>
        <span className="pill pill-muted">PartnerPay · REST</span>
      </div>

      <div className="plan-box">
        <div>
          <div className="plan-name">Pro Team Plan (Monthly)</div>
          <div className="plan-sub">Live caller behind Airbag local proxy</div>
        </div>
        <div className="plan-row">
          <span className="plan-sub">Amount</span>
          <span className="plan-price">$49.99 USD</span>
        </div>
        <div className="plan-row">
          <span className="plan-sub">Customer Phone</span>
          <span className="mono">+1-555-0198</span>
        </div>
        <div className="plan-row">
          <span className="plan-sub">Caller Build</span>
          <span className="mono" style={{ color: callerVersion === 'v2' ? '#60a5fa' : '#fbbf24' }}>
            {callerVersion === 'v2' ? 'v2 (hdr: v2)' : 'v1 (no header)'}
          </span>
        </div>
      </div>

      <div className="caller-toggle" role="group" aria-label="Caller schema version">
        <button
          type="button"
          className={`caller-btn ${callerVersion === 'v1' ? 'active' : ''}`}
          aria-pressed={callerVersion === 'v1'}
          onClick={() => setCallerVersion('v1')}
        >
          v1 caller (legacy)
        </button>
        <button
          type="button"
          className={`caller-btn ${callerVersion === 'v2' ? 'active' : ''}`}
          aria-pressed={callerVersion === 'v2'}
          onClick={() => setCallerVersion('v2')}
        >
          v2 caller (hdr: v2)
        </button>
      </div>

      <button
        type="button"
        className="btn-primary"
        disabled={busy}
        onClick={() => onPay({ amount: 49.99, currency: 'USD', callerVersion })}
      >
        {busy ? 'Processing…' : 'Pay $49.99'}
      </button>

      <div className="btn-secondary-row">
        <button
          type="button"
          className="btn-secondary"
          disabled={busy}
          onClick={() => onBurst({ count: 10, currency: 'USD', callerVersion })}
        >
          10× Burst (0 LLM)
        </button>
        <button
          type="button"
          className="btn-secondary"
          disabled={busy}
          onClick={() => onPay({ amount: 7500, currency: 'JPY', callerVersion })}
        >
          Pay ¥7500 JPY
        </button>
      </div>

      <div aria-live="polite">
        {last ? (
          <div
            className={`outcome-box ${
              last.blocked ? 'outcome-blocked' : last.shimmed ? 'outcome-shim' : 'outcome-ok'
            }`}
          >
            <div className="outcome-title">
              {last.headers['x-airbag-mode'] === 'shadow'
                ? last.headers['x-airbag-shadow-would-block']
                  ? `200 OK · SHADOW (WOULD BLOCK: ${last.headers['x-airbag-shadow-would-block']})`
                  : `200 OK · SHADOW (WOULD SHIM)`
                : last.blocked
                  ? `BLOCKED · HTTP ${last.status} (${last.headers['x-airbag-blocked-kind'] ?? last.headers['x-airbag-refusal-reason'] ?? 'ANOMALY'})`
                  : last.shimmed
                    ? `200 OK · AUTO-RECOVERED (0 LLM)`
                    : last.callerVersion === 'v2'
                      ? `200 OK · V2 HEADER BYPASS`
                      : `200 OK · PAYMENT SUCCEEDED`}
            </div>
            {last.blocked ? (
              <>
                <div className="outcome-meta">{lastErr?.message ?? 'Refused to guess unsafe transform.'}</div>
                <div className="outcome-meta">X-Airbag-No-Retry: {last.headers['x-airbag-no-retry'] ?? 'true'}</div>
              </>
            ) : last.shimmed ? (
              <>
                <div className="outcome-meta">{mappingSummary}</div>
                <div className="outcome-meta outcome-hash">X-Airbag-Transform-Id: {last.headers['x-airbag-transform-id']}</div>
                <div className="outcome-meta">Overhead: {last.overheadMs.toFixed(2)} ms · LLM calls: 0</div>
              </>
            ) : (
              <>
                <div className="outcome-meta">
                  Caller: {last.callerVersion} · Overhead: {last.overheadMs.toFixed(2)} ms
                </div>
                {last.headers['x-airbag-caller-mode'] && (
                  <div className="outcome-meta">Mode: {last.headers['x-airbag-caller-mode']}</div>
                )}
              </>
            )}
          </div>
        ) : (
          <div className="outcome-box">
            <div className="plan-sub">Click “Pay $49.99” to send a live request through the Airbag proxy.</div>
          </div>
        )}
      </div>

      <div className="policy-box">
        <div className="policy-muted" style={{ marginBottom: 4 }}>airbag.policy.yaml (Opt-In Allowlist)</div>
        <div>default_action: <span style={{ color: '#fbbf24' }}>{snapshot.policySummary.defaultAction}</span></div>
        <div className="policy-safe">safe_to_auto_shim:</div>
        <div className="policy-safe">&nbsp;&nbsp;{snapshot.policySummary.safeToAutoShim.join(', ')}</div>
        <div className="policy-lock">critical_never_auto_heal:</div>
        <div className="policy-lock">&nbsp;&nbsp;{snapshot.policySummary.criticalNeverAutoHeal.join(', ')}</div>
      </div>
    </section>
  );
}
