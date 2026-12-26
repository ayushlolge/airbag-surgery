import { useState } from 'react';
import type { ControlPlaneSnapshot } from '../types';

interface Props {
  snapshot: ControlPlaneSnapshot;
  busy: boolean;
  onPay: (opts: { amount?: number; currency?: 'USD' | 'JPY'; callerVersion?: 'v1' | 'v2' }) => void;
  onBurst: (opts: { count: number; currency?: 'USD' | 'JPY'; callerVersion?: 'v1' | 'v2' }) => void;
}

export function CheckoutPanel({ snapshot, busy, onPay, onBurst }: Props) {
  const [callerVersion, setCallerVersion] = useState<'v1' | 'v2'>('v1');
  const last = snapshot.lastResponse;
  const lastBody = (last?.body ?? null) as Record<string, unknown> | null;
  const lastErr = lastBody && typeof lastBody.error === 'object' ? (lastBody.error as { message?: string }) : null;
  const activeRule = snapshot.activeRules[0] ?? snapshot.retiredRules[0]?.rule;
  const renameOp = activeRule?.response_ops.find((op) => op.op === 'rename');
  const unwrapOp = activeRule?.response_ops.find((op) => op.op === 'unwrap');
  const routeRewrite = activeRule?.route_rewrite?.to_path;

  return (
    <section className="card" aria-label="Checkout App">
      <div className="card-header">
        <div>
          <div className="step-kicker">Step 1 · Simulate Caller</div>
          <h2 className="card-heading">Checkout App</h2>
          <p className="card-sub">Send live payment traffic through the Airbag proxy</p>
        </div>
        <span className="pill pill-muted">PartnerPay · REST</span>
      </div>

      <div className="plan-box">
        <div>
          <div className="plan-name">Pro Team Plan (Monthly)</div>
          <div className="plan-sub">Sample checkout client behind Airbag proxy</div>
        </div>
        <div className="plan-row">
          <span className="plan-sub">Expected Amount</span>
          <span className="plan-price tabular-nums">$49.99 USD</span>
        </div>
        <div className="plan-row">
          <span className="plan-sub">Customer Phone</span>
          <span className="mono">+1-555-0198</span>
        </div>
        <div className="plan-row">
          <span className="plan-sub">Caller Version</span>
          <span className="mono" style={{ color: callerVersion === 'v2' ? '#adc6ff' : '#ffb95f' }}>
            {callerVersion === 'v2' ? 'v2 (hdr: v2)' : 'v1 (legacy)'}
          </span>
        </div>
      </div>

      <div>
        <div className="card-title" style={{ marginBottom: 4 }}>Caller Contract</div>
        <div className="caller-toggle" role="group" aria-label="Caller schema version">
          <button
            type="button"
            className={`caller-btn ${callerVersion === 'v1' ? 'active' : ''}`}
            aria-pressed={callerVersion === 'v1'}
            onClick={() => setCallerVersion('v1')}
          >
            v1 (legacy)
          </button>
          <button
            type="button"
            className={`caller-btn ${callerVersion === 'v2' ? 'active' : ''}`}
            aria-pressed={callerVersion === 'v2'}
            onClick={() => setCallerVersion('v2')}
          >
            v2 (hdr: v2)
          </button>
        </div>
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
          title="Send 10 back-to-back payments with zero LLM calls"
          onClick={() => onBurst({ count: 10, currency: 'USD', callerVersion })}
        >
          10× Burst (0 LLM)
        </button>
        <button
          type="button"
          className="btn-secondary"
          disabled={busy}
          title="Verify zero-decimal JPY currency does not trigger a false 100× alert"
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
                  ? `BLOCKED BEFORE CHARGE · HTTP ${last.status}`
                  : last.shimmed
                    ? `200 OK · AUTO-RECOVERED (0 LLM)`
                    : last.callerVersion === 'v2'
                      ? `200 OK · V2 HEADER BYPASS`
                      : `200 OK · PAYMENT SUCCEEDED`}
            </div>
            {last.blocked ? (
              <>
                <div className="outcome-meta">
                  Airbag blocked settlement: {lastErr?.message ?? 'Vendor payload failed safety guard.'} Converted to
                  HTTP {last.status} with X-Airbag-No-Retry: {last.headers['x-airbag-no-retry'] ?? 'true'}.
                </div>
              </>
            ) : last.shimmed ? (
              <>
                {routeRewrite && (
                  <div className="outcome-meta">Route rewritten: /v1/charge → {routeRewrite}</div>
                )}
                {unwrapOp && (
                  <div className="outcome-meta">Envelope unwrapped: {String(unwrapOp.from)}.*</div>
                )}
                {renameOp && (
                  <div className="outcome-meta">
                    Field mapped: {String(renameOp.to)} ← {String(renameOp.from)}
                  </div>
                )}
                <div className="outcome-meta">X-Airbag-Transform-Id: {last.headers['x-airbag-transform-id']}</div>
                <div className="outcome-meta tabular-nums">
                  Overhead: {last.overheadMs.toFixed(2)} ms · LLM calls: 0
                </div>
              </>
            ) : (
              <>
                <div className="outcome-meta tabular-nums">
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
            <div className="plan-sub">Click “Pay $49.99” to send a live payment through the Airbag proxy.</div>
          </div>
        )}
      </div>

      <details className="drawer">
        <summary className="drawer-summary">
          <span>Safety Policy Allowlist</span>
          <span className="mono" style={{ fontSize: 11 }}>airbag.policy.yaml</span>
        </summary>
        <div className="drawer-body policy-box">
          <div>default_action: <span style={{ color: '#ffb95f' }}>{snapshot.policySummary.defaultAction}</span></div>
          <div className="policy-safe">safe_to_auto_shim: {snapshot.policySummary.safeToAutoShim.join(', ')}</div>
          <div className="policy-lock">
            critical_never_auto_heal: {snapshot.policySummary.criticalNeverAutoHeal.join(', ')}
          </div>
        </div>
      </details>
    </section>
  );
}
