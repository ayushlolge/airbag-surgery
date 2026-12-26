import { useEffect, useRef, useState } from 'react';
import { api, SESSION_ID } from './api';
import { ChaosPanel } from './components/ChaosPanel';
import { CheckoutPanel } from './components/CheckoutPanel';
import { ControlPlanePanel } from './components/ControlPlanePanel';
import { OpsPanel } from './components/OpsPanel';
import { PipelineHeader } from './components/PipelineHeader';
import { SurgeryView } from './components/SurgeryView';
import type { ControlPlaneSnapshot, VendorMode } from './types';

function actBadge(act: ControlPlaneSnapshot['act']): { label: string; dot: string } {
  switch (act) {
    case 'ACT_0_BASELINE':
      return { label: 'Act 0 · Healthy Baseline', dot: 'dot-green' };
    case 'ACT_1_SHIM_ACTIVE':
      return { label: 'Act 1 · Auto-Shim Active', dot: 'dot-green' };
    case 'ACT_2_SEMANTIC_BLOCKED':
      return { label: 'Act 2 · 100× Bug Blocked', dot: 'dot-red' };
    case 'ACT_3_PR1_OPEN':
      return { label: 'Act 3 · Surgery PR #1 Open', dot: 'dot-purple' };
    case 'ACT_3_PR2_OPEN':
      return { label: 'Act 3 · PR #2 Pending Merge', dot: 'dot-amber' };
    case 'ACT_3_SHIM_RETIRED':
      return { label: 'Act 3 · Shim Retired (0 Debt)', dot: 'dot-green' };
  }
}

export function App() {
  const [snapshot, setSnapshot] = useState<ControlPlaneSnapshot | null>(null);
  const [tab, setTab] = useState<'console' | 'surgery' | 'ops'>('console');
  const [busy, setBusy] = useState(false);
  const [demoStep, setDemoStep] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const inFlightRef = useRef(false);
  const lastSseAtRef = useRef(0);

  useEffect(() => {
    void api.getState().then(setSnapshot).catch((e) => setError(String(e)));

    const esUrl = SESSION_ID === 'default' ? '/api/events' : `/api/events?session=${encodeURIComponent(SESSION_ID)}`;
    const es = new EventSource(esUrl);
    es.addEventListener('state', (ev) => {
      try {
        lastSseAtRef.current = Date.now();
        setSnapshot(JSON.parse((ev as MessageEvent<string>).data) as ControlPlaneSnapshot);
      } catch {
        // Ignore malformed frame
      }
    });
    es.onerror = () => {
      if (es.readyState === EventSource.CLOSED) {
        setError('Live SSE stream disconnected; refresh or click Reset Demo.');
      }
    };
    return () => {
      es.close();
    };
  }, []);

  const runAction = async (fn: () => Promise<unknown>) => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setError(null);
    setBusy(true);
    try {
      const startedAt = Date.now();
      await fn();
      const latest = await api.getState();
      if (lastSseAtRef.current <= startedAt) {
        setSnapshot(latest);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      inFlightRef.current = false;
      setBusy(false);
    }
  };

  const runGuidedDemo = () =>
    void runAction(async () => {
      let currentStep = 'Resetting to Act 0';
      try {
        setTab('console');
        setDemoStep(`${currentStep}…`);
        await api.resetDemo();
        await api.setProxyMode('enforce');
        currentStep = 'Act 0: USD + JPY baseline';
        setDemoStep(`${currentStep}…`);
        await api.pay({ amount: 49.99, currency: 'USD', callerVersion: 'v1' });
        await api.pay({ amount: 7500, currency: 'JPY', callerVersion: 'v1' });
        currentStep = 'Act 1: Healing structural drift (0 LLM)';
        setDemoStep(`${currentStep}…`);
        await api.setMode('v2_structural');
        await api.pay({ amount: 49.99, currency: 'USD', callerVersion: 'v1' });
        await api.pay({ amount: 49.99, currency: 'USD', callerVersion: 'v2' });
        currentStep = 'Act 2: Blocking 100× bug (HTTP 422)';
        setDemoStep(`${currentStep}…`);
        await api.setMode('v2_semantic');
        await api.pay({ amount: 49.99, currency: 'USD', callerVersion: 'v1' });
        await api.pay({ amount: 49.99, currency: 'USD', callerVersion: 'v1' });
        currentStep = 'Act 3: Opening Surgery PR #1';
        setDemoStep(`${currentStep}…`);
        await api.setMode('v2_structural');
        await api.runPr1();
        currentStep = 'Act 3: 14d drain → Merging PR #2';
        setDemoStep(`${currentStep}…`);
        const drain = await api.runDrain({ v1Count: 0, v2Count: 240, drainDays: 14 });
        if (!drain.pr2) {
          throw new Error(drain.drainCheck.reason || 'PR #2 was not generated after drain check.');
        }
        await api.mergePr2(drain.pr2.prId);
        currentStep = 'Verifying migrated v2 caller (0 shims)';
        setDemoStep(`${currentStep}…`);
        await api.pay({ amount: 49.99, currency: 'USD', callerVersion: 'v2' });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throw new Error(`${currentStep} failed: ${msg}`);
      } finally {
        setDemoStep(null);
      }
    });

  if (!snapshot) {
    return (
      <div className="app-shell">
        <div className="card">Connecting to Airbag + Surgery Control Plane…</div>
      </div>
    );
  }

  const badge = actBadge(snapshot.act);
  const isEnforce = snapshot.proxyMode === 'enforce';
  const stagedCount = snapshot.stagedRules?.length ?? 0;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand-group">
          <div className="brand-icon" aria-hidden="true">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              <path d="m9 12 2 2 4-4" />
            </svg>
          </div>
          <div>
            <div className="brand-title">Airbag + Surgery</div>
            <div className="brand-sub">Zero-downtime API drift defense · Zero permanent shims</div>
          </div>
        </div>

        <div className="status-group" aria-label="Read-only system status">
          <span className="status-badge">
            <span className={`status-dot ${badge.dot}`} aria-hidden="true" />
            <span>{badge.label}</span>
          </span>
          <span className="status-badge">
            <span className="status-dot dot-blue" aria-hidden="true" />
            <span>{snapshot.githubConnected ? 'GITHUB CONNECTED' : 'LOCAL WORKTREE · ZERO SECRETS'}</span>
          </span>
        </div>

        <div className="controls-group" aria-label="Global controls">
          <button
            type="button"
            role="switch"
            aria-checked={isEnforce}
            className="mode-switch"
            disabled={busy}
            title="Switch between Enforce Mode (heals & blocks traffic) and Shadow Mode (observe only)"
            onClick={() => void runAction(() => api.setProxyMode(isEnforce ? 'shadow' : 'enforce'))}
          >
            <span>{isEnforce ? 'Enforce Mode' : 'Shadow (Observe)'}</span>
            <span className={`switch-track ${isEnforce ? 'on' : 'shadow'}`} aria-hidden="true">
              <span className="switch-thumb" />
            </span>
          </button>

          <button
            type="button"
            className="btn-accent"
            disabled={busy}
            title="Automatically replay Act 0 → Act 1 → Act 2 → Act 3 Surgery end-to-end"
            onClick={runGuidedDemo}
          >
            {demoStep ? 'Running Demo…' : 'Run Guided Demo'}
          </button>

          <button
            type="button"
            className="btn-quiet"
            disabled={busy}
            title="Reset demo state back to clean Act 0 baseline"
            onClick={() => {
              setDemoStep(null);
              void runAction(() => api.resetDemo());
            }}
          >
            Reset Demo
          </button>
        </div>

        <nav className="tab-bar" role="tablist" aria-label="Workspace views">
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'console'}
            className={`tab-btn ${tab === 'console' ? 'active' : ''}`}
            onClick={() => setTab('console')}
          >
            Live Control Plane
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'surgery'}
            className={`tab-btn ${tab === 'surgery' ? 'active' : ''}`}
            onClick={() => setTab('surgery')}
          >
            Two-Phase Surgery ({snapshot.pullRequests.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'ops'}
            className={`tab-btn ${tab === 'ops' ? 'active' : ''}`}
            onClick={() => setTab('ops')}
          >
            {stagedCount > 0 ? `Ops & Audit (${stagedCount} staged)` : 'Ops & Audit'}
          </button>
        </nav>
      </header>

      {demoStep && (
        <div
          role="status"
          aria-live="polite"
          className="pill pill-blue"
          style={{ borderRadius: 8, padding: '8px 12px' }}
        >
          Guided Demo: {demoStep}
        </div>
      )}
      {error && <div className="error-banner" role="alert">{error}</div>}

      {tab === 'console' && (
        <PipelineHeader snapshot={snapshot} onOpenSurgeryTab={() => setTab('surgery')} />
      )}

      {tab === 'console' ? (
        <main className="grid-3">
          <CheckoutPanel
            snapshot={snapshot}
            busy={busy}
            onPay={(opts) => void runAction(() => api.pay(opts))}
            onBurst={(opts) => void runAction(() => api.burst(opts))}
          />
          <ControlPlanePanel snapshot={snapshot} />
          <ChaosPanel
            snapshot={snapshot}
            busy={busy}
            onSetMode={(mode: VendorMode) => void runAction(() => api.setMode(mode))}
            onRunPr1={() =>
              void runAction(async () => {
                await api.runPr1();
                setTab('surgery');
              })
            }
            onRunDrain={() =>
              void runAction(async () => {
                await api.runDrain({ v1Count: 0, v2Count: 240, drainDays: 14 });
                setTab('surgery');
              })
            }
            onOpenSurgeryTab={() => setTab('surgery')}
          />
        </main>
      ) : tab === 'surgery' ? (
        <main>
          <SurgeryView
            snapshot={snapshot}
            busy={busy}
            onRunPr1={() => void runAction(() => api.runPr1())}
            onRunDrain={() => void runAction(() => api.runDrain({ v1Count: 0, v2Count: 240, drainDays: 14 }))}
            onMergePr2={(prId) => void runAction(() => api.mergePr2(prId))}
          />
        </main>
      ) : (
        <main>
          <OpsPanel
            snapshot={snapshot}
            busy={busy}
            onPromoteRule={(endpoint) => void runAction(() => api.promoteShadowRule(endpoint))}
          />
        </main>
      )}
    </div>
  );
}
