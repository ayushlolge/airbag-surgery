import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const readWeb = (rel: string) => readFileSync(resolve(process.cwd(), 'web/src', rel), 'utf8');

describe('UI/UX 10-Iteration Redesign Contracts', () => {
  it('Iteration 1: enforces high-contrast tokens, tabular-nums, and >=44px mobile touch targets', () => {
    const css = readWeb('styles.css');
    expect(css).toContain('--surface-inset:');
    expect(css).toContain('tabular-nums');
    expect(css).toContain('min-height: 44px');
    expect(css).toContain('.btn-disabled-locked');
  });

  it('Iteration 2: separates read-only status badges from interactive role="switch" Enforce/Shadow toggle and removes duplicate Reset', () => {
    const app = readWeb('App.tsx');
    const chaos = readWeb('components/ChaosPanel.tsx');
    expect(app).toContain('role="switch"');
    expect(app).toContain('aria-checked=');
    expect(app).toContain('Run Guided Demo');
    expect(app).toContain('Reset Demo');
    expect(chaos).not.toContain('>Reset Demo<');
  });

  it('Iteration 3: renders a 4-stage live PipelineHeader and plain-English Next Step cue', () => {
    const app = readWeb('App.tsx');
    const pipeline = readWeb('components/PipelineHeader.tsx');
    expect(app).toContain('PipelineHeader');
    expect(pipeline).toContain('Caller App');
    expect(pipeline).toContain('Airbag Proxy');
    expect(pipeline).toContain('Vendor API');
    expect(pipeline).toContain('Surgery PRs');
    expect(pipeline).toContain('Next step');
  });

  it('Iteration 4: CheckoutPanel shows route rewrite in Act 1, plain-English 200->422 explanation in Act 2, and collapsible policy', () => {
    const checkout = readWeb('components/CheckoutPanel.tsx');
    expect(checkout).toContain('to_path');
    expect(checkout).toContain('Airbag blocked settlement');
    expect(checkout).toContain('<details');
    expect(checkout).toContain('Safety Policy Allowlist');
  });

  it('Iterations 5 & 6: ControlPlanePanel pins Active Shims alongside Blocked Anomalies via tabs and provides event filters', () => {
    const cp = readWeb('components/ControlPlanePanel.tsx');
    expect(cp).toContain('Active Shims');
    expect(cp).toContain('Blocked Anomalies');
    expect(cp).toContain('Baseline Schema');
    expect(cp).toContain('role="tablist"');
    expect(cp).toContain('eventFilter');
    expect(cp).toContain('<details');
  });

  it('Iteration 7: ChaosPanel labels Act 0/1/2 clearly, collapses Red-Team Probes, and shows numeric proof progress bar', () => {
    const chaos = readWeb('components/ChaosPanel.tsx');
    expect(chaos).toContain('Act 0');
    expect(chaos).toContain('Act 1');
    expect(chaos).toContain('Act 2');
    expect(chaos).toContain('Red-Team Fault Probes');
    expect(chaos).toContain('/ 8 verified');
  });

  it('Iteration 8: SurgeryView shows prominent status pill, simulated drain label, accurate post-merge copy, and Copy Diff', () => {
    const surgery = readWeb('components/SurgeryView.tsx');
    expect(surgery).toContain('Simulated post-PR #1 pod traffic');
    expect(surgery).toContain('Copy Diff');
    expect(surgery).toContain('Temporary shim deleted');
  });

  it('Iteration 9: OpsPanel explains persistent audit chain and avoids misleading (0) tab badge when staged is 0', () => {
    const app = readWeb('App.tsx');
    const ops = readWeb('components/OpsPanel.tsx');
    expect(app).not.toContain('Ops &amp; Audit ({snapshot.stagedRules?.length ?? 0})');
    expect(ops).toContain('persists across demo resets');
  });

  it('Iteration 11: ControlPlanePanel displays live shimmed and blocked request counts for business-impact clarity', () => {
    const cp = readWeb('components/ControlPlanePanel.tsx');
    expect(cp).toContain('reqs healed');
    expect(cp).toContain('reqs stopped');
  });
});
