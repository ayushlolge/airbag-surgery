import type { ControlPlaneSnapshot, PullRequestRecord, VendorMode } from './types';

async function postJson<T>(url: string, body: unknown = {}, allow422 = false): Promise<T> {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data = (await res.json()) as T & { error?: { message?: string } };
  if (!res.ok && !(allow422 && res.status === 422)) {
    throw new Error(data.error?.message ?? `Request failed (${res.status})`);
  }
  return data;
}

export const api = {
  getState: async (): Promise<ControlPlaneSnapshot> => {
    const res = await fetch('/api/state');
    return (await res.json()) as ControlPlaneSnapshot;
  },
  pay: (opts: { amount?: number; currency?: 'USD' | 'JPY'; callerVersion?: 'v1' | 'v2' }) =>
    postJson('/api/checkout/pay', opts, true),
  burst: (opts: { count: number; currency: 'USD' | 'JPY'; callerVersion?: 'v1' | 'v2' }) =>
    postJson<{ sent: number; succeeded: number; shimmed: number; blocked: number; llmCallsUsed: number }>(
      '/api/traffic/burst',
      opts
    ),
  setMode: (mode: VendorMode) => postJson<{ mode: VendorMode; previousMode: VendorMode }>('/api/vendor/mode', { mode }),
  setProxyMode: (mode: 'enforce' | 'shadow') =>
    postJson<{ mode: 'enforce' | 'shadow'; previousMode: 'enforce' | 'shadow' }>('/api/proxy/mode', { mode }),
  runPr1: () => postJson<PullRequestRecord>('/api/surgery/pr1'),
  runDrain: (opts: { v1Count: number; v2Count: number; drainDays: number }) =>
    postJson<{ drainCheck: { eligibleForPr2: boolean; reason: string }; pr2?: PullRequestRecord }>(
      '/api/surgery/drain',
      opts
    ),
  mergePr2: (prId: string) => postJson('/api/surgery/pr2/merge', { prId }),
  resetDemo: () => postJson<ControlPlaneSnapshot>('/api/demo/reset'),
};
