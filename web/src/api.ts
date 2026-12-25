import type { ControlPlaneSnapshot, PullRequestRecord, VendorMode } from './types';

async function postJson<T>(url: string, body: unknown = {}, allow422 = false): Promise<T> {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  let data: (T & { error?: { message?: string } }) | null = null;
  if (text) {
    try {
      data = JSON.parse(text) as T & { error?: { message?: string } };
    } catch {
      data = null;
    }
  }
  if (!res.ok && !(allow422 && res.status === 422)) {
    throw new Error(data?.error?.message ?? `Request failed (HTTP ${res.status})`);
  }
  if (data === null) {
    throw new Error(`Empty response from server (HTTP ${res.status})`);
  }
  return data;
}

export const api = {
  getState: async (): Promise<ControlPlaneSnapshot> => {
    const res = await fetch('/api/state');
    if (!res.ok) throw new Error(`State fetch failed (HTTP ${res.status})`);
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
  promoteShadowRule: (endpoint: string) => postJson<{ promoted: boolean }>('/api/shadow/promote', { endpoint }),
  getPolicy: async (): Promise<{ yaml: string }> => {
    const res = await fetch('/api/policy');
    if (!res.ok) throw new Error(`Policy fetch failed (${res.status})`);
    return (await res.json()) as { yaml: string };
  },
  updatePolicy: async (yaml: string): Promise<{ updated: boolean }> => {
    const res = await fetch('/api/policy', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ yaml }),
    });
    const data = (await res.json()) as { updated?: boolean; error?: { message?: string } };
    if (!res.ok) throw new Error(data.error?.message ?? `Policy update failed (${res.status})`);
    return { updated: Boolean(data.updated) };
  },
  getAuditLog: async (): Promise<{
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
  }> => {
    const res = await fetch('/api/audit');
    if (!res.ok) throw new Error(`Audit log fetch failed (${res.status})`);
    return (await res.json()) as {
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
    };
  },
};
