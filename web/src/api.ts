import type { ControlPlaneSnapshot, PullRequestRecord, VendorMode } from './types.js';

const SESSION_RE = /^[a-zA-Z0-9_-]{8,64}$/;

export const SESSION_ID: string = (() => {
  if (typeof window === 'undefined') return 'default';
  try {
    const url = new URL(window.location.href);
    const existing = url.searchParams.get('session');
    if (existing && SESSION_RE.test(existing)) return existing;
    const next =
      typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : `s_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
    url.searchParams.set('session', next);
    window.history.replaceState(null, '', url.toString());
    return next;
  } catch {
    return 'default';
  }
})();

function sessionHeaders(extra?: Record<string, string>): Record<string, string> {
  return SESSION_ID === 'default'
    ? { ...(extra ?? {}) }
    : { 'x-airbag-session': SESSION_ID, ...(extra ?? {}) };
}

export async function readJsonResponse<T>(res: Response, allow422 = false): Promise<T> {
  const text = await res.text();
  let parsed: (T & { error?: { message?: string } }) | null = null;
  if (text) {
    try {
      parsed = JSON.parse(text) as T & { error?: { message?: string } };
    } catch {
      parsed = null;
    }
  }
  if (!res.ok && !(allow422 && res.status === 422)) {
    const snippet = text.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 140);
    throw new Error(parsed?.error?.message ?? (snippet || `Request failed (${res.status})`));
  }
  if (parsed === null) {
    throw new Error(`Expected JSON response (${res.status})`);
  }
  return parsed;
}

async function postJson<T>(url: string, body: unknown = {}, allow422 = false): Promise<T> {
  const res = await fetch(url, {
    method: 'POST',
    headers: sessionHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(body),
  });
  return readJsonResponse<T>(res, allow422);
}

export const api = {
  getState: async (): Promise<ControlPlaneSnapshot> => {
    const res = await fetch('/api/state', { headers: sessionHeaders() });
    return readJsonResponse<ControlPlaneSnapshot>(res);
  },
  pay: (opts: { amount?: number; currency?: 'USD' | 'JPY'; callerVersion?: 'v1' | 'v2' }) =>
    postJson('/api/checkout/pay', opts, true),
  burst: (opts: { count: number; currency?: 'USD' | 'JPY'; callerVersion?: 'v1' | 'v2' }) =>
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
    const res = await fetch('/api/policy', { headers: sessionHeaders() });
    return readJsonResponse<{ yaml: string }>(res);
  },
  updatePolicy: async (yaml: string): Promise<{ updated: boolean }> => {
    const res = await fetch('/api/policy', {
      method: 'PUT',
      headers: sessionHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ yaml }),
    });
    const data = await readJsonResponse<{ updated?: boolean }>(res);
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
    const res = await fetch('/api/audit', { headers: sessionHeaders() });
    return readJsonResponse(res);
  },
};
