import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { EscalationBot } from '../../src/escalation/bot.js';
import { createControlPlaneServer, type ControlPlaneHandle } from '../../src/server/index.js';

describe('Round 8 — Live Soak, Multi-Client SSE Lifecycle & Ring-Buffer Bounds', () => {
  let cp: ControlPlaneHandle;

  beforeEach(async () => {
    cp = await createControlPlaneServer({ vendorPort: 0 });
    await cp.app.listen({ port: 0, host: '127.0.0.1' });
    const addr = cp.app.server.address();
    if (typeof addr === 'object' && addr) {
      cp.url = `http://127.0.0.1:${addr.port}`;
    }
  });

  afterEach(async () => {
    await cp.close();
  });

  it('R8.1: broadcasts live events to 5 concurrent SSE clients, tolerates abrupt disconnect, and closes promptly', async () => {
    const controllers = Array.from({ length: 5 }, () => new AbortController());
    const received = new Array<number>(5).fill(0);

    const tasks = controllers.map((ctrl, idx) =>
      (async () => {
        try {
          const res = await fetch(`${cp.url}/api/events`, { signal: ctrl.signal });
          const reader = res.body!.getReader();
          const dec = new TextDecoder();
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            const txt = dec.decode(value, { stream: true });
            const hits = txt.match(/event: (state|log)/g);
            if (hits) received[idx] = (received[idx] ?? 0) + hits.length;
          }
        } catch {
          // Expected on abort
        }
      })()
    );

    await new Promise((r) => setTimeout(r, 150));
    // Abruptly drop clients 0 and 1
    controllers[0]!.abort();
    controllers[1]!.abort();

    // Broadcast more events to surviving clients 2, 3, 4
    await fetch(`${cp.url}/api/checkout/pay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD' }),
    });
    await new Promise((r) => setTimeout(r, 150));

    for (const i of [2, 3, 4]) {
      expect(received[i]).toBeGreaterThanOrEqual(2);
    }

    // Close server cleanly WITHOUT hanging while clients 2, 3, 4 remain open!
    const t0 = Date.now();
    await cp.close();
    const closeMs = Date.now() - t0;
    expect(closeMs).toBeLessThan(3000);

    for (const c of controllers) c.abort();
    await Promise.allSettled(tasks);
  });

  it('R8.2: bounds events (<=80 exposed), verifiedV2Samples (<=20), and EscalationBot storm (100x -> 1 issue)', async () => {
    await fetch(`${cp.url}/api/vendor/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'v2_structural' }),
    });
    for (let i = 0; i < 40; i++) {
      await fetch(`${cp.url}/api/checkout/pay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ amount: 49.99, currency: 'USD' }),
      });
    }
    expect(cp.proxy.getVerifiedV2Samples('POST /v1/charge').length).toBeLessThanOrEqual(20);
    const snap = (await (await fetch(`${cp.url}/api/state`)).json()) as { events: unknown[] };
    expect(snap.events.length).toBeLessThanOrEqual(80);

    // 100 identical escalations collapse to exactly 1 issue with occurrences === 100
    const bot = new EscalationBot();
    const drift = {
      eventId: 'e_storm',
      signature: 'sig_storm_100',
      endpointKey: 'POST /v1/charge',
      kind: 'semantic_magnitude' as const,
      severity: 'CRITICAL' as const,
      timestamp: new Date().toISOString(),
      baselineCohortId: 'v1',
      observedCohortId: 'cand',
      envelopeDetected: null,
      routeMovedTo: null,
      removedPaths: [],
      addedPaths: [],
      typeChanges: [],
      sanitizedSample: { amount: 4999 },
    };
    for (let i = 0; i < 100; i++) {
      await bot.escalate({ drift, reason: 'storm' });
    }
    expect(bot.listIssues()).toHaveLength(1);
    expect(bot.listIssues()[0]?.occurrences).toBe(100);
  });

  it('R8.3: vendor reset clears all counters and idempotency history cleanly', async () => {
    await fetch(`${cp.url}/api/checkout/pay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', idempotencyKey: 'reset_idem_1' }),
    });
    expect(cp.vendor.getStats().uniqueCharges).toBe(1);
    cp.vendor.reset();
    expect(cp.vendor.getStats()).toEqual({ requestCount: 0, uniqueCharges: 0, idempotentReplays: 0 });
  });
});
