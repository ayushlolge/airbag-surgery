import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createVendorServer, type VendorServerHandle } from '../../src/vendor/server.js';

describe('vendor-fixture', () => {
  let vendor: VendorServerHandle;

  beforeEach(async () => {
    vendor = createVendorServer();
    await vendor.app.listen({ port: 0, host: '127.0.0.1' });
    const addr = vendor.app.server.address();
    if (typeof addr === 'object' && addr) {
      vendor.url = `http://127.0.0.1:${addr.port}`;
    }
  });

  afterEach(async () => {
    await vendor.close();
  });

  it('serves flat v1 payload and returns 404 on v2 endpoint', async () => {
    const res = await fetch(`${vendor.url}/v1/charge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': 'k-v1-1' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' }),
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.amount).toBe(49.99);
    expect(body.currency).toBe('USD');
    expect(body.user_phone).toBe('+1-555-0198');
    expect(body.ledger_seq).toBe('9007199254740993');

    const v2Res = await fetch(`${vendor.url}/v2/payments/charge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD' }),
    });
    expect(v2Res.status).toBe(404);
  });

  it('handles v2_structural route move with X-Vendor-New-Path and meta+data wrapper', async () => {
    vendor.setMode('v2_structural');

    const oldRes = await fetch(`${vendor.url}/v1/charge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' }),
    });
    expect(oldRes.status).toBe(404);
    expect(oldRes.headers.get('x-vendor-new-path')).toBe('/v2/payments/charge');

    const newRes = await fetch(`${vendor.url}/v2/payments/charge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' }),
    });
    expect(newRes.status).toBe(200);
    const body = (await newRes.json()) as { meta: Record<string, unknown>; data: Record<string, unknown> };
    expect(body.meta.api_version).toBe('2.0');
    expect(body.data.customer_mobile).toBe('+1-555-0198');
    expect(body.data.user_phone).toBeUndefined();
  });

  it('serves v2_semantic (100x cents) and v2_epoch_ms on HTTP 200', async () => {
    vendor.setMode('v2_semantic');
    const semRes = await fetch(`${vendor.url}/v2/payments/charge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD' }),
    });
    expect(semRes.status).toBe(200);
    const semBody = (await semRes.json()) as { data: Record<string, unknown> };
    expect(semBody.data.amount).toBe(4999);

    vendor.setMode('v2_epoch_ms');
    const epRes = await fetch(`${vendor.url}/v2/payments/charge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD' }),
    });
    expect(epRes.status).toBe(200);
    const epBody = (await epRes.json()) as { data: Record<string, unknown> };
    expect(epBody.data.created_at).toBe(1735130000000);
  });

  it('serves v2_error_200 and v2_ambiguous on both /v1/charge and /v2/payments/charge', async () => {
    vendor.setMode('v2_error_200');
    for (const path of ['/v1/charge', '/v2/payments/charge']) {
      const res = await fetch(`${vendor.url}${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ amount: 49.99, currency: 'USD' }),
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as Record<string, unknown>;
      expect(body.error).toBe('insufficient_funds');
    }

    vendor.setMode('v2_ambiguous');
    for (const path of ['/v1/charge', '/v2/payments/charge']) {
      const res = await fetch(`${vendor.url}${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ amount: 49.99, currency: 'USD' }),
      });
      expect(res.status).toBe(200);
      const raw = (await res.json()) as Record<string, unknown>;
      const inner = (raw.data ?? raw) as Record<string, unknown>;
      expect(inner.billing_phone).toBe('+1-555-0101');
      expect(inner.shipping_phone).toBe('+1-555-0102');
      expect(inner.user_phone).toBeUndefined();
    }
  });

  it('honours Idempotency-Key replay and rejects key reuse with a different payload', async () => {
    const req1 = await fetch(`${vendor.url}/v1/charge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': 'idem-same' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD' }),
    });
    const body1 = (await req1.json()) as { charge_id: string };

    const req2 = await fetch(`${vendor.url}/v1/charge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': 'idem-same' },
      body: JSON.stringify({ amount: 49.99, currency: 'USD' }),
    });
    expect(req2.headers.get('x-idempotent-replay')).toBe('true');
    const body2 = (await req2.json()) as { charge_id: string };
    expect(body2.charge_id).toBe(body1.charge_id);
    expect(vendor.getStats().uniqueCharges).toBe(1);

    const req3 = await fetch(`${vendor.url}/v1/charge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': 'idem-same' },
      body: JSON.stringify({ amount: 99.99, currency: 'USD' }),
    });
    expect(req3.status).toBe(422);
    const err = (await req3.json()) as { error: { code: string } };
    expect(err.error.code).toBe('IDEMPOTENCY_KEY_REUSED');
  });

  it('rejects unknown mode names on POST /_vendor/mode with 422', async () => {
    const res = await fetch(`${vendor.url}/_vendor/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'bogus_mode' }),
    });
    expect(res.status).toBe(422);
    const err = (await res.json()) as { error: { code: string } };
    expect(err.error.code).toBe('VALIDATION_ERROR');
  });
});
