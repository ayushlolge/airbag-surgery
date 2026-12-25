import { describe, expect, it, vi } from 'vitest';
import { chargeCustomer } from '../src/payment-client.js';
import { processCheckout } from '../src/checkout-service.js';
import { buildConfirmationSms, formatReceiptSummary } from '../src/sms-notifier.js';
import type { ChargeResponse } from '../src/types.js';

const V1_SAMPLE: ChargeResponse = {
  charge_id: 'ch_1001',
  status: 'paid',
  amount: 49.99,
  currency: 'USD',
  user_phone: '+1-555-0198',
  created_at: 1735130000,
  ledger_seq: '9007199254740993',
};

describe('demo-checkout (v1 contract)', () => {
  it('sends POST /v1/charge with Content-Type and Idempotency-Key header', async () => {
    const mockFetch = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(JSON.stringify(V1_SAMPLE), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    );

    await chargeCustomer(
      'http://127.0.0.1:3100/proxy',
      { amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' },
      'idem_order_42',
      mockFetch
    );

    expect(mockFetch).toHaveBeenCalledTimes(1);
    const [url, init] = mockFetch.mock.calls[0]!;
    expect(String(url)).toBe('http://127.0.0.1:3100/proxy/v1/charge');
    expect(init?.method).toBe('POST');
    const headers = init?.headers as Record<string, string>;
    expect(headers['Content-Type']).toBe('application/json');
    expect(headers['Idempotency-Key']).toBe('idem_order_42');
  });

  it('parses a valid v1 response including 64-bit string ledger_seq', async () => {
    const mockFetch = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(JSON.stringify(V1_SAMPLE), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    );

    const res = await chargeCustomer(
      'http://127.0.0.1:3100/proxy',
      { amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' },
      'idem_order_43',
      mockFetch
    );

    expect(res.charge_id).toBe('ch_1001');
    expect(res.user_phone).toBe('+1-555-0198');
    expect(res.ledger_seq).toBe('9007199254740993');
  });

  it('throws a descriptive error on non-2xx responses with X-Airbag-No-Retry flag', async () => {
    const mockFetch = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(JSON.stringify({ error: { code: 'AIRBAG_SEMANTIC_DRIFT_BLOCKED', message: '100x jump' } }), {
        status: 422,
        headers: { 'Content-Type': 'application/json', 'X-Airbag-No-Retry': 'true' },
      })
    );

    await expect(
      chargeCustomer(
        'http://127.0.0.1:3100/proxy',
        { amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' },
        'idem_order_44',
        mockFetch
      )
    ).rejects.toThrow(/422/);
  });

  it('processCheckout returns CheckoutReceipt with matching fields', async () => {
    const mockFetch = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(JSON.stringify(V1_SAMPLE), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    );

    const receipt = await processCheckout(
      'http://127.0.0.1:3100/proxy',
      { amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' },
      'idem_order_45',
      mockFetch
    );

    expect(receipt.chargeId).toBe('ch_1001');
    expect(receipt.amount).toBe(49.99);
    expect(receipt.currency).toBe('USD');
    expect(receipt.phone).toBe('+1-555-0198');
    expect(receipt.status).toBe('paid');
  });

  it('buildConfirmationSms includes formatted amount and customer phone', () => {
    const sms = buildConfirmationSms(V1_SAMPLE);
    expect(sms).toContain('49.99 USD');
    expect(sms).toContain('+1-555-0198');
  });

  it('formatReceiptSummary includes status, charge ID, amount, and phone', () => {
    const summary = formatReceiptSummary(V1_SAMPLE);
    expect(summary).toContain('paid');
    expect(summary).toContain('ch_1001');
    expect(summary).toContain('+1-555-0198');
  });
});
