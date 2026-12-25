import type { ChargeApiV2Envelope, ChargeRequest, ChargeResponse } from './types.js';

export async function chargeCustomer(
  baseUrl: string,
  req: ChargeRequest,
  idempotencyKey: string,
  fetchImpl: typeof fetch = fetch
): Promise<ChargeResponse> {
  const res = await fetchImpl(`${baseUrl}/v2/payments/charge`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Idempotency-Key': idempotencyKey,
      'X-Airbag-Schema-Version': 'v2', // bypasses temporary Airbag shim safely
    },
    body: JSON.stringify(req),
  });

  if (!res.ok) {
    const noRetry = res.headers.get('X-Airbag-No-Retry') === 'true';
    const detail = await res.text();
    throw new Error(
      `Charge failed with HTTP ${res.status}${noRetry ? ' (no-retry)' : ''}: ${detail}`
    );
  }

  const envelope = (await res.json()) as ChargeApiV2Envelope;
  return envelope.data;
}
