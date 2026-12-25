import type { ChargeRequest, ChargeResponse } from './types.js';

export async function chargeCustomer(
  baseUrl: string,
  req: ChargeRequest,
  idempotencyKey: string,
  fetchImpl: typeof fetch = fetch
): Promise<ChargeResponse> {
  const res = await fetchImpl(`${baseUrl}/v1/charge`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Idempotency-Key': idempotencyKey,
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

  return (await res.json()) as ChargeResponse;
}
