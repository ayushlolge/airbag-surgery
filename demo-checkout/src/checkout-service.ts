import { chargeCustomer } from './payment-client.js';
import { buildConfirmationSms, formatReceiptSummary } from './sms-notifier.js';
import type { ChargeRequest, CheckoutReceipt } from './types.js';

export async function processCheckout(
  baseUrl: string,
  input: ChargeRequest,
  idempotencyKey: string,
  fetchImpl: typeof fetch = fetch
): Promise<CheckoutReceipt> {
  const charge = await chargeCustomer(baseUrl, input, idempotencyKey, fetchImpl);
  const smsMessage = `${buildConfirmationSms(charge)} ${formatReceiptSummary(charge)}`;

  return {
    chargeId: charge.charge_id,
    amount: charge.amount,
    currency: charge.currency,
    phone: charge.customer_mobile,
    smsMessage,
    status: charge.status,
  };
}
