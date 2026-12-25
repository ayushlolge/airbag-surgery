import type { ChargeResponse } from './types.js';

export function buildConfirmationSms(charge: ChargeResponse): string {
  const formatted = charge.currency === 'JPY'
    ? `${charge.amount.toFixed(0)} ${charge.currency}`
    : `${charge.amount.toFixed(2)} ${charge.currency}`;
  return `Payment confirmed: ${formatted} to ${charge.user_phone} (ref ${charge.charge_id}).`;
}

export function formatReceiptSummary(charge: ChargeResponse): string {
  return `[${charge.status}] ${charge.charge_id} | ${charge.amount} ${charge.currency} | phone=${charge.user_phone}`;
}
