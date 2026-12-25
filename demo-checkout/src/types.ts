export interface ChargeRequest {
  amount: number;
  currency: 'USD' | 'EUR' | 'GBP' | 'JPY';
  user_phone: string;
  note?: string;
}

export interface ChargeResponse {
  charge_id: string;
  status: 'paid' | 'failed';
  amount: number;
  currency: string;
  user_phone: string;
  created_at: number;
  ledger_seq: string;
}

export interface CheckoutReceipt {
  chargeId: string;
  amount: number;
  currency: string;
  phone: string;
  smsMessage: string;
  status: 'paid' | 'failed';
}
