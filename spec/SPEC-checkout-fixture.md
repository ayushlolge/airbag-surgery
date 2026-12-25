# Spec: `checkout-fixture` — V1

Module ID: `checkout-fixture` | Depends on: none | Blueprint refs: §05.5, §06.2, §09, §10 (T1, T6, T7)

## Objective

A self-contained, realistic TypeScript consumer checkout application under `demo-checkout/` with its own strict `tsconfig.json` and `vitest.config.ts`. It deliberately spans **3 source files and 4 call sites** referencing `user_phone` and `/v1/charge` so that Surgery's compiler-guided locator (`tsc --noEmit`) catches every cross-file consumer — not just the HTTP client function.

## Directory Layout

```
demo-checkout/
├── tsconfig.json               # strict: true, noEmit: true (independent of root)
├── vitest.config.ts            # runs demo-checkout/tests/**/*.test.ts
├── src/
│   ├── types.ts                # ChargeRequest, ChargeResponse (v1), CheckoutReceipt, NotificationPayload
│   ├── payment-client.ts       # Call site 1: chargeCustomer() -> POST /v1/charge
│   ├── checkout-service.ts     # Call site 2: processCheckout() reads res.user_phone & returns receipt
│   └── sms-notifier.ts         # Call site 3 & 4: buildConfirmationSms() & formatReceiptSummary() read res.user_phone
└── tests/
    └── checkout.test.ts        # 6 tests (14+ assertions) verifying v1 client, service, notifier, and idempotency header
```

## Exact Public Contracts (`demo-checkout/src/`)

```ts
// demo-checkout/src/types.ts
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
```

- `payment-client.ts`: exports `chargeCustomer(baseUrl: string, req: ChargeRequest, idempotencyKey: string, fetchImpl?: typeof fetch): Promise<ChargeResponse>`. Sends `POST ${baseUrl}/v1/charge` with `Content-Type: application/json` and `Idempotency-Key: idempotencyKey`.
- `checkout-service.ts`: exports `processCheckout(baseUrl: string, input: ChargeRequest, idempotencyKey: string, fetchImpl?: typeof fetch): Promise<CheckoutReceipt>`. Calls `chargeCustomer`, passes `charge` to `buildConfirmationSms` and `formatReceiptSummary`, reads `charge.user_phone`.
- `sms-notifier.ts`: exports `buildConfirmationSms(charge: ChargeResponse): string` and `formatReceiptSummary(charge: ChargeResponse): string`.

## Surgery Compatibility Rules

- **Baseline state (before PR #1):** `demo-checkout/` builds cleanly with `tsc -p demo-checkout/tsconfig.json --noEmit` and passes 6/6 tests (`npm run test:checkout`) against either mocked `fetch` or a live proxy serving `v1` (or `v2_structural` with Airbag shim ON!).
- **After Surgery PR #1:**
  - `types.ts` defines the v2 `ChargeResponse` shape (with `customer_mobile`, unwrapping `data` in `payment-client.ts`).
  - `payment-client.ts` targets `/v2/payments/charge` AND adds header `'X-Airbag-Schema-Version': 'v2'`.
  - `checkout-service.ts` and `sms-notifier.ts` compile cleanly with zero `as any` / `@ts-ignore`.
  - **CRITICAL:** `demo-checkout/tests/checkout.test.ts` is NOT silently rewritten to weaken assertions — the Anti-Gaming Gate explicitly blocks unapproved edits under `tests/`, and Surgery documents stale v1 mock fixtures explicitly in PR #1's checklist (and verifies via a temporary contract test harness outside `tests/` or against the live v2 proxy!).
  - Wait — subtle detail caught right here! In `demo-checkout/tests/checkout.test.ts`, if unit tests mock `/v1/charge` returning flat `{ user_phone }`, then after `payment-client.ts` changes to `/v2/payments/charge` expecting `{ data: { customer_mobile } }`, a test asserting flat `{ user_phone }` on a mocked v1 response would fail unless either:
    1. Pure `sms-notifier` / `checkout-service` contract tests are updated in a **separate human-approved fixture step**, OR
    2. `payment-client.test` verifies via a live/local `v2` contract runner (`tests/e2e/` or Surgery's sanitized v2 fixture replay), while `demo-checkout/tests/checkout.test.ts` tests the **public behavior contract** (`CheckoutReceipt.phone === '+1-555-0198'`, `chargeId`, `amount`, `smsMessage`) and `payment-client` accepts a v2-mocked fixture when running against v2!
    - **Decision to lock in spec:** `demo-checkout/tests/checkout.test.ts` asserts against **domain outputs** (`receipt.phone`, `receipt.chargeId`, `receipt.amount`, `receipt.smsMessage`) and verifies `Idempotency-Key` is forwarded. For Surgery PR #1 verification, Surgery runs:
      1. `tsc -p demo-checkout/tsconfig.json --noEmit` (must exit `0`),
      2. Anti-Gaming Gate on the worktree diff (zero edits to `demo-checkout/tests/`, zero suppressions, zero assertion drops), and
      3. Contract verification harness running the migrated `chargeCustomer` / `processCheckout` against **sanitized captured v2 fixtures** in-memory (proving 100% pass against v2 without weakening or tampering with `demo-checkout/tests/`!). And it explicitly notes in the PR #1 body: *"Human review requested: update stale v1 mock fixture in `tests/checkout.test.ts` after merge."* — directly honoring Blueprint §06.2!

## Testing Strategy (`demo-checkout/tests/checkout.test.ts`)

6 tests, ≥ 14 assertions total:
1. `chargeCustomer` sends `POST /v1/charge` with `Content-Type` and `Idempotency-Key` header.
2. `chargeCustomer` parses a valid v1 response including 64-bit string `ledger_seq`.
3. `chargeCustomer` throws a clear error on non-2xx responses (e.g. `404` or `502` with `X-Airbag-No-Retry: true`).
4. `processCheckout` returns `CheckoutReceipt` with matching `chargeId`, `amount`, `currency`, `phone`.
5. `buildConfirmationSms` includes formatted amount and masked/display phone number.
6. `formatReceiptSummary` includes status, charge ID, amount, and phone number.

## Boundaries

- **Always:** Zero external runtime dependencies in `demo-checkout/` (uses native `fetch` only).
- **Never:** Modify `demo-checkout/tests/` automatically inside Surgery.
