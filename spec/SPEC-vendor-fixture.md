# Spec: `vendor-fixture` — V1

Module ID: `vendor-fixture` | Depends on: none | Blueprint refs: §05.3, §05.8, §09, §10 (T1), §11

## Objective

Provide a realistic local mock Partner Pay API HTTP server (`http://127.0.0.1:4100`) that behaves like an unpinned third-party payment gateway with zero OpenAPI spec required. It supports toggling live between healthy `v1`, structural breaking changes (`v2_structural`), semantic HTTP-200 ghost bugs (`v2_semantic`, `v2_epoch_ms`, `v2_error_200`), ambiguous same-type swap (`v2_ambiguous`), and multi-currency baseline traffic (`v1_jpy`), while honestly honouring `Idempotency-Key` semantics per `api-and-interface-design`.

## Vendor Modes

```ts
export type VendorMode =
  | 'v1'             // Healthy baseline: POST /v1/charge -> { charge_id, status: "paid", amount: 49.99, currency: "USD", user_phone: "+1-555-0198", created_at: 1735130000 }
  | 'v2_structural'  // Route moved to POST /v2/payments/charge (POST /v1/charge returns 404 with hint header X-Moved-To: /v2/payments/charge or route-move catalog), wrapped in { meta: { api_version: "2.0" }, data: { ... } }, user_phone renamed to customer_mobile
  | 'v2_semantic'    // HTTP 200 OK on POST /v2/payments/charge (and /v1/charge when tested standalone), amount: 4999 (100x USD dollars -> cents!)
  | 'v2_epoch_ms'    // HTTP 200 OK, created_at jumps from 10-digit seconds (1735130000) to 13-digit ms (1735130000000)
  | 'v2_error_200'   // HTTP 200 OK, returns { error: "insufficient_funds", code: "ERR_FUNDS" } with no charge_id
  | 'v2_ambiguous'   // HTTP 200 OK, replaces flat user_phone with two sibling e164_phone keys (billing_phone, shipping_phone) to prove >= 0.15 margin guard refuses to guess
  | 'v1_jpy';        // Healthy baseline in JPY (zero-decimal currency: amount: 7500, currency: "JPY") for false-positive immunity testing
```

## HTTP Endpoints

| Method & Path | Purpose | Status & Body |
|---|---|---|
| `POST /v1/charge` | Legacy v1 charge endpoint | `200` in `v1` / `v1_jpy` / `v2_error_200` / `v2_ambiguous`; in `v2_structural` / `v2_semantic` / `v2_epoch_ms` returns `404` `{ error: { code: "ENDPOINT_MOVED", message: "Use /v2/payments/charge" } }` with header `X-Vendor-New-Path: /v2/payments/charge` |
| `POST /v2/payments/charge` | New v2 charge endpoint | `200` in `v2_structural` / `v2_semantic` / `v2_epoch_ms` / `v2_error_200` / `v2_ambiguous`; `404` in `v1` / `v1_jpy` |
| `GET /_vendor/mode` | Inspect current mode & request counters | `200` `{ mode, requestCount, uniqueCharges, idempotentReplays, startedAt }` |
| `POST /_vendor/mode` | Switch mode (`{ mode: VendorMode }`) | `200` `{ mode, previousMode }`; `422` on unknown mode |
| `POST /_vendor/reset` | Reset counters, idempotency map, and return to `v1` | `200` `{ mode: "v1" }` |
| `GET /health` | Liveness check | `200` `{ ok: true, mode }` |

## Exact Payload Contracts

**Request (`POST /v1/charge` or `/v2/payments/charge`):**
```ts
const ChargeRequestSchema = z.object({
  amount: z.number().positive().finite(),
  currency: z.enum(['USD', 'EUR', 'GBP', 'JPY']).default('USD'),
  user_phone: z.string().min(4).max(32).optional(),
  customer_mobile: z.string().min(4).max(32).optional(),
  note: z.string().max(200).optional(),
});
```
Header: `Idempotency-Key` (optional string; when present, enforced strictly!).

**Idempotency Semantics (atomic claim + payload hash guard):**
- Hash normalized request body with SHA-256 (`requestHash`).
- Track `Map<string, { state: 'in_progress' | 'succeeded' | 'failed'; requestHash: string; response?: unknown; status?: number }>`.
- Same key + different `requestHash` → `422` `{ error: { code: 'IDEMPOTENCY_KEY_REUSED', message: 'Idempotency key reused with a different payload' } }`.
- Same key + `in_progress` → `409` `{ error: { code: 'IDEMPOTENCY_IN_FLIGHT', message: 'Request with this idempotency key is already in flight' } }`.
- Same key + `succeeded` → replay exact stored response + header `X-Idempotent-Replay: true` without incrementing `uniqueCharges`.
- Never generate a random key server-side.

**Response payloads:**
- `v1`:
  ```json
  {
    "charge_id": "ch_1001",
    "status": "paid",
    "amount": 49.99,
    "currency": "USD",
    "user_phone": "+1-555-0198",
    "created_at": 1735130000,
    "ledger_seq": "9007199254740993"
  }
  ```
  (Note: also provide an optional raw JSON response test with unquoted 64-bit integer `9007199254740993` for lossless-JSON unit tests!)
- `v2_structural`:
  ```json
  {
    "meta": { "api_version": "2.0", "region": "us-east" },
    "data": {
      "charge_id": "ch_2001",
      "status": "paid",
      "amount": 49.99,
      "currency": "USD",
      "customer_mobile": "+1-555-0198",
      "created_at": 1735130000,
      "ledger_seq": "9007199254740993"
    }
  }
  ```
- `v2_semantic`: same wrapper as `v2_structural`, except `amount: Math.round(req.amount * 100)` (so `49.99` → `4999` integer cents!).
- `v2_epoch_ms`: same as `v2_structural`, except `created_at: 1735130000000`.
- `v2_error_200`: HTTP `200`, `{ "error": "insufficient_funds", "code": "ERR_FUNDS" }`.
- `v2_ambiguous`: HTTP `200`, wrapped in `{ meta, data }` on `/v2/payments/charge` (or flat on `/v1/charge`), removing `user_phone` and adding two sibling `e164_phone` keys: `"billing_phone": "+1-555-0101"` and `"shipping_phone": "+1-555-0102"` (identical type, format, and lexical similarity score → margin = `0.00 < 0.15`!).
- `v1_jpy`: flat v1 shape with `amount: 7500, currency: "JPY"`.

## Public Programmatic Interface

```ts
// src/vendor/server.ts
export interface VendorServerHandle {
  app: FastifyInstance;
  url: string;
  getMode(): VendorMode;
  setMode(mode: VendorMode): void;
  reset(): void;
  getStats(): { requestCount: number; uniqueCharges: number; idempotentReplays: number };
  close(): Promise<void>;
}
export function createVendorServer(): VendorServerHandle;
export async function startVendorServer(port?: number, host?: string): Promise<VendorServerHandle>;
```

## Testing Strategy (`tests/vendor/vendor-fixture.test.ts`)

- Starts on ephemeral port (`port: 0`).
- `v1` returns `200` with flat payload; `v2_structural` returns `404` on `/v1/charge` with `X-Vendor-New-Path: /v2/payments/charge` and `200` on `/v2/payments/charge` with `meta`+`data` wrapper and `customer_mobile`.
- `v2_semantic` returns HTTP `200` with `amount: 4999` for input `49.99`.
- `Idempotency-Key` replay returns identical `charge_id` and `uniqueCharges === 1`.
- Reusing `Idempotency-Key` with a different `amount` returns `422 IDEMPOTENCY_KEY_REUSED`.
- Mode switch validation returns `422` for invalid modes.

## Boundaries

- **Always:** Bind to `127.0.0.1` by default (loopback only). Use consistent `{ error: { code, message } }` shape for all 4xx/5xx responses.
- **Never:** Charge real networks, store real PANs, or generate random idempotency keys.
