import { createHash } from 'node:crypto';
import Fastify, { type FastifyInstance } from 'fastify';
import { z } from 'zod';

export type VendorMode =
  | 'v1'
  | 'v2_structural'
  | 'v2_semantic'
  | 'v2_epoch_ms'
  | 'v2_error_200'
  | 'v2_ambiguous'
  | 'v1_jpy';

const VendorModeSchema = z.enum([
  'v1',
  'v2_structural',
  'v2_semantic',
  'v2_epoch_ms',
  'v2_error_200',
  'v2_ambiguous',
  'v1_jpy',
]);

const ChargeRequestSchema = z.object({
  amount: z.number().positive().finite(),
  currency: z.enum(['USD', 'EUR', 'GBP', 'JPY']).default('USD'),
  user_phone: z.string().min(4).max(32).optional(),
  customer_mobile: z.string().min(4).max(32).optional(),
  note: z.string().max(200).optional(),
});

interface IdempotencyEntry {
  state: 'in_progress' | 'succeeded' | 'failed';
  requestHash: string;
  status?: number;
  response?: unknown;
}

export interface VendorServerHandle {
  app: FastifyInstance;
  url: string;
  getMode(): VendorMode;
  setMode(mode: VendorMode): void;
  reset(): void;
  getStats(): { requestCount: number; uniqueCharges: number; idempotentReplays: number };
  close(): Promise<void>;
}

function hashBody(body: unknown): string {
  return createHash('sha256').update(JSON.stringify(body)).digest('hex');
}

export function createVendorServer(): VendorServerHandle {
  const app = Fastify({ logger: false });
  let mode: VendorMode = 'v1';
  let requestCount = 0;
  let uniqueCharges = 0;
  let idempotentReplays = 0;
  let chargeSeq = 1000;
  const startedAt = new Date().toISOString();
  const idempotencyStore = new Map<string, IdempotencyEntry>();

  const buildChargePayload = (
    reqBody: z.infer<typeof ChargeRequestSchema>,
    chargeId: string,
    isV2Path: boolean
  ): unknown => {
    const phone = reqBody.customer_mobile ?? reqBody.user_phone ?? '+1-555-0198';

    if (mode === 'v1') {
      return {
        charge_id: chargeId,
        status: 'paid',
        amount: reqBody.amount,
        currency: reqBody.currency,
        user_phone: phone,
        created_at: 1735130000,
        ledger_seq: '9007199254740993',
      };
    }

    if (mode === 'v1_jpy') {
      return {
        charge_id: chargeId,
        status: 'paid',
        amount: reqBody.currency === 'JPY' ? reqBody.amount : 7500,
        currency: 'JPY',
        user_phone: phone,
        created_at: 1735130000,
        ledger_seq: '9007199254740993',
      };
    }

    if (mode === 'v2_error_200') {
      return {
        error: 'insufficient_funds',
        code: 'ERR_FUNDS',
      };
    }

    if (mode === 'v2_ambiguous') {
      const inner = {
        charge_id: chargeId,
        status: 'paid',
        amount: reqBody.amount,
        currency: reqBody.currency,
        billing_phone: '+1-555-0101',
        shipping_phone: '+1-555-0102',
        created_at: 1735130000,
        ledger_seq: '9007199254740993',
      };
      return isV2Path ? { meta: { api_version: '2.0', region: 'us-east' }, data: inner } : inner;
    }

    const baseData = {
      charge_id: chargeId,
      status: 'paid',
      amount: mode === 'v2_semantic' ? Math.round(reqBody.amount * 100) : reqBody.amount,
      currency: reqBody.currency,
      customer_mobile: phone,
      created_at: mode === 'v2_epoch_ms' ? 1735130000000 : 1735130000,
      ledger_seq: '9007199254740993',
    };

    return {
      meta: { api_version: '2.0', region: 'us-east' },
      data: baseData,
    };
  };

  const handleCharge = (isV2Path: boolean) => async (req: { body: unknown; headers: Record<string, string | string[] | undefined> }, reply: { code: (s: number) => { header: (k: string, v: string) => { send: (b: unknown) => unknown }; send: (b: unknown) => unknown }; header: (k: string, v: string) => void; send: (b: unknown) => unknown }) => {
    requestCount++;

    // Route availability per mode
    const isMovedMode = mode === 'v2_structural' || mode === 'v2_semantic' || mode === 'v2_epoch_ms';
    if (!isV2Path && isMovedMode) {
      return reply
        .code(404)
        .header('X-Vendor-New-Path', '/v2/payments/charge')
        .send({
          error: {
            code: 'ENDPOINT_MOVED',
            message: 'Use /v2/payments/charge',
          },
        });
    }
    if (isV2Path && (mode === 'v1' || mode === 'v1_jpy')) {
      return reply.code(404).send({
        error: {
          code: 'NOT_FOUND',
          message: 'Endpoint /v2/payments/charge not deployed in current vendor mode',
        },
      });
    }

    const parsed = ChargeRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(422).send({
        error: {
          code: 'VALIDATION_ERROR',
          message: 'Invalid charge payload',
          details: parsed.error.flatten(),
        },
      });
    }

    const rawIdemKey = req.headers['idempotency-key'];
    const idemKey = Array.isArray(rawIdemKey) ? rawIdemKey[0] : rawIdemKey;
    const reqHash = hashBody(parsed.data);

    if (idemKey) {
      const existing = idempotencyStore.get(idemKey);
      if (existing) {
        if (existing.requestHash !== reqHash) {
          return reply.code(422).send({
            error: {
              code: 'IDEMPOTENCY_KEY_REUSED',
              message: 'Idempotency key reused with a different payload',
            },
          });
        }
        if (existing.state === 'in_progress') {
          return reply.code(409).send({
            error: {
              code: 'IDEMPOTENCY_IN_FLIGHT',
              message: 'Request with this idempotency key is already in flight',
            },
          });
        }
        idempotentReplays++;
        reply.header('X-Idempotent-Replay', 'true');
        return reply.code(existing.status ?? 200).send(existing.response);
      }
      idempotencyStore.set(idemKey, { state: 'in_progress', requestHash: reqHash });
    }

    chargeSeq++;
    uniqueCharges++;
    const prefix = isV2Path ? 'ch_2' : 'ch_1';
    const chargeId = `${prefix}${String(chargeSeq).slice(-3)}`;
    const responsePayload = buildChargePayload(parsed.data, chargeId, isV2Path);

    if (idemKey) {
      idempotencyStore.set(idemKey, {
        state: 'succeeded',
        requestHash: reqHash,
        status: 200,
        response: responsePayload,
      });
    }

    return reply.code(200).send(responsePayload);
  };

  app.post('/v1/charge', handleCharge(false));
  app.post('/v2/payments/charge', handleCharge(true));

  app.get('/_vendor/mode', async () => ({
    mode,
    requestCount,
    uniqueCharges,
    idempotentReplays,
    startedAt,
  }));

  app.post('/_vendor/mode', async (req, reply) => {
    const parsed = z.object({ mode: VendorModeSchema }).safeParse(req.body);
    if (!parsed.success) {
      return reply.code(422).send({
        error: {
          code: 'VALIDATION_ERROR',
          message: 'Unknown vendor mode',
          details: parsed.error.flatten(),
        },
      });
    }
    const previousMode = mode;
    mode = parsed.data.mode;
    return { mode, previousMode };
  });

  app.post('/_vendor/reset', async () => {
    mode = 'v1';
    requestCount = 0;
    uniqueCharges = 0;
    idempotentReplays = 0;
    chargeSeq = 1000;
    idempotencyStore.clear();
    return { mode };
  });

  app.get('/health', async () => ({ ok: true, mode }));

  const handle: VendorServerHandle = {
    app,
    url: 'http://127.0.0.1:4100',
    getMode: () => mode,
    setMode: (next) => {
      mode = next;
    },
    reset: () => {
      mode = 'v1';
      requestCount = 0;
      uniqueCharges = 0;
      idempotentReplays = 0;
      chargeSeq = 1000;
      idempotencyStore.clear();
    },
    getStats: () => ({ requestCount, uniqueCharges, idempotentReplays }),
    close: async () => {
      await app.close();
    },
  };

  return handle;
}

export async function startVendorServer(port = 4100, host = '127.0.0.1'): Promise<VendorServerHandle> {
  const handle = createVendorServer();
  await handle.app.listen({ port, host });
  const addr = handle.app.server.address();
  if (typeof addr === 'object' && addr) {
    handle.url = `http://${host}:${addr.port}`;
  }
  return handle;
}
