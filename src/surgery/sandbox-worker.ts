import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

interface WorkerRequest {
  nonce: string;
  serviceFile: string;
  capabilityHeader: string;
  newField: string;
  unwrapKey: string | null;
  v2Sample: Record<string, unknown>;
}

interface CheckoutModule {
  processCheckout: (
    baseUrl: string,
    input: { amount: number; currency: string; user_phone: string },
    idemKey: string,
    fetchImpl: typeof fetch
  ) => Promise<{ chargeId: string; amount: number; phone: string; status: string }>;
}

let lastNonce = '';

function emitResult(nonce: string, passed: boolean, output: string): void {
  console.log(`${nonce}:${JSON.stringify({ passed, output })}`);
}

async function main(): Promise<void> {
  const rawInput = readFileSync(0, 'utf8');
  const req = JSON.parse(rawInput) as WorkerRequest;
  const nonce = typeof req.nonce === 'string' ? req.nonce : '';
  lastNonce = nonce;

  const mod = (await import(`${pathToFileURL(req.serviceFile).href}?t=${Date.now()}`)) as CheckoutModule;

  let capturedUrl = '';
  let capturedHeader = '';
  const receipt = await mod.processCheckout(
    'http://contract.test',
    { amount: 49.99, currency: 'USD', user_phone: '+1-555-0198' },
    'idem_contract_v2',
    async (url, init) => {
      capturedUrl = String(url);
      const hdrs = (init?.headers ?? {}) as Record<string, string>;
      capturedHeader = hdrs[req.capabilityHeader] ?? '';
      return new Response(JSON.stringify(req.v2Sample), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
  );

  if (!capturedUrl.endsWith('/v2/payments/charge')) {
    emitResult(nonce, false, `Unexpected URL: ${capturedUrl}`);
    process.exitCode = 1;
    return;
  }
  if (capturedHeader !== 'v2') {
    emitResult(nonce, false, `Missing capability header value 'v2' (got '${capturedHeader}')`);
    process.exitCode = 1;
    return;
  }

  const inner = (
    req.unwrapKey &&
    req.unwrapKey in req.v2Sample &&
    req.v2Sample[req.unwrapKey] !== null &&
    typeof req.v2Sample[req.unwrapKey] === 'object'
      ? req.v2Sample[req.unwrapKey]
      : req.v2Sample.data ?? req.v2Sample
  ) as Record<string, unknown>;

  if (receipt.phone !== String(inner[req.newField] ?? '')) {
    emitResult(nonce, false, `Receipt phone mismatch: ${receipt.phone}`);
    process.exitCode = 1;
    return;
  }
  if (receipt.amount !== Number(inner.amount)) {
    emitResult(nonce, false, `Receipt amount mismatch: ${receipt.amount} vs ${inner.amount}`);
    process.exitCode = 1;
    return;
  }

  emitResult(
    nonce,
    true,
    `PASS: ${capturedUrl} sent ${req.capabilityHeader}: v2, unwrapped payload, receipt=${receipt.chargeId} (${receipt.amount} USD, ${receipt.phone})`
  );
}

main().catch((err) => {
  emitResult(
    lastNonce,
    false,
    `Contract replay error: ${err instanceof Error ? err.message : String(err)}`
  );
  process.exitCode = 1;
});
