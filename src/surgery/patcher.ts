import { z } from 'zod';
import type { CompiledShimRule } from '../shim/dsl.js';
import { isTestPath } from './anti-gaming.js';

export const StructuredFileEditSchema = z.object({
  file: z.string().min(1),
  symbol: z.string().min(1),
  startAnchor: z.string().min(1),
  replacement: z.string(),
  rationale: z.string().min(1),
});

export type StructuredFileEdit = z.infer<typeof StructuredFileEditSchema>;

export interface PatchProposal {
  edits: StructuredFileEdit[];
  source: 'deterministic' | 'openai';
  untypedBoundariesFlagged: string[];
}

export function validateEditPathSafe(relativeFile: string, checkoutDir = 'demo-checkout'): boolean {
  const norm = relativeFile.replace(/\\/g, '/').trim();
  if (norm.startsWith('/') || norm.includes('..') || norm.includes(':')) return false;
  if (norm.toLowerCase().includes('.github/')) return false;
  const allowedPrefix = `${checkoutDir.replace(/\\/g, '/')}/src/`;
  if (!norm.startsWith(allowedPrefix)) return false;
  if (isTestPath(norm)) return false;
  return true;
}

export function buildDeterministicPr1Edits(
  rule: CompiledShimRule,
  checkoutDir = 'demo-checkout'
): PatchProposal {
  const renameOp = rule.response_ops.find((op) => op.op === 'rename');
  const unwrapOp = rule.response_ops.find((op) => op.op === 'unwrap');
  const targetPath = rule.route_rewrite?.to_path ?? '/v2/payments/charge';
  const oldField = renameOp?.op === 'rename' ? renameOp.to : 'user_phone';
  const newField = renameOp?.op === 'rename' ? renameOp.from : 'customer_mobile';
  const envKey = unwrapOp?.op === 'unwrap' ? unwrapOp.from : 'data';

  const edits: StructuredFileEdit[] = [
    {
      file: `${checkoutDir}/src/types.ts`,
      symbol: 'ChargeResponse',
      startAnchor: `export interface ChargeResponse {
  charge_id: string;
  status: 'paid' | 'failed';
  amount: number;
  currency: string;
  ${oldField}: string;
  created_at: number;
  ledger_seq: string;
}`,
      replacement: `export interface ChargeResponse {
  charge_id: string;
  status: 'paid' | 'failed';
  amount: number;
  currency: string;
  ${newField}: string;
  created_at: number;
  ledger_seq: string;
}

export interface ChargeApiV2Envelope {
  meta?: { api_version?: string; region?: string };
  ${envKey}: ChargeResponse;
}`,
      rationale: `Update ChargeResponse DTO to v2 contract (${oldField} -> ${newField}) and add ${envKey} envelope type`,
    },
    {
      file: `${checkoutDir}/src/payment-client.ts`,
      symbol: 'chargeCustomer',
      startAnchor: `import type { ChargeRequest, ChargeResponse } from './types.js';

export async function chargeCustomer(
  baseUrl: string,
  req: ChargeRequest,
  idempotencyKey: string,
  fetchImpl: typeof fetch = fetch
): Promise<ChargeResponse> {
  const res = await fetchImpl(\`\${baseUrl}/v1/charge\`, {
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
      \`Charge failed with HTTP \${res.status}\${noRetry ? ' (no-retry)' : ''}: \${detail}\`
    );
  }

  return (await res.json()) as ChargeResponse;
}`,
      replacement: `import type { ChargeApiV2Envelope, ChargeRequest, ChargeResponse } from './types.js';

export async function chargeCustomer(
  baseUrl: string,
  req: ChargeRequest,
  idempotencyKey: string,
  fetchImpl: typeof fetch = fetch
): Promise<ChargeResponse> {
  const res = await fetchImpl(\`\${baseUrl}${targetPath}\`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Idempotency-Key': idempotencyKey,
      '${rule.capability_header}': 'v2', // bypasses temporary Airbag shim safely
    },
    body: JSON.stringify(req),
  });

  if (!res.ok) {
    const noRetry = res.headers.get('X-Airbag-No-Retry') === 'true';
    const detail = await res.text();
    throw new Error(
      \`Charge failed with HTTP \${res.status}\${noRetry ? ' (no-retry)' : ''}: \${detail}\`
    );
  }

  const envelope = (await res.json()) as ChargeApiV2Envelope;
  return envelope.${envKey};
}`,
      rationale: `Route to ${targetPath}, add ${rule.capability_header}: v2 capability header for dual-mode rollout, and unwrap .${envKey}`,
    },
    {
      file: `${checkoutDir}/src/checkout-service.ts`,
      symbol: 'processCheckout',
      startAnchor: `phone: charge.${oldField},`,
      replacement: `phone: charge.${newField},`,
      rationale: `Update cross-file DTO consumer in checkout-service.ts (${oldField} -> ${newField})`,
    },
    {
      file: `${checkoutDir}/src/sms-notifier.ts`,
      symbol: 'buildConfirmationSms / formatReceiptSummary',
      startAnchor: `to \${charge.${oldField}}`,
      replacement: `to \${charge.${newField}}`,
      rationale: `Update buildConfirmationSms consumer (${oldField} -> ${newField})`,
    },
    {
      file: `${checkoutDir}/src/sms-notifier.ts`,
      symbol: 'formatReceiptSummary',
      startAnchor: `phone=\${charge.${oldField}}`,
      replacement: `phone=\${charge.${newField}}`,
      rationale: `Update formatReceiptSummary consumer (${oldField} -> ${newField})`,
    },
  ];

  return {
    edits,
    source: 'deterministic',
    untypedBoundariesFlagged: [],
  };
}

export async function proposeEditsWithOptionalOpenAi(input: {
  rule: CompiledShimRule;
  checkoutDir: string;
  diagnosticsSummary: string;
  typeDescriptors: Record<string, string>;
  sourceFiles?: Record<string, string>; // bounded actual src/*.ts contents so LLM can produce valid anchors!
  retryFeedback?: string;
  openai?: { apiKey: string; model: string };
}): Promise<PatchProposal> {
  if (!input.openai?.apiKey) {
    return buildDeterministicPr1Edits(input.rule, input.checkoutDir);
  }

  try {
    const fileSlices = input.sourceFiles
      ? Object.entries(input.sourceFiles)
          .map(([path, content]) => `--- ${path} ---\n${content.slice(0, 2000)}`)
          .join('\n\n')
      : '(no source files provided)';

    const prompt = [
      'Return strict JSON: {"edits":[{"file":"...","symbol":"...","startAnchor":"...","replacement":"...","rationale":"..."}]}.',
      `Target directory: ${input.checkoutDir}/src/ (never touch tests/ or types.ts).`,
      `Required capability header: ${input.rule.capability_header}: v2.`,
      `Tokenized v2 shape (no raw values): ${JSON.stringify(input.typeDescriptors)}`,
      `Compiler diagnostics:\n${input.diagnosticsSummary.slice(0, 1500)}`,
      ...(input.retryFeedback ? [`Previous attempt failed — fix these exact errors:\n${input.retryFeedback.slice(0, 1200)}`] : []),
      `Current source files:\n${fileSlices}`,
      'Rules: exact verbatim startAnchor substrings, zero `as any`, zero `@ts-ignore`, zero empty catches.',
    ].join('\n\n');

    const res = await fetch('https://api.openai.com/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${input.openai.apiKey}`,
      },
      body: JSON.stringify({
        model: input.openai.model,
        response_format: { type: 'json_object' },
        temperature: 0,
        messages: [
          { role: 'system', content: 'You are a surgical TypeScript migration engine.' },
          { role: 'user', content: prompt },
        ],
      }),
      signal: AbortSignal.timeout(30_000),
    });

    if (!res.ok) {
      return buildDeterministicPr1Edits(input.rule, input.checkoutDir);
    }

    const json = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
    const text = json.choices?.[0]?.message?.content;
    if (!text) return buildDeterministicPr1Edits(input.rule, input.checkoutDir);

    const parsed = z.object({ edits: z.array(StructuredFileEditSchema).min(1) }).safeParse(JSON.parse(text));
    if (!parsed.success) return buildDeterministicPr1Edits(input.rule, input.checkoutDir);
    if (parsed.data.edits.some((e) => !validateEditPathSafe(e.file, input.checkoutDir))) {
      return buildDeterministicPr1Edits(input.rule, input.checkoutDir);
    }

    return {
      edits: parsed.data.edits,
      source: 'openai',
      untypedBoundariesFlagged: [],
    };
  } catch {
    return buildDeterministicPr1Edits(input.rule, input.checkoutDir);
  }
}

export function collectCheckoutSourceFiles(
  repoSrcDir: string,
  checkoutDir: string,
  readFile: (absPath: string) => string,
  fileNames: string[]
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const name of fileNames) {
    if (name === 'types.ts') continue;
    try {
      out[`${checkoutDir}/src/${name}`] = readFile(`${repoSrcDir}/${name}`);
    } catch {
      // Skip unreadable optional file
    }
  }
  return out;
}
